package stages

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	// Register normalize-command with real implementation.
	register("normalize-command", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &normalizeCommandStage{}, nil
	})

	register("command-prefix", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &commandPrefixStage{args: cfg.Args, negate: cfg.Negate}, nil
	})

	register("command-contains", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &commandContainsStage{args: cfg.Args, negate: cfg.Negate}, nil
	})

	register("has-pipe", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &hasPipeStage{negate: cfg.Negate}, nil
	})

	register("has-subshell", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &hasSubshellStage{negate: cfg.Negate}, nil
	})

	register("has-assign-subst", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &hasAssignSubstStage{negate: cfg.Negate}, nil
	})

	register("has-template", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &hasTemplateStage{negate: cfg.Negate}, nil
	})

	register("template-leaks-value", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &templateLeaksValueStage{allowedPrefixes: cfg.Prefixes}, nil
	})

	register("detect-format", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &detectFormatStage{}, nil
	})

	register("detect-intent", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &detectIntentStage{extraFlags: cfg.Args}, nil
	})

	register("has-command", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &hasCommandStage{args: cfg.Args, negate: cfg.Negate}, nil
	})

	register("command-regex", func(cfg config.StageConfig) (pipeline.Stage, error) {
		res := make([]*regexp.Regexp, 0, len(cfg.Patterns))
		for _, p := range cfg.Patterns {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("command-regex: bad pattern %q: %w", p, err)
			}
			res = append(res, re)
		}
		return &commandRegexStage{patterns: res, negate: cfg.Negate}, nil
	})

	register("line-count", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &lineCountStage{}, nil
	})

	register("command-verb", func(cfg config.StageConfig) (pipeline.Stage, error) {
		flags := make(map[string]flagSpec, len(cfg.GlobalFlags))
		for flag, spec := range cfg.GlobalFlags {
			switch spec {
			case "bool":
				flags[flag] = flagSpec{takesArg: false}
			case "arg":
				flags[flag] = flagSpec{takesArg: true}
			default:
				// Treat as regex pattern for the argument
				re, err := regexp.Compile(spec)
				if err != nil {
					return nil, fmt.Errorf("command-verb: bad regex for flag %q: %w", flag, err)
				}
				flags[flag] = flagSpec{takesArg: true, argPattern: re}
			}
		}
		return &commandVerbStage{
			command: cfg.Command,
			verbs:   cfg.Verb,
			flags:   flags,
			negate:  cfg.Negate,
		}, nil
	})
}

// normalizeCommandStage cleans the raw command string before further processing.
type normalizeCommandStage struct{}

func (s *normalizeCommandStage) Name() string             { return "normalize-command" }
func (s *normalizeCommandStage) Type() pipeline.StageType { return pipeline.ClassifierType }

// envVarRe matches a single KEY=value assignment at the start of a string.
// Key must be [A-Z_][A-Z0-9_]*, value may be unquoted, single-quoted, or double-quoted.
var envVarRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*=(?:'[^']*'|"[^"]*"|[^ \t]*)`)

// cdPrefixRe matches "cd <path>" followed by && or ; (with optional surrounding spaces).
var cdPrefixRe = regexp.MustCompile(`^cd\s+\S+\s*(?:&&|;)\s*`)

// sudoPrefixRe matches "sudo" plus common flag forms: "-u user", short bundled flags
// (-E, -H, -i, -n, -k, -v), and "--", followed by whitespace before the real command.
// Strips so downstream prefix-based stages see the underlying command.
var sudoPrefixRe = regexp.MustCompile(`^sudo(?:\s+-u\s+\S+|\s+-[EHinkv]+|\s+--)*\s+`)

// Structured passthrough wrappers — their inner command is what actually runs,
// so we strip the wrapper prefix and let downstream stages analyze the real
// command. This closes the leak-guard bypass where a leaky command is nested
// inside an allowlisted wrapper (e.g. `docker exec c echo {{secret}}`).
//
// Only wrappers whose inner command can be reliably located are stripped here.
// OPAQUE wrappers (ssh <host> <remote cmd>, sh/bash -c '<inline>') are NOT
// stripped — their inner command can't be safely extracted — and are instead
// denied by the leak-guard (ssh is off the allowlist; `-c` inline is blocklisted).
var wrapperPrefixRes = []*regexp.Regexp{
	// docker/podman [container] exec [flags [val]]... <container> <inner...>
	regexp.MustCompile(`^(?:docker|podman)\s+(?:container\s+)?exec\s+(?:(?:-i|-t|-it|-ti|-d|--interactive|--tty|--detach|--privileged|--init)\s+|(?:-e|--env|-u|--user|-w|--workdir|--detach-keys|--env-file|-l|--label)\s+\S+\s+|(?:--?[A-Za-z][A-Za-z-]*=\S+)\s+)*\S+\s+`),
	// kubectl exec ... -- <inner...>  (kubectl requires the -- delimiter)
	regexp.MustCompile(`^kubectl\s+exec\b.*?\s--\s+`),
	// timeout [opts [val]]... DURATION <inner...>
	regexp.MustCompile(`^timeout\s+(?:(?:-s|--signal|-k|--kill-after)\s+\S+\s+|(?:--preserve-status|--foreground)\s+)*\S+\s+`),
	// nohup <inner...>
	regexp.MustCompile(`^nohup\s+`),
}

func (s *normalizeCommandStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	raw, _ := ctx.ToolInput["command"].(string)
	cmd, assigns := normalizeCommandParts(raw)
	ctx.Bag["command"] = cmd
	ctx.Bag["command_assignments"] = assigns
	ctx.Bag["assign_subst"] = hasAssignSubst(raw)
	return pipeline.Continue, nil
}

// assignSubstFallbackRe covers a command the parser rejects.
var assignSubstFallbackRe = regexp.MustCompile("(^|[\\s;&|(])[A-Za-z_][A-Za-z0-9_]*=\\S*(\\$\\(|`)")

// hasAssignSubst reports a command-prefix assignment (VAR=$(...) cmd) whose value
// runs a command substitution: hidden code that the allow and rewrite stages must not pass.
func hasAssignSubst(raw string) bool {
	f, err := syntax.NewParser().Parse(strings.NewReader(raw), "")
	if err != nil {
		return assignSubstFallbackRe.MatchString(raw)
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if call, ok := n.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			for _, a := range call.Assigns {
				syntax.Walk(a, func(m syntax.Node) bool {
					if _, ok := m.(*syntax.CmdSubst); ok {
						found = true
					}
					return !found
				})
			}
		}
		return !found
	})
	return found
}

func assignSubst(ctx *pipeline.PipelineContext) bool {
	v, _ := ctx.Bag["assign_subst"].(bool)
	return v
}

// hasAssignSubstStage matches a command with a substitution in a prefix assignment.
type hasAssignSubstStage struct{ negate bool }

func (s *hasAssignSubstStage) Name() string             { return "has-assign-subst" }
func (s *hasAssignSubstStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *hasAssignSubstStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	if assignSubst(ctx) != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// normalizeCommand only ever removes a prefix, so the result is a suffix of raw.
func normalizeCommand(raw string) string {
	cmd, _ := normalizeCommandParts(raw)
	return cmd
}

// normalizeCommandParts also returns the leading VAR=value assignments it
// stripped, so rules can still inspect their values.
func normalizeCommandParts(raw string) (string, string) {
	cmd := strings.TrimLeft(raw, " \t")
	var assigns strings.Builder

	// Strip leading "cd <path> &&" or "cd <path>;" prefixes (loop for chained cd's).
	for cdPrefixRe.MatchString(cmd) {
		cmd = cdPrefixRe.ReplaceAllString(cmd, "")
		cmd = strings.TrimLeft(cmd, " \t")
	}

	// Strip inline env var assignments, but not if the string starts with a path.
	if !strings.HasPrefix(cmd, "/") && !strings.HasPrefix(cmd, "./") && !strings.HasPrefix(cmd, "~") {
		for {
			loc := envVarRe.FindStringIndex(cmd)
			if loc == nil {
				break
			}
			// The regex cannot find the end of a value holding a substitution; the parser can.
			if assign := cmd[:loc[1]]; strings.Contains(assign, "$(") || strings.Contains(assign, "`") {
				end, ok := leadingAssignEnd(cmd)
				if !ok {
					break
				}
				assigns.WriteString(cmd[:end] + " ")
				cmd = strings.TrimLeft(cmd[end:], " \t")
				continue
			}
			rest := cmd[loc[1]:]
			// After the assignment there must be a space/tab before the real command.
			if len(rest) == 0 || (rest[0] != ' ' && rest[0] != '\t') {
				break
			}
			assigns.WriteString(cmd[:loc[1]] + " ")
			cmd = strings.TrimLeft(rest, " \t")
		}
	}

	// Strip leading sudo and structured passthrough wrappers (docker/podman exec,
	// kubectl exec, timeout, nohup) until stable, so the leak-guard analyzes the
	// command that actually runs — not the wrapper. Looping handles nesting like
	// `sudo docker exec c echo` and `docker exec c sudo echo`.
	for {
		before := cmd
		if loc := sudoPrefixRe.FindStringIndex(cmd); loc != nil {
			cmd = strings.TrimLeft(cmd[loc[1]:], " \t")
		}
		for _, re := range wrapperPrefixRes {
			if loc := re.FindStringIndex(cmd); loc != nil {
				cmd = strings.TrimLeft(cmd[loc[1]:], " \t")
			}
		}
		if cmd == before {
			break
		}
	}

	return cmd, assigns.String()
}

// leadingAssignEnd returns the offset where the command word starts after the
// leading assignments of cmd's first statement.
func leadingAssignEnd(cmd string) (int, bool) {
	f, err := syntax.NewParser().Parse(strings.NewReader(cmd), "")
	if err != nil || len(f.Stmts) == 0 {
		return 0, false
	}
	call, ok := f.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) == 0 || len(call.Args) == 0 {
		return 0, false
	}
	end := int(call.Args[0].Pos().Offset())
	return end, end > 0 && end <= len(cmd)
}

// commandPrefixStage filters by command prefix.
type commandPrefixStage struct {
	args   []string
	negate bool
}

func (s *commandPrefixStage) Name() string             { return "command-prefix" }
func (s *commandPrefixStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *commandPrefixStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cmd := ctx.Command()
	matched := false
	for _, prefix := range s.args {
		if strings.HasPrefix(cmd, prefix) {
			matched = true
			break
		}
	}
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// commandContainsStage filters by command substring.
type commandContainsStage struct {
	args   []string
	negate bool
}

func (s *commandContainsStage) Name() string             { return "command-contains" }
func (s *commandContainsStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *commandContainsStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cmd := ctx.Command()
	matched := false
	for _, substr := range s.args {
		if strings.Contains(cmd, substr) {
			matched = true
			break
		}
	}
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// hasCommandStage extracts command verbs from a shell string and checks if any
// match the given patterns. Handles sudo, ssh, pipes, &&, ||, ;.
// Unlike command-contains, this only matches actual command names, not arguments or quoted text.
type hasCommandStage struct {
	args   []string
	negate bool
}

func (s *hasCommandStage) Name() string             { return "has-command" }
func (s *hasCommandStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *hasCommandStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cmd := ctx.Command()
	verbs := extractCommandVerbs(cmd)
	matched := false
	for _, verb := range verbs {
		for _, pattern := range s.args {
			if verb == pattern || strings.HasPrefix(verb, pattern) {
				matched = true
				break
			}
		}
		if matched {
			break
		}
	}
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// extractCommandVerbs splits a shell command on unquoted separators (|, &&, ||, ;)
// and returns the command verb from each segment, stripping sudo/ssh prefixes.
func extractCommandVerbs(cmd string) []string {
	segments := splitCommandSegments(cmd)
	var verbs []string
	for _, seg := range segments {
		verb := extractVerb(seg)
		if verb != "" {
			verbs = append(verbs, verb)
		}
	}
	return verbs
}

// splitCommandSegments splits on |, &&, ||, ; outside quotes.
func splitCommandSegments(cmd string) []string {
	var segments []string
	var current strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
			current.WriteByte(ch)
		case ch == '"' && !inSingle:
			inDouble = !inDouble
			current.WriteByte(ch)
		case ch == '\\' && inDouble && i+1 < len(cmd):
			current.WriteByte(ch)
			i++
			current.WriteByte(cmd[i])
		case !inSingle && !inDouble && (ch == '|' || ch == '&' || ch == ';'):
			// Consume the separator (&&, ||, or single char)
			if ch == '&' && i+1 < len(cmd) && cmd[i+1] == '&' {
				i++
			} else if ch == '|' && i+1 < len(cmd) && cmd[i+1] == '|' {
				i++
			}
			seg := strings.TrimSpace(current.String())
			if seg != "" {
				segments = append(segments, seg)
			}
			current.Reset()
		default:
			current.WriteByte(ch)
		}
	}
	if seg := strings.TrimSpace(current.String()); seg != "" {
		segments = append(segments, seg)
	}
	return segments
}

// extractVerb gets the command name from a segment, skipping sudo/ssh/env prefixes.
func extractVerb(segment string) string {
	s := strings.TrimSpace(segment)

	// Strip leading env vars (KEY=value ...)
	for {
		if len(s) == 0 {
			return ""
		}
		if envVarRe.MatchString(s) {
			loc := envVarRe.FindStringIndex(s)
			rest := s[loc[1]:]
			if len(rest) == 0 || (rest[0] != ' ' && rest[0] != '\t') {
				break
			}
			s = strings.TrimSpace(rest)
			continue
		}
		break
	}

	// Get first word
	word := firstWord(s)

	// Skip through sudo, ssh, and similar wrappers
	for word == "sudo" || word == "nohup" || word == "nice" || word == "env" || word == "time" {
		s = strings.TrimSpace(strings.TrimPrefix(s, word))
		// sudo may have flags like -u user
		for len(s) > 0 && s[0] == '-' {
			s = skipWord(s)
			// Flag might have an argument
			if len(s) > 0 && s[0] != '-' {
				s = skipWord(s)
			}
		}
		word = firstWord(s)
	}

	// ssh: skip "ssh [flags...] host" to get the remote command
	if word == "ssh" || word == "sshpass" {
		s = strings.TrimSpace(strings.TrimPrefix(s, word))
		// Skip flags and host to find the remote command
		for len(s) > 0 && s[0] == '-' {
			s = skipWord(s) // flag
			s = skipWord(s) // flag argument
		}
		s = skipWord(s) // host
		word = firstWord(s)
	}

	return word
}

func firstWord(s string) string {
	s = strings.TrimSpace(s)
	for i, ch := range s {
		if ch == ' ' || ch == '\t' {
			return s[:i]
		}
	}
	return s
}

func skipWord(s string) string {
	s = strings.TrimSpace(s)
	for i, ch := range s {
		if ch == ' ' || ch == '\t' {
			return strings.TrimSpace(s[i:])
		}
	}
	return ""
}

// scanQuoteAware returns whether ch appears outside of single or double quotes.
// It also handles basic backslash escaping inside double quotes.
func detectOutsideQuotes(cmd string, check func(i int, cmd string) bool) bool {
	inSingle := false
	inDouble := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
		case ch == '"' && !inSingle:
			inDouble = !inDouble
		case ch == '\\' && inDouble:
			i++ // skip next char
		case !inSingle && !inDouble:
			if check(i, cmd) {
				return true
			}
		}
	}
	return false
}

// hasPipeStage detects | outside of quotes.
type hasPipeStage struct{ negate bool }

func (s *hasPipeStage) Name() string             { return "has-pipe" }
func (s *hasPipeStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *hasPipeStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cmd := ctx.Command()
	found := detectOutsideQuotes(cmd, func(i int, cmd string) bool {
		return cmd[i] == '|'
	})
	ctx.Bag["has_pipe"] = found
	matched := found
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// hasSubshellStage detects compound command syntax: $(), backticks, &&, ||, or ; outside of quotes.
// Checks the raw command (before normalization) so cd-prefix stripping doesn't hide compounds.
type hasSubshellStage struct{ negate bool }

func (s *hasSubshellStage) Name() string             { return "has-subshell" }
func (s *hasSubshellStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *hasSubshellStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cmd, _ := ctx.ToolInput["command"].(string)
	found := detectOutsideQuotes(cmd, func(i int, cmd string) bool {
		if cmd[i] == '`' {
			return true
		}
		if cmd[i] == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
			return true
		}
		if cmd[i] == ';' {
			return true
		}
		if cmd[i] == '&' && i+1 < len(cmd) && cmd[i+1] == '&' {
			return true
		}
		if cmd[i] == '|' && i+1 < len(cmd) && cmd[i+1] == '|' {
			return true
		}
		return false
	})
	ctx.Bag["has_subshell"] = found
	matched := found
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// templateRe matches {{vault:...}}, {{gcp:...}}, and {{secret:...}} template
// placeholders. Mirrors the regex in secretctl/internal/template — the hook
// engine and secretctl agree on what counts as a template for rewrite +
// leak-guard purposes.
var templateRe = regexp.MustCompile(`\{\{(?:vault|gcp|secret):[^}]+\}\}`)

// hasTemplateStage detects secret template placeholders.
type hasTemplateStage struct{ negate bool }

func (s *hasTemplateStage) Name() string             { return "has-template" }
func (s *hasTemplateStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *hasTemplateStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cmd := ctx.Command()
	found := templateRe.MatchString(cmd)
	ctx.Bag["has_template"] = found
	matched := found
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// templateLeaksValueStage detects when a secret template would leak to stdout.
// Uses a whitelist approach: only commands matching allowedPrefixes may consume secrets.
type templateLeaksValueStage struct {
	allowedPrefixes []string
}

func (s *templateLeaksValueStage) Name() string             { return "template-leaks-value" }
func (s *templateLeaksValueStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *templateLeaksValueStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	hasTemplate, _ := ctx.Bag["has_template"].(bool)
	if !hasTemplate {
		return pipeline.Skip, nil
	}

	// If normalization failed, we can't trust prefix matching — fail closed.
	if failed, _ := ctx.Bag["normalize_failed"].(bool); failed {
		return pipeline.Continue, nil
	}

	cmd := ctx.Command()
	for _, prefix := range s.allowedPrefixes {
		if !strings.HasPrefix(cmd, prefix) {
			continue
		}
		// Require a word boundary so a misconfigured "curl" prefix can't
		// whitelist "curl-anything". Rules conventionally end prefixes with " ".
		if len(cmd) == len(prefix) {
			return pipeline.Skip, nil
		}
		next := cmd[len(prefix)]
		if prefix[len(prefix)-1] == ' ' || next == ' ' || next == '\t' {
			return pipeline.Skip, nil
		}
	}

	// Not a known consumer — assume it leaks
	return pipeline.Continue, nil
}

// commandRegexStage matches the normalized command against a set of regex
// patterns. Returns Continue when any pattern matches (or none match, if
// negate is set), else Skip — mirroring has-command so it composes with deny.
//
// Unlike command-prefix (literal, anchored at the start), regex matching is
// position-aware: a pattern like `(^|/)python3?\b` matches `.venv/bin/python`
// regardless of the path, and `\s-c(\s|$)` can target a specific subcommand
// (block `python -c` while leaving `python script.py` alone).
type commandRegexStage struct {
	patterns []*regexp.Regexp
	negate   bool
}

func (s *commandRegexStage) Name() string             { return "command-regex" }
func (s *commandRegexStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *commandRegexStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cmd := ctx.Command()
	// Assignment values are searched too, except for an allow list (negate), which
	// must judge the command word alone and never passes hidden code in an assignment.
	assigns, _ := ctx.Bag["command_assignments"].(string)
	if s.negate {
		assigns = ""
	}
	found := false
	for _, re := range s.patterns {
		if re.MatchString(cmd) || (assigns != "" && re.MatchString(assigns)) {
			found = true
			break
		}
	}
	if s.negate && assignSubst(ctx) {
		found = false
	}
	matched := found
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// detectFormatStage classifies the tool output format.
type detectFormatStage struct{}

func (s *detectFormatStage) Name() string             { return "detect-format" }
func (s *detectFormatStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *detectFormatStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	out := ctx.ToolOutput
	trimmed := strings.TrimSpace(out)
	det := detectionConfig(ctx)
	ft := det.FormatThresholds

	switch {
	case isJSON(trimmed):
		ctx.Bag["format"] = "json"
	case isStacktrace(out, det.StacktracePatterns, det.StacktraceMinMatches):
		ctx.Bag["format"] = "stacktrace"
	case isYAML(trimmed):
		ctx.Bag["format"] = "yaml"
	case isCSV(out, ft.CSVMinLines, ft.CSVMatchRatio):
		ctx.Bag["format"] = "csv"
	case isTable(out, ft.TableMinLines, ft.TableTolerance, ft.TableAlignmentRatio, ft.TableTabMatchRatio):
		ctx.Bag["format"] = "table"
	default:
		ctx.Bag["format"] = "text"
	}
	return pipeline.Continue, nil
}

// detectionConfig returns the detection config from context, or defaults.
func detectionConfig(ctx *pipeline.PipelineContext) *pipeline.DetectionConfig {
	if ctx.Detection != nil {
		return ctx.Detection
	}
	return pipeline.DefaultDetection()
}

// isJSON validates that the output actually parses as JSON, not just starts with { or [.
func isJSON(trimmed string) bool {
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] != '{' && trimmed[0] != '[' {
		return false
	}
	var js json.RawMessage
	return json.Unmarshal([]byte(trimmed), &js) == nil
}

// isYAML tries to unmarshal as YAML and checks the result is a map or slice.
// Plain strings and scalars are valid YAML but not what we mean by "YAML format".
// Skips inputs starting with { or [ to avoid claiming failed-JSON as YAML.
func isYAML(trimmed string) bool {
	if len(trimmed) == 0 {
		return false
	}
	// If it looks like it was trying to be JSON, don't claim it as YAML
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return false
	}
	var parsed any
	if err := yaml.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return false
	}
	switch parsed.(type) {
	case map[string]any, []any:
		return true
	default:
		return false
	}
}

// compiledStacktracePatterns caches compiled regexes for the default patterns.
var compiledStacktracePatterns []*regexp.Regexp

func init() {
	for _, p := range pipeline.DefaultDetection().StacktracePatterns {
		compiledStacktracePatterns = append(compiledStacktracePatterns, regexp.MustCompile(p))
	}
}

// isStacktrace checks for structured error/crash patterns, not just keyword presence.
func isStacktrace(out string, patterns []string, minMatches int) bool {
	// Use precompiled defaults if patterns match
	compiled := compiledStacktracePatterns
	defaults := pipeline.DefaultDetection().StacktracePatterns
	if len(patterns) != len(defaults) || !stringsEqual(patterns, defaults) {
		compiled = make([]*regexp.Regexp, 0, len(patterns))
		for _, p := range patterns {
			re, err := regexp.Compile(p)
			if err != nil {
				continue
			}
			compiled = append(compiled, re)
		}
	}

	matches := 0
	for _, pat := range compiled {
		if pat.MatchString(out) {
			matches++
		}
	}
	return matches >= minMatches
}

func stringsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// isTable checks for consistent column alignment across lines.
func isTable(out string, minLines, tolerance int, alignRatio, tabRatio float64) bool {
	lines := nonEmptyLines(out)
	if len(lines) < minLines {
		return false
	}

	if isTabTable(lines, tabRatio) {
		return true
	}

	return isSpaceAlignedTable(lines, tolerance, alignRatio)
}

// isTabTable detects tab-separated tables: consistent tab count across lines.
func isTabTable(lines []string, matchRatio float64) bool {
	headerTabs := strings.Count(lines[0], "\t")
	if headerTabs == 0 {
		return false
	}

	matching := 0
	for _, line := range lines[1:] {
		if strings.Count(line, "\t") == headerTabs {
			matching++
		}
	}
	return float64(matching) >= float64(len(lines)-1)*matchRatio
}

// isSpaceAlignedTable detects tables where columns are separated by 2+ spaces
// and column boundaries are consistently aligned across lines.
func isSpaceAlignedTable(lines []string, tolerance int, alignRatio float64) bool {
	normalized := make([]string, len(lines))
	for i, line := range lines {
		normalized[i] = expandTabs(line, 8)
	}

	headerGaps := findGapPositions(normalized[0])
	if len(headerGaps) < 1 {
		return false
	}

	aligned := 0
	for _, line := range normalized[1:] {
		gaps := findGapPositions(line)
		if gapsAlign(headerGaps, gaps, tolerance) {
			aligned++
		}
	}

	return float64(aligned) >= float64(len(lines)-1)*alignRatio
}

// expandTabs replaces tab characters with spaces to the next tab stop.
func expandTabs(line string, tabWidth int) string {
	var sb strings.Builder
	col := 0
	for i := 0; i < len(line); i++ {
		if line[i] == '\t' {
			spaces := tabWidth - (col % tabWidth)
			for j := 0; j < spaces; j++ {
				sb.WriteByte(' ')
			}
			col += spaces
		} else {
			sb.WriteByte(line[i])
			col++
		}
	}
	return sb.String()
}

// findGapPositions returns positions where column-separating whitespace gaps begin.
// A gap is 2+ consecutive spaces preceded by a non-space character.
func findGapPositions(line string) []int {
	var positions []int
	i := 0
	for i < len(line) {
		if line[i] == ' ' && i > 0 && line[i-1] != ' ' {
			// Count consecutive spaces
			start := i
			for i < len(line) && line[i] == ' ' {
				i++
			}
			if i-start >= 2 && i < len(line) {
				// Record the end of the gap (where the next column starts)
				// This is more stable than gap start when data widths vary
				positions = append(positions, i)
			}
			continue
		}
		i++
	}
	return positions
}

// gapsAlign checks if data gap positions match header gap positions.
func gapsAlign(header, data []int, tolerance int) bool {
	if len(data) == 0 {
		return false
	}
	// Require at least 2/3 of header gaps to have a matching data gap
	matched := 0
	for _, hpos := range header {
		for _, dpos := range data {
			diff := hpos - dpos
			if diff < 0 {
				diff = -diff
			}
			if diff <= tolerance {
				matched++
				break
			}
		}
	}
	return matched*3 >= len(header)*2
}

// isCSV checks for comma-separated values with consistent structure.
func isCSV(out string, minLines int, matchRatio float64) bool {
	lines := nonEmptyLines(out)
	if len(lines) < minLines {
		return false
	}

	// Count commas outside of quoted fields in each line
	headerCols := countCSVCommas(lines[0])
	if headerCols == 0 {
		return false
	}

	matching := 0
	for _, line := range lines[1:] {
		if countCSVCommas(line) == headerCols {
			matching++
		}
	}

	return float64(matching) >= float64(len(lines)-1)*matchRatio
}

// countCSVCommas counts commas outside of double-quoted fields.
func countCSVCommas(line string) int {
	count := 0
	inQuotes := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				count++
			}
		}
	}
	return count
}

func nonEmptyLines(out string) []string {
	var result []string
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" {
			result = append(result, line)
		}
	}
	return result
}

// boundedFlagRe matches -N (like -5, -20) as a numeric flag.
var boundedFlagRe = regexp.MustCompile(`(?:^|\s)-\d+(?:\s|$)`)

// detectIntentStage classifies command intent as bounded or unbounded.
type detectIntentStage struct {
	extraFlags []string
}

func (s *detectIntentStage) Name() string             { return "detect-intent" }
func (s *detectIntentStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *detectIntentStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cmd := ctx.Command()
	bounded := false

	boundingFlags := []string{"-n ", "--limit", "--max-count", "--count", "--stat", "| head", "| tail"}
	boundingFlags = append(boundingFlags, s.extraFlags...)
	for _, flag := range boundingFlags {
		if strings.Contains(cmd, flag) {
			bounded = true
			break
		}
	}
	if !bounded && boundedFlagRe.MatchString(cmd) {
		bounded = true
	}

	if bounded {
		ctx.Bag["intent"] = "bounded"
	} else {
		ctx.Bag["intent"] = "unbounded"
	}
	return pipeline.Continue, nil
}

// lineCountStage counts lines in the tool output.
type lineCountStage struct{}

func (s *lineCountStage) Name() string             { return "line-count" }
func (s *lineCountStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *lineCountStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	out := ctx.ToolOutput
	parts := strings.Split(out, "\n")
	count := len(parts)
	if count > 0 && parts[count-1] == "" {
		count--
	}
	ctx.Bag["lines"] = count
	return pipeline.Continue, nil
}

// flagSpec describes a CLI flag's argument behavior.
type flagSpec struct {
	takesArg   bool           // Whether the flag consumes the next token
	argPattern *regexp.Regexp // Optional: regex the arg must match (nil = any arg)
}

// commandVerbStage extracts the subcommand verb from a CLI command,
// skipping known global flags. This handles commands like:
//
//	git -C /path log --oneline  →  verb is "log"
//	kubectl -n foo get pods     →  verb is "get"
//
// Global flags are defined per-rule in rules.json, keeping the engine generic.
type commandVerbStage struct {
	command string
	verbs   []string
	flags   map[string]flagSpec
	negate  bool
}

func (s *commandVerbStage) Name() string             { return "command-verb" }
func (s *commandVerbStage) Type() pipeline.StageType { return pipeline.ClassifierType }

func (s *commandVerbStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cmd := ctx.Command()
	tokens := tokenizeCommand(cmd)

	if len(tokens) == 0 || tokens[0] != s.command {
		return s.result(false), nil
	}

	// Walk tokens after the command, skip global flags and their args
	verb := ""
	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]

		// Check if it's a known global flag (exact match or --flag=value)
		flagName := tok
		if eqIdx := strings.Index(tok, "="); eqIdx > 0 && strings.HasPrefix(tok, "-") {
			flagName = tok[:eqIdx]
		}
		if spec, ok := s.flags[flagName]; ok {
			// If --flag=value, the arg is already consumed in this token
			if spec.takesArg && flagName == tok && i+1 < len(tokens) {
				i++ // consume the next token as the flag's argument
			}
			continue
		}

		// Unknown flag (starts with -): skip it.
		// This handles short flag clusters like -vvv or unknown --flags.
		// If it looks like --flag=value, skip just this token.
		if strings.HasPrefix(tok, "-") {
			continue
		}

		// First non-flag token is the verb
		verb = tok
		break
	}

	if verb == "" {
		return s.result(false), nil
	}

	matched := false
	for _, v := range s.verbs {
		if verb == v {
			matched = true
			break
		}
	}

	return s.result(matched), nil
}

func (s *commandVerbStage) result(matched bool) pipeline.StageResult {
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue
	}
	return pipeline.Skip
}

// tokenizeCommand splits a command string into tokens, respecting quotes.
// "git -C '/path with spaces' log" → ["git", "-C", "/path with spaces", "log"]
func tokenizeCommand(cmd string) []string {
	var tokens []string
	var current strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		switch {
		case ch == '\'' && !inDouble:
			inSingle = !inSingle
		case ch == '"' && !inSingle:
			inDouble = !inDouble
		case ch == '\\' && inDouble && i+1 < len(cmd):
			i++
			current.WriteByte(cmd[i])
		case (ch == ' ' || ch == '\t') && !inSingle && !inDouble:
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteByte(ch)
		}
	}
	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}
	return tokens
}
