package stages

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("cwd-contains", func(cfg config.StageConfig) (pipeline.Stage, error) {
		if len(cfg.Args) == 0 {
			return nil, fmt.Errorf("cwd-contains: requires at least one path substring in args")
		}
		return &cwdContainsStage{patterns: cfg.Args, negate: cfg.Negate}, nil
	})

	register("on-branch", func(cfg config.StageConfig) (pipeline.Stage, error) {
		if len(cfg.Args) == 0 {
			return nil, fmt.Errorf("on-branch: requires at least one branch name in args")
		}
		return &onBranchStage{branches: cfg.Args, negate: cfg.Negate}, nil
	})

	register("message-contains", func(cfg config.StageConfig) (pipeline.Stage, error) {
		if len(cfg.Args) == 0 {
			return nil, fmt.Errorf("message-contains: requires at least one pattern in args")
		}
		return &messageContainsStage{patterns: cfg.Args, negate: cfg.Negate}, nil
	})

	register("message-matches", func(cfg config.StageConfig) (pipeline.Stage, error) {
		if len(cfg.Args) == 0 {
			return nil, fmt.Errorf("message-matches: requires at least one regex in args")
		}
		compiled := make([]*regexp.Regexp, 0, len(cfg.Args))
		for _, pat := range cfg.Args {
			re, err := regexp.Compile("(?i)" + pat)
			if err != nil {
				return nil, fmt.Errorf("message-matches: invalid regex %q: %w", pat, err)
			}
			compiled = append(compiled, re)
		}
		return &messageMatchesStage{patterns: compiled, negate: cfg.Negate}, nil
	})

	register("diff-size", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &diffSizeStage{}, nil
	})

	register("threshold", func(cfg config.StageConfig) (pipeline.Stage, error) {
		if len(cfg.Args) < 2 {
			return nil, fmt.Errorf("threshold: requires args [key, min_value]")
		}
		min := 0
		if _, err := fmt.Sscanf(cfg.Args[1], "%d", &min); err != nil {
			return nil, fmt.Errorf("threshold: invalid min value %q: %w", cfg.Args[1], err)
		}
		return &thresholdStage{key: cfg.Args[0], min: min, negate: cfg.Negate}, nil
	})

	register("message-length", func(cfg config.StageConfig) (pipeline.Stage, error) {
		if len(cfg.Args) < 1 {
			return nil, fmt.Errorf("message-length: requires args [max_chars]")
		}
		max := 0
		if _, err := fmt.Sscanf(cfg.Args[0], "%d", &max); err != nil {
			return nil, fmt.Errorf("message-length: invalid max value %q: %w", cfg.Args[0], err)
		}
		return &messageLengthStage{max: max, negate: cfg.Negate}, nil
	})

	register("invokes", func(cfg config.StageConfig) (pipeline.Stage, error) {
		if len(cfg.Args) == 0 && len(cfg.Prefixes) == 0 {
			return nil, fmt.Errorf("invokes: requires at least one command phrase in args or prefix in prefixes")
		}
		phrases := make([][]string, 0, len(cfg.Args))
		for _, a := range cfg.Args {
			words := strings.Fields(a)
			if len(words) == 0 {
				return nil, fmt.Errorf("invokes: empty command phrase")
			}
			phrases = append(phrases, words)
		}
		return &invokesStage{phrases: phrases, prefixes: cfg.Prefixes, negate: cfg.Negate}, nil
	})

	register("strip-token", func(cfg config.StageConfig) (pipeline.Stage, error) {
		if len(cfg.Patterns) == 0 {
			return nil, fmt.Errorf("strip-token: requires at least one regex in patterns")
		}
		compiled := make([]*regexp.Regexp, 0, len(cfg.Patterns))
		for _, pat := range cfg.Patterns {
			re, err := regexp.Compile(pat)
			if err != nil {
				return nil, fmt.Errorf("strip-token: invalid regex %q: %w", pat, err)
			}
			compiled = append(compiled, re)
		}
		return &stripTokenStage{patterns: compiled}, nil
	})

	register("warn", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &warnStage{message: cfg.Message}, nil
	})
}

// cwdContainsStage checks if the working directory contains any of the given substrings.
type cwdContainsStage struct {
	patterns []string
	negate   bool
}

func (s *cwdContainsStage) Name() string             { return "cwd-contains" }
func (s *cwdContainsStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *cwdContainsStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cwd, _ := ctx.Bag["cwd"].(string)
	if cwd == "" {
		return pipeline.Skip, nil
	}
	matched := false
	for _, pat := range s.patterns {
		if strings.Contains(cwd, pat) {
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

// onBranchStage checks if the current git branch matches any of the given names.
type onBranchStage struct {
	branches []string
	negate   bool
}

func (s *onBranchStage) Name() string             { return "on-branch" }
func (s *onBranchStage) Type() pipeline.StageType { return pipeline.ClassifierType }

// cdDirRe captures the directory from a leading "cd <path> &&" in a shell command.
var cdDirRe = regexp.MustCompile(`^\s*cd\s+(\S+)\s*&&`)

func (s *onBranchStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	// If the raw command starts with "cd <dir> &&", run git in that directory
	// so git worktrees (different branch than session CWD) are handled correctly.
	// We read ToolInput["command"] (raw) rather than ctx.Command() (normalized/cd-stripped).
	var gitArgs []string
	if raw, _ := ctx.ToolInput["command"].(string); raw != "" {
		if m := cdDirRe.FindStringSubmatch(raw); m != nil {
			gitArgs = []string{"-C", m[1], "branch", "--show-current"}
		}
	}
	if gitArgs == nil {
		gitArgs = []string{"branch", "--show-current"}
	}
	out, err := exec.Command("git", gitArgs...).Output()
	if err != nil {
		// Not in a git repo — skip rule
		return pipeline.Skip, nil
	}
	branch := strings.TrimSpace(string(out))
	ctx.Bag["branch"] = branch

	matched := slices.Contains(s.branches, branch)
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// messageContainsStage extracts the commit message from a git commit command
// and checks if it contains any of the given substrings (case-insensitive).
type messageContainsStage struct {
	patterns []string
	negate   bool
}

func (s *messageContainsStage) Name() string             { return "message-contains" }
func (s *messageContainsStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *messageContainsStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	msg := extractCommitMessage(ctx.Command())
	ctx.Bag["commit_message"] = msg
	if msg == "" {
		return pipeline.Skip, nil
	}

	lower := strings.ToLower(msg)
	matched := false
	for _, pat := range s.patterns {
		if strings.Contains(lower, strings.ToLower(pat)) {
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

// messageMatchesStage extracts the commit message and checks against regexes.
type messageMatchesStage struct {
	patterns []*regexp.Regexp
	negate   bool
}

func (s *messageMatchesStage) Name() string             { return "message-matches" }
func (s *messageMatchesStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *messageMatchesStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	msg := extractCommitMessage(ctx.Command())
	ctx.Bag["commit_message"] = msg
	if msg == "" {
		return pipeline.Skip, nil
	}

	matched := false
	for _, re := range s.patterns {
		if re.MatchString(msg) {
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

// extractCommitMessage pulls the message from a git commit command.
// NOTE: -F <file> is intentionally not supported — reading a file from the hook
// process is racy and path-fragile. Only -F - fed by a heredoc is read.
var (
	commitInvocation = regexp.MustCompile(
		`\bgit\s+(?:(?:-C|-c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env)\s+\S+\s+|-\S+\s+)*commit\b`)
	commitMsgOpt     = regexp.MustCompile(`\s-[A-Za-z]*m\s+`)
	commitMsgHeredoc = regexp.MustCompile(`(?s)^"\$\(\s*cat\s+<<'?EOF'?\n(.*?)\nEOF`)
	commitMsgValue   = regexp.MustCompile(`^(?:"([^"]+)"|'([^']+)'|([^\s'"][^\s]*))`)
	commitFileStdin  = regexp.MustCompile(`\s(?:-[A-Za-z]*F\s*|--file(?:=|\s+))-(?:\s|$)`)
	stdinHeredoc     = regexp.MustCompile(`(?:^|[^<])<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?[^\n]*\n`)
)

// commitMessageSpans returns the byte range of every -m value after `git
// commit` (combined flags like -am included), in order, then the stdin heredoc
// body of -F -. A heredoc spans only its body, so its wrapper is never rewritten.
func commitMessageSpans(cmd string) [][2]int {
	loc := commitInvocation.FindStringIndex(cmd)
	if loc == nil {
		return nil
	}
	spans := commitFlagSpans(cmd, loc[1])
	if s, ok := stdinMessageSpan(cmd, loc[1]); ok {
		spans = append(spans, s)
	}
	return spans
}

func commitFlagSpans(cmd string, from int) [][2]int {
	var spans [][2]int
	for pos := from; ; {
		opt := commitMsgOpt.FindStringIndex(cmd[pos:])
		if opt == nil {
			return spans
		}
		at := pos + opt[1]
		pos = at
		if m := commitMsgHeredoc.FindStringSubmatchIndex(cmd[at:]); m != nil {
			spans = append(spans, [2]int{at + m[2], at + m[3]})
			pos = at + m[1]
			continue
		}
		if m := commitMsgValue.FindStringSubmatchIndex(cmd[at:]); m != nil {
			for g := 1; g <= 3; g++ {
				if lo, hi := m[2*g], m[2*g+1]; lo >= 0 && hi > lo {
					spans = append(spans, [2]int{at + lo, at + hi})
					break
				}
			}
			pos = at + m[1]
		}
	}
}

// stdinMessageSpan returns the body of the heredoc feeding `git commit -F -`.
// Without -F - a heredoc is not the message: git commit reads no stdin then.
func stdinMessageSpan(cmd string, from int) ([2]int, bool) {
	rest := cmd[from:]
	if !commitFileStdin.MatchString(rest) {
		return [2]int{}, false
	}
	m := stdinHeredoc.FindStringSubmatchIndex(rest)
	if m == nil {
		return [2]int{}, false
	}
	delim := rest[m[2]:m[3]]
	lo := from + m[1]
	body := cmd[lo:]
	if body == delim || strings.HasPrefix(body, delim+"\n") {
		return [2]int{lo, lo}, true
	}
	end := strings.Index(body, "\n"+delim+"\n")
	if end < 0 {
		if !strings.HasSuffix(body, "\n"+delim) {
			return [2]int{}, false
		}
		end = len(body) - len(delim) - 1
	}
	return [2]int{lo, lo + end}, true
}

// extractCommitMessage joins every -m value the way git does: as paragraphs.
func extractCommitMessage(cmd string) string {
	var parts []string
	for _, s := range commitMessageSpans(cmd) {
		if p := strings.TrimSpace(cmd[s[0]:s[1]]); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "\n\n")
}

// messageLengthStage continues when the commit message is longer than max, so a
// deny beneath it enforces the cap. Counted in runes: a byte count would reject
// a short message for using non-ASCII.
type messageLengthStage struct {
	max    int
	negate bool
}

func (s *messageLengthStage) Name() string             { return "message-length" }
func (s *messageLengthStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *messageLengthStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	msg := extractCommitMessage(ctx.Command())
	ctx.Bag["commit_message"] = msg
	if msg == "" {
		return pipeline.Skip, nil
	}

	n := utf8.RuneCountInString(msg)
	ctx.Bag["commit_message_length"] = n
	over := n > s.max
	if s.negate {
		over = !over
	}
	if over {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// thresholdStage checks if a numeric bag value meets a minimum threshold.
type thresholdStage struct {
	key    string
	min    int
	negate bool
}

func (s *thresholdStage) Name() string             { return "threshold" }
func (s *thresholdStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *thresholdStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	val, ok := ctx.Bag[s.key].(int)
	if !ok {
		return pipeline.Skip, nil
	}
	matched := val >= s.min
	if s.negate {
		matched = !matched
	}
	if matched {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// diffSizeStage counts changed lines for a file after an Edit.
// Stores the count in ctx.Bag["diff_lines"].
type diffSizeStage struct{}

func (s *diffSizeStage) Name() string             { return "diff-size" }
func (s *diffSizeStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *diffSizeStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	filePath, _ := ctx.ToolInput["file_path"].(string)
	if filePath == "" {
		return pipeline.Skip, nil
	}

	// Resolve git's working dir: prefer the file's directory (handles edits
	// across repos), fall back to the session cwd.
	gitDir := filepath.Dir(filePath)
	if !filepath.IsAbs(filePath) {
		if cwd, _ := ctx.Bag["cwd"].(string); cwd != "" {
			gitDir = cwd
		}
	}

	// Check if tracked
	if err := exec.Command("git", "-C", gitDir, "ls-files", "--error-unmatch", filePath).Run(); err != nil {
		return pipeline.Skip, nil
	}

	out, err := exec.Command("git", "-C", gitDir, "diff", "--", filePath).Output()
	if err != nil {
		return pipeline.Skip, nil
	}

	count := 0
	for line := range strings.SplitSeq(string(out), "\n") {
		if len(line) > 0 && (line[0] == '+' || line[0] == '-') {
			// Skip diff headers (--- and +++)
			if !strings.HasPrefix(line, "---") && !strings.HasPrefix(line, "+++") {
				count++
			}
		}
	}
	ctx.Bag["diff_lines"] = count
	return pipeline.Continue, nil
}

// warnStage emits an additionalContext warning without blocking.
// For PostToolUse — injects a warning into the model's context.
type warnStage struct {
	message string
}

func (s *warnStage) Name() string             { return "warn" }
func (s *warnStage) Type() pipeline.StageType { return pipeline.DeciderType }
func (s *warnStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	msg := expandBag(s.message, ctx.Bag)
	if diffLines, ok := ctx.Bag["diff_lines"].(int); ok {
		msg = strings.ReplaceAll(msg, "$DIFF_LINES", fmt.Sprintf("%d", diffLines))
	}
	if filePath, _ := ctx.ToolInput["file_path"].(string); filePath != "" {
		msg = strings.ReplaceAll(msg, "$FILE_PATH", filePath)
	}
	ctx.Result.AdditionalContext = msg
	return pipeline.Done, nil
}

// stripTokenStage removes matched tokens from the command before it runs, so an
// override marker never lands in the file or history the command writes.
// Ends without a decision, leaving the rewrite for a later rule's decider to carry.
type stripTokenStage struct {
	patterns []*regexp.Regexp
}

func (s *stripTokenStage) Name() string             { return "strip-token" }
func (s *stripTokenStage) Type() pipeline.StageType { return pipeline.TransformerType }
func (s *stripTokenStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	raw, _ := ctx.ToolInput["command"].(string)
	if raw == "" {
		return pipeline.Skip, nil
	}
	stripped := s.applyToMessage(raw)
	if stripped == raw {
		return pipeline.Skip, nil
	}

	ctx.ToolInput["command"] = stripped
	if norm, ok := ctx.Bag["command"].(string); ok {
		ctx.Bag["command"] = s.applyToMessage(norm)
	}
	if ctx.Result.UpdatedInput == nil {
		ctx.Result.UpdatedInput = map[string]any{}
	}
	ctx.Result.UpdatedInput["command"] = stripped
	return pipeline.Continue, nil
}

func (s *stripTokenStage) apply(cmd string) string {
	for _, re := range s.patterns {
		cmd = re.ReplaceAllString(cmd, "")
	}
	return cmd
}

// applyToMessage rewrites only the commit-message and MR/PR description spans,
// leaving the rest of the command byte for byte. Description spans come only from
// the glab/gh calls in the parsed command; a span inside another is dropped.
// A span whose rewrite would make a parsing command unparsable is left as is.
func (s *stripTokenStage) applyToMessage(raw string) string {
	// Gate and scan the normalized command, as the invokes stage does; it is a suffix of raw.
	cmd := normalizeCommand(raw)
	head := raw[:len(raw)-len(cmd)]
	type span struct {
		lo, hi int
		desc   bool
	}
	var spans []span
	if commandInvokes(cmd, [][]string{{"git", "commit"}}) {
		for _, sp := range commitMessageSpans(cmd) {
			spans = append(spans, span{sp[0], sp[1], false})
		}
	}
	for _, rg := range callRanges(cmd, descriptionPhrases) {
		for _, sp := range extractDescription(cmd[rg[0]:rg[1]]).spans {
			spans = append(spans, span{rg[0] + sp[0], rg[0] + sp[1], true})
		}
	}
	slices.SortFunc(spans, func(a, b span) int {
		if a.lo != b.lo {
			return a.lo - b.lo
		}
		return b.hi - a.hi
	})
	outer := spans[:0]
	end := 0
	for _, sp := range spans {
		if sp.lo >= end {
			outer = append(outer, sp)
			end = sp.hi
		}
	}
	out := cmd
	ok := parses(cmd)
	for i := len(outer) - 1; i >= 0; i-- {
		sp := outer[i]
		old := out[sp.lo:sp.hi]
		repl := s.apply(old)
		if sp.desc {
			// Whitespace after a marker that ended the description goes with it; other whitespace is the user's.
			trimmed := strings.TrimRight(old, " \t\r\n")
			if r := s.apply(trimmed); r != trimmed && strings.HasPrefix(trimmed, r) {
				repl = r
			}
		}
		// An unquoted value that would vanish must stay: its flag would swallow the next word.
		if strings.TrimSpace(repl) == "" && strings.TrimSpace(old) != "" && sp.lo > 0 && !strings.ContainsRune("\"'\n", rune(out[sp.lo-1])) {
			continue
		}
		next := out[:sp.lo] + repl + out[sp.hi:]
		if ok && !parses(next) {
			continue
		}
		out = next
	}
	return head + out
}

var descriptionPhrases = [][]string{{"glab", "mr", "create"}, {"glab", "mr", "update"}, {"gh", "pr", "create"}, {"gh", "pr", "edit"}}

func parses(cmd string) bool {
	_, err := syntax.NewParser().Parse(strings.NewReader(cmd), "")
	return err == nil
}

// callRanges returns the byte range of every call whose leading words match a phrase.
func callRanges(cmd string, phrases [][]string) [][2]int {
	f, err := syntax.NewParser().Parse(strings.NewReader(cmd), "")
	if err != nil {
		return nil
	}
	var out [][2]int
	syntax.Walk(f, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok {
			for _, phrase := range phrases {
				if callStartsWith(call, phrase) {
					out = append(out, [2]int{int(call.Pos().Offset()), int(call.End().Offset())})
					break
				}
			}
		}
		return true
	})
	return out
}

// invokesStage continues when the AST runs a command phrase or a name with a prefix. It reads the
// raw command: wrappers are stripped per call, names reduced to their base name, sh -c, eval,
// xargs and sshpass payloads searched, and odd separators read as newlines too.
type invokesStage struct {
	phrases  [][]string
	prefixes []string
	negate   bool
}

func (s *invokesStage) Name() string             { return "invokes" }
func (s *invokesStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *invokesStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	matched := false
	for _, v := range parsedShell(ctx).variants() {
		for _, c := range effectiveCalls(v, true) {
			if s.matches(c) {
				matched = true
				break
			}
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

func (s *invokesStage) matches(c effCall) bool {
	for _, phrase := range s.phrases {
		if _, _, ok := matchPhrase(c, phrase); ok {
			return true
		}
	}
	for _, p := range s.prefixes {
		if strings.HasPrefix(c.name, p) {
			return true
		}
	}
	return false
}

// commandInvokes walks the parsed command for a call whose leading words match
// a phrase. A command that will not parse matches nothing.
func commandInvokes(cmd string, phrases [][]string) bool {
	f, err := syntax.NewParser().Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(f, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || found {
			return !found
		}
		for _, phrase := range phrases {
			if callStartsWith(call, phrase) {
				found = true
				break
			}
		}
		return !found
	})
	return found
}

func callStartsWith(call *syntax.CallExpr, phrase []string) bool {
	if len(phrase) == 0 || len(call.Args) == 0 || litWord(call.Args[0]) != phrase[0] {
		return false
	}
	i := 1
	if phrase[0] == "git" {
		i = skipGitGlobalOptions(call.Args, i)
	}
	if len(call.Args)-i < len(phrase)-1 {
		return false
	}
	for j, want := range phrase[1:] {
		if litWord(call.Args[i+j]) != want {
			return false
		}
	}
	return true
}

// gitOptionsWithValue are git's global options that take their value as the
// next word; the `--opt=value` form is a single word and needs no entry.
var gitOptionsWithValue = map[string]bool{
	"-C": true, "-c": true, "--git-dir": true, "--work-tree": true,
	"--namespace": true, "--super-prefix": true, "--config-env": true,
}

// skipGitGlobalOptions returns the index of the subcommand after git's global
// options, so `git -C <path> commit` matches the `git commit` phrase.
func skipGitGlobalOptions(args []*syntax.Word, i int) int {
	for i < len(args) {
		w := litWord(args[i])
		if !strings.HasPrefix(w, "-") {
			return i
		}
		i++
		if gitOptionsWithValue[w] {
			i++
		}
	}
	return i
}

// litWord joins a word's literal parts, ignoring quoting and expansions.
func litWord(w *syntax.Word) string {
	var sb strings.Builder
	for _, part := range w.Parts {
		if lit, ok := part.(*syntax.Lit); ok {
			sb.WriteString(lit.Value)
		}
	}
	return sb.String()
}
