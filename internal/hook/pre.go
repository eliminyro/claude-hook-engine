package hook

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
	"github.com/eliminyro/claude-hook-engine/internal/stages"
)

// preInput is the JSON shape Claude sends for PreToolUse hooks.
type preInput struct {
	ToolName  string         `json:"tool_name"`
	ToolInput map[string]any `json:"tool_input"`
	SessionID string         `json:"session_id"`
	CWD       string         `json:"cwd"`
}

// HandlePre parses a PreToolUse event from r, evaluates it against the rules
// at rulesPath, and returns the JSON hookSpecificOutput string (or "" if no match).
func HandlePre(r io.Reader, rulesPath string) (string, error) {
	var inp preInput
	if err := json.NewDecoder(r).Decode(&inp); err != nil {
		return "", fmt.Errorf("decoding pre input: %w", err)
	}

	// An error here blocks every call, including the ones needed to repair the
	// rules, so a rules file this binary cannot apply answers ask or deny.
	cfg, err := config.Load(rulesPath)
	if err != nil {
		return failClosed(inp, nil, err)
	}
	if cfg.UnsupportedVersion {
		return failClosed(inp, cfg, fmt.Errorf("rules config version %d is newer than this binary supports", cfg.Version))
	}
	compiledRules, err := compileRules(cfg)
	if err != nil {
		return failClosed(inp, cfg, err)
	}

	normalizer, err := stages.Build(config.StageConfig{Stage: "normalize-command"})
	if err != nil {
		return failClosed(inp, cfg, fmt.Errorf("building normalizer: %w", err))
	}

	judge := func(inp preInput) pipeline.HookResult {
		return judgeCall(inp, cfg, compiledRules, normalizer)
	}
	tool, _ := shellToolFor(inp.ToolName)
	var res pipeline.HookResult
	switch cmds := tool.commands(inp.ToolInput); {
	case len(cmds) == 0 || inp.ToolName == "Bash": // judged under its own name
		res = judge(inp)
	case tool.mcp:
		res = judgeEach(inp, cmds, judge)
	default: // Monitor takes every answer a Bash call gets.
		inp.ToolName = "Bash"
		res = judge(inp)
	}
	// A rewrite is emitted even when no rule decides: a strip rule ends without one.
	if res.PermissionDecision == "" && res.AdditionalContext == "" && res.UpdatedInput == nil {
		return "", nil
	}

	// Build output — only include non-empty fields.
	type inner struct {
		HookEventName            string         `json:"hookEventName"`
		PermissionDecision       string         `json:"permissionDecision,omitempty"`
		PermissionDecisionReason string         `json:"permissionDecisionReason,omitempty"`
		UpdatedInput             map[string]any `json:"updatedInput,omitempty"`
		AdditionalContext        string         `json:"additionalContext,omitempty"`
	}
	type outer struct {
		HookSpecificOutput inner `json:"hookSpecificOutput"`
	}

	out := outer{
		HookSpecificOutput: inner{
			HookEventName:            "PreToolUse",
			PermissionDecision:       res.PermissionDecision,
			PermissionDecisionReason: res.SystemMessage,
			UpdatedInput:             res.UpdatedInput,
			AdditionalContext:        res.AdditionalContext,
		},
	}

	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("marshaling pre output: %w", err)
	}
	return string(b), nil
}

// judgeCall runs the rules on one event.
func judgeCall(inp preInput, cfg *config.Config, rules []pipeline.RuleExec, normalizer pipeline.Stage) pipeline.HookResult {
	defaults := cfg.Defaults
	detection := cfg.Detection
	execCfg := cfg.Exec
	ctx := &pipeline.PipelineContext{
		Event:     "pre",
		ToolName:  inp.ToolName,
		ToolInput: inp.ToolInput,
		Bag:       map[string]any{"cwd": inp.CWD},
		Defaults:  &defaults,
		Detection: &detection,
		Exec:      &execCfg,
		Result:    &pipeline.HookResult{},
	}

	final := decide(ctx, rules, normalizer, inp.CWD)
	ctx.Result.PermissionDecision = final.decision
	ctx.Result.SystemMessage = final.message
	ctx.Result.AdditionalContext = final.context

	// updatedInput replaces the whole tool input, so carry the other fields over.
	if ctx.Result.UpdatedInput != nil {
		merged := make(map[string]any, len(inp.ToolInput)+len(ctx.Result.UpdatedInput))
		maps.Copy(merged, inp.ToolInput)
		maps.Copy(merged, ctx.Result.UpdatedInput)
		ctx.Result.UpdatedInput = merged
	}
	return *ctx.Result
}

// decide runs the whole-command pass, then the call-scope rules on each unit of a
// Bash command, and combines them.
func decide(ctx *pipeline.PipelineContext, rules []pipeline.RuleExec, normalizer pipeline.Stage, cwd string) outcome {
	out := decideCalls(ctx, rules, normalizer, cwd)
	if out.decision == "allow" && hidesTemplate(ctx, cwd) {
		out = outcome{context: out.context}
	}
	if out.decision != "deny" {
		added, refusal := fillTemplates(ctx)
		switch {
		case refusal != "":
			out = outcome{decision: "deny", message: refusal, context: out.context}
		case added && out.decision == "ask":
			out.message = strings.TrimSpace(out.message + " " + filledNote)
		}
	}
	if out.decision == "deny" {
		ctx.Result.UpdatedInput = nil // a denied command is never run, so no rewrite goes out
	}
	return out
}

const (
	unfilledReason = "The secret template could not be filled in, so the command did not run."
	mixedHint      = " Run the wrapped and bare parts as separate commands, or wrap the whole command."
	filledNote     = "Approving fills the real secret into the command."
)

// refusalFor is the reason a templated command that cannot be filled is denied with.
func refusalFor(cfg *pipeline.ExecConfig, cmd string) string {
	if _, mixed := stages.WrapState(cfg, cmd); mixed {
		return unfilledReason + mixedHint
	}
	return unfilledReason
}

// hidesTemplate reports a Bash command where any call has a hidden template.
func hidesTemplate(ctx *pipeline.PipelineContext, cwd string) bool {
	cmd, _ := ctx.ToolInput["command"].(string)
	if ctx.ToolName != "Bash" || !stages.HasTemplate(cmd) {
		return false
	}
	return stages.HiddenTemplate(cmd) || slices.ContainsFunc(stages.SplitUnits(cmd, cwd).Units,
		func(u stages.Unit) bool { return stages.HiddenTemplate(u.Text) })
}

// fillTemplates rewrites a Bash command that holds a secret template and has no
// rewrite yet, so it never runs as written. added reports a rewrite made here;
// refusal is set when one is needed and cannot be made.
func fillTemplates(ctx *pipeline.PipelineContext) (added bool, refusal string) {
	cmd, rewritten := ctx.Result.UpdatedInput["command"].(string)
	if !rewritten {
		cmd, _ = ctx.ToolInput["command"].(string)
	}
	if ctx.ToolName != "Bash" || !stages.HasTemplate(cmd) {
		return false, ""
	}
	wrapped, ok := stages.WrapTemplate(ctx, cmd)
	switch {
	case !ok:
		return false, refusalFor(ctx.Exec, cmd)
	case wrapped == cmd:
		return false, ""
	}
	ctx.Result.UpdatedInput = map[string]any{"command": wrapped}
	return true, ""
}

func decideCalls(ctx *pipeline.PipelineContext, rules []pipeline.RuleExec, normalizer pipeline.Stage, cwd string) outcome {
	id, matched := pipeline.Run(ctx, rules, normalizer, false)
	w := wholeOutcome{matched: matched}
	if matched {
		w.outcome = outcome{decision: ctx.Result.PermissionDecision, message: ctx.Result.SystemMessage,
			context: ctx.Result.AdditionalContext, ruleID: id}
		w.template, _ = ctx.Bag[stages.TemplateRewriteKey].(bool)
	}
	cmd, _ := ctx.ToolInput["command"].(string)
	if ctx.ToolName != "Bash" || cmd == "" || w.decision == "deny" || !slices.ContainsFunc(rules, func(r pipeline.RuleExec) bool { return r.Call }) {
		return combine(w, stages.UnitSplit{}, nil)
	}
	split := stages.SplitUnits(cmd, cwd)
	units := split.Units
	if split.Whole {
		// An unsplit command may cd anywhere before a relative target.
		units = []stages.Unit{{Text: cmd, Cwd: cwd, DirsOpen: true}}
	}
	outs := make([]unitOutcome, len(units))
	for i, u := range units {
		outs[i] = runUnit(ctx, rules, normalizer, u)
	}
	return combine(w, split, outs)
}

// runUnit judges one unit with the call-scope rules, in a context of its own.
func runUnit(parent *pipeline.PipelineContext, rules []pipeline.RuleExec, normalizer pipeline.Stage, u stages.Unit) unitOutcome {
	input := maps.Clone(parent.ToolInput)
	input["command"] = u.Text
	uctx := &pipeline.PipelineContext{
		Event: "pre", ToolName: parent.ToolName, ToolInput: input,
		Bag:      map[string]any{"cwd": u.Cwd, "cwd_dirs": u.Dirs, "cwd_dirs_open": u.DirsOpen, pipeline.BlankCommandKey: stages.Normalize(stages.BlankHeredocs(u.Text))},
		Defaults: parent.Defaults, Detection: parent.Detection, Exec: parent.Exec,
		Result: &pipeline.HookResult{},
	}
	id, matched := pipeline.Run(uctx, rules, normalizer, true)
	out := unitOutcome{unit: u, template: stages.HasTemplate(u.Text), consumer: stages.TemplateConsumer(u.Text)}
	if matched {
		out.outcome = outcome{decision: uctx.Result.PermissionDecision, message: uctx.Result.SystemMessage,
			context: uctx.Result.AdditionalContext, ruleID: id}
	}
	return out
}

func compileRules(cfg *config.Config) ([]pipeline.RuleExec, error) {
	if err := validateScopes(cfg.Pre); err != nil {
		return nil, err
	}
	compiled := make([]pipeline.RuleExec, 0, len(cfg.Pre))
	for _, rule := range cfg.Pre {
		stageList, err := stages.BuildPipeline(rule.Pipeline)
		if err != nil {
			return nil, fmt.Errorf("building pre rule %q: %w", rule.ID, err)
		}
		var cat *pipeline.CategoryConfig
		if rule.Category != "" {
			resolved := cfg.ResolveCategory(rule.Category)
			cat = &resolved
		}
		compiled = append(compiled, pipeline.RuleExec{
			ID:           rule.ID,
			Tool:         rule.Tool,
			Stages:       stageList,
			Category:     cat,
			Call:         rule.Per == config.PerCall,
			BlankHeredoc: rule.Per == config.PerCall && !hasStage(rule.Pipeline, "has-template"),
		})
	}
	return compiled, nil
}

// failClosed answers "ask" with the cause when the rules cannot be applied, and "deny"
// for a shell command with a template nothing will fill. It first tries a newer release,
// the usual fix for rules ahead of the binary; an update applies from the next call.
func failClosed(inp preInput, cfg *config.Config, cause error) (string, error) {
	file := "~/.claude/hooks/rules.json"
	var localErr *config.LocalSettingsError
	if errors.As(cause, &localErr) {
		file = "the rules.local.json named above"
	}
	next := "Run `claude-hook-engine update`, or fix " + file + "."
	if cfg != nil {
		if line := recoveryUpdate(cfg.SelfUpdate, Version); line != "" {
			next = line + " Retry the call."
		}
	}
	reason := fmt.Sprintf(
		"claude-hook-engine %s cannot apply its rules, so none of them are checking this call: %v. %s",
		Version, cause, next)
	decision := "ask"
	var execCfg *pipeline.ExecConfig
	if cfg != nil {
		execCfg = &cfg.Exec
	}
	tool, _ := shellToolFor(inp.ToolName)
	for _, cmd := range tool.commands(inp.ToolInput) {
		if !stages.HasTemplate(cmd) {
			continue
		}
		if tool.mcp {
			decision, reason = "deny", mcpTemplateReason+" "+reason
			break
		}
		if wrapped, _ := stages.WrapState(execCfg, cmd); !wrapped {
			decision, reason = "deny", refusalFor(execCfg, cmd)+" "+reason
		}
	}
	b, err := json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       decision,
			"permissionDecisionReason": reason,
		},
	})
	if err != nil {
		return "", fmt.Errorf("marshaling fail-closed output: %w", err)
	}
	return string(b), nil
}
