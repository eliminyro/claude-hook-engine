package hook

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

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

	// A hook error is non-blocking in Claude Code, so a rules file this binary
	// cannot apply must not return one: every rule would be off, silently.
	cfg, err := config.Load(rulesPath)
	if err != nil {
		return failClosed(nil, err)
	}
	if cfg.UnsupportedVersion {
		return failClosed(cfg, fmt.Errorf("rules config version %d is newer than this binary supports", cfg.Version))
	}
	compiledRules, err := compileRules(cfg)
	if err != nil {
		return failClosed(cfg, err)
	}

	normalizer, err := stages.Build(config.StageConfig{Stage: "normalize-command"})
	if err != nil {
		return failClosed(cfg, fmt.Errorf("building normalizer: %w", err))
	}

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

	final := decide(ctx, compiledRules, normalizer, inp.CWD)
	ctx.Result.PermissionDecision = final.decision
	ctx.Result.SystemMessage = final.message
	ctx.Result.AdditionalContext = final.context
	// A rewrite is emitted even when no rule decides: a strip rule ends without one.
	decided := final.decision != "" || final.context != ""
	if !decided && ctx.Result.UpdatedInput == nil {
		return "", nil
	}

	// updatedInput replaces the whole tool input, so carry the other fields over.
	if ctx.Result.UpdatedInput != nil {
		merged := make(map[string]any, len(inp.ToolInput)+len(ctx.Result.UpdatedInput))
		maps.Copy(merged, inp.ToolInput)
		maps.Copy(merged, ctx.Result.UpdatedInput)
		ctx.Result.UpdatedInput = merged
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
			PermissionDecision:       ctx.Result.PermissionDecision,
			PermissionDecisionReason: ctx.Result.SystemMessage,
			UpdatedInput:             ctx.Result.UpdatedInput,
			AdditionalContext:        ctx.Result.AdditionalContext,
		},
	}

	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("marshaling pre output: %w", err)
	}
	return string(b), nil
}

// decide runs the whole-command pass, then the call-scope rules on each unit of a
// Bash command, and combines them.
func decide(ctx *pipeline.PipelineContext, rules []pipeline.RuleExec, normalizer pipeline.Stage, cwd string) outcome {
	out := decideCalls(ctx, rules, normalizer, cwd)
	if out.decision == "deny" {
		ctx.Result.UpdatedInput = nil // a denied command is never run, so no rewrite goes out
	}
	return out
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

// failClosed answers "ask" with the cause when the rules cannot be applied. It
// first tries a newer release, the usual fix for rules ahead of the binary; each
// hook call is a fresh process, so an installed update applies from the next call.
func failClosed(cfg *config.Config, cause error) (string, error) {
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
	b, err := json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "ask",
			"permissionDecisionReason": reason,
		},
	})
	if err != nil {
		return "", fmt.Errorf("marshaling fail-closed output: %w", err)
	}
	return string(b), nil
}
