package pipeline

import (
	"fmt"
	"os"
)

// RuleExec is a compiled rule ready for execution.
type RuleExec struct {
	ID       string
	Tool     string
	Stages   []Stage
	Category *CategoryConfig // optional resolved category for transformers

	// Call marks a rule that judges one call of a command (per: call).
	Call bool
	// BlankHeredoc makes a call rule read the command with heredoc bodies blanked.
	BlankHeredoc bool
}

// BlankCommandKey holds the normalized command with heredoc bodies blanked.
const BlankCommandKey = "command_blank"

// RunPipeline executes the command-scope rules against a context. First match wins.
// For Bash tools, normalize-command runs once before rule matching (implicit, per spec).
func RunPipeline(ctx *PipelineContext, rules []RuleExec, normalizer Stage) bool {
	_, matched := Run(ctx, rules, normalizer, false)
	return matched
}

// Run executes the rules of one scope (call or command) and returns the id of the
// first rule that ended the pipeline.
func Run(ctx *PipelineContext, rules []RuleExec, normalizer Stage, call bool) (string, bool) {
	if ctx.ToolName == "Bash" && normalizer != nil {
		if _, err := normalizer.Run(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "hook: normalizer error: %v\n", err)
			// Surface so secret-path stages can fail closed.
			ctx.Bag["normalize_failed"] = true
		}
	}

	for _, rule := range rules {
		if rule.Call != call || (rule.Tool != "" && rule.Tool != ctx.ToolName) {
			continue
		}
		if runRule(ctx, rule) {
			return rule.ID, true
		}
	}
	return "", false
}

func runRule(ctx *PipelineContext, rule RuleExec) bool {
	ctx.Category = rule.Category
	if rule.BlankHeredoc {
		if blank, ok := ctx.Bag[BlankCommandKey].(string); ok {
			saved := ctx.Bag["command"]
			ctx.Bag["command"] = blank
			defer func() { ctx.Bag["command"] = saved }()
		}
	}
	for _, stage := range rule.Stages {
		result, err := stage.Run(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hook: rule %q stage %q error: %v\n", rule.ID, stage.Name(), err)
			return false
		}
		switch result {
		case Skip:
			return false
		case Done:
			return true
		case Continue:
			continue
		}
	}
	return false
}
