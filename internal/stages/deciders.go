package stages

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("allow", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &allowStage{}, nil
	})

	register("deny", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &denyStage{message: cfg.Message}, nil
	})

	register("ask", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &askStage{message: cfg.Message}, nil
	})

	register("redirect", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &redirectStage{message: cfg.Message, tool: cfg.Tool}, nil
	})

	register("redirect-if", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &redirectIfStage{condition: cfg.Condition, message: cfg.Message, tool: cfg.Tool}, nil
	})

	register("rewrite-exec", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &rewriteExecStage{}, nil
	})
}

// allowStage unconditionally permits the command.
type allowStage struct{}

func (s *allowStage) Name() string             { return "allow" }
func (s *allowStage) Type() pipeline.StageType { return pipeline.DeciderType }
func (s *allowStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	if assignSubst(ctx) {
		return pipeline.Skip, nil
	}
	ctx.Result.PermissionDecision = "allow"
	ctx.Result.SystemMessage = "Allowed by hook"
	return pipeline.Done, nil
}

// denyStage unconditionally blocks the command with an optional message.
type denyStage struct {
	message string
}

func (s *denyStage) Name() string             { return "deny" }
func (s *denyStage) Type() pipeline.StageType { return pipeline.DeciderType }
func (s *denyStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	ctx.Result.PermissionDecision = "deny"
	ctx.Result.SystemMessage = expandBag(s.message, ctx.Bag)
	return pipeline.Done, nil
}

// expandBag substitutes {key} in a message with the string or int value
// classifiers left in the bag, so a denial can name what it actually found.
func expandBag(msg string, bag map[string]any) string {
	if !strings.Contains(msg, "{") {
		return msg
	}
	for key, val := range bag {
		switch v := val.(type) {
		case string:
			msg = strings.ReplaceAll(msg, "{"+key+"}", v)
		case int:
			msg = strings.ReplaceAll(msg, "{"+key+"}", strconv.Itoa(v))
		}
	}
	return msg
}

// askStage defers the decision to the user, with an optional reason.
type askStage struct {
	message string
}

func (s *askStage) Name() string             { return "ask" }
func (s *askStage) Type() pipeline.StageType { return pipeline.DeciderType }
func (s *askStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	ctx.Result.PermissionDecision = "ask"
	ctx.Result.SystemMessage = expandBag(s.message, ctx.Bag)
	return pipeline.Done, nil
}

// redirectStage denies and suggests an alternative tool.
type redirectStage struct {
	message string
	tool    string
}

func (s *redirectStage) Name() string             { return "redirect" }
func (s *redirectStage) Type() pipeline.StageType { return pipeline.DeciderType }
func (s *redirectStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	ctx.Result.PermissionDecision = "deny"
	if s.tool != "" {
		ctx.Result.SystemMessage = fmt.Sprintf("Suggestion: Use %s tool. %s", s.tool, s.message)
	} else {
		ctx.Result.SystemMessage = s.message
	}
	return pipeline.Done, nil
}

// redirectIfStage conditionally redirects based on a bag key=value condition.
type redirectIfStage struct {
	condition string
	message   string
	tool      string
}

func (s *redirectIfStage) Name() string             { return "redirect-if" }
func (s *redirectIfStage) Type() pipeline.StageType { return pipeline.DeciderType }
func (s *redirectIfStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	key, value, _ := strings.Cut(s.condition, "=")
	bagVal, _ := ctx.Bag[key].(string)
	if bagVal != value {
		return pipeline.Skip, nil
	}
	ctx.Result.PermissionDecision = "deny"
	if s.tool != "" {
		ctx.Result.SystemMessage = fmt.Sprintf("Suggestion: Use %s tool. %s", s.tool, s.message)
	} else {
		ctx.Result.SystemMessage = s.message
	}
	return pipeline.Done, nil
}

// TemplateRewriteKey is set in the bag when rewrite-exec allowed the command as a whole.
const TemplateRewriteKey = "template_rewrite"

// rewriteExecStage rewrites commands containing secret templates to run via claude-hook-engine exec.
type rewriteExecStage struct{}

func (s *rewriteExecStage) Name() string             { return "rewrite-exec" }
func (s *rewriteExecStage) Type() pipeline.StageType { return pipeline.DeciderType }
func (s *rewriteExecStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	hasTemplate, _ := ctx.Bag["has_template"].(bool)
	if !hasTemplate || assignSubst(ctx) {
		return pipeline.Skip, nil
	}
	prefix := pipeline.DefaultExec().RewritePrefix
	if ctx.Exec != nil && ctx.Exec.RewritePrefix != "" {
		prefix = ctx.Exec.RewritePrefix
	}
	rawCmd, _ := ctx.ToolInput["command"].(string)
	ctx.Bag[TemplateRewriteKey] = true
	// If the user already wrote the wrapper themselves, don't prepend it
	// again — double-wrapping makes secretctl's child command literally
	// "secretctl", which its leak guard rejects.
	if strings.HasPrefix(rawCmd, prefix) || strings.HasPrefix(strings.TrimSpace(rawCmd), "secretctl exec") {
		ctx.Result.PermissionDecision = "allow"
		ctx.Result.SystemMessage = "Template already wrapped"
		return pipeline.Done, nil
	}
	ctx.Result.PermissionDecision = "allow"
	ctx.Result.SystemMessage = "Template rewritten to exec"
	ctx.Result.UpdatedInput = map[string]any{
		"command": prefix + shellSingleQuote(rawCmd),
	}
	return pipeline.Done, nil
}

// shellSingleQuote renders s as one shell argument. Without it the invoking
// shell consumes heredocs, pipes and operators before secretctl sees them, so
// templates outside the first simple command are never resolved.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
