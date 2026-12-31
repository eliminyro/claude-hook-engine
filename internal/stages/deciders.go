package stages

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
	"mvdan.cc/sh/v3/syntax"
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
	rawCmd, _ := ctx.ToolInput["command"].(string)
	// A skipped rewrite is still made by the engine, without an allow.
	if !hasTemplate || HiddenTemplate(rawCmd) || assignSubst(ctx) {
		return pipeline.Skip, nil
	}
	wrapped, ok := WrapTemplate(ctx, rawCmd)
	if !ok {
		return pipeline.Skip, nil
	}
	ctx.Bag[TemplateRewriteKey] = true
	ctx.Result.PermissionDecision = "allow"
	if wrapped == rawCmd {
		ctx.Result.SystemMessage = "Template already wrapped"
		return pipeline.Done, nil
	}
	ctx.Result.SystemMessage = "Template rewritten to exec"
	ctx.Result.UpdatedInput = map[string]any{"command": wrapped}
	return pipeline.Done, nil
}

// WrapTemplate returns cmd run through the exec prefix, which fills its secret
// templates in; a wrapped command comes back unchanged. False: it cannot be filled.
func WrapTemplate(ctx *pipeline.PipelineContext, cmd string) (string, bool) {
	// Double-wrapping makes secretctl's child command literally "secretctl",
	// which its leak guard rejects.
	switch wrapped, mixed := WrapState(ctx.Exec, cmd); {
	case mixed:
		return "", false
	case wrapped:
		return cmd, true
	case assignSubst(ctx):
		return "", false
	}
	return rewritePrefix(ctx.Exec) + shellSingleQuote(cmd), true
}

// WrapState tells how cmd stands with the exec wrapper. wrapped: an exec call takes
// every template as an argument. mixed: an exec call sits beside a template it does not.
func WrapState(cfg *pipeline.ExecConfig, cmd string) (wrapped, mixed bool) {
	prefixed := strings.HasPrefix(cmd, rewritePrefix(cfg))
	p := parseShell(cmd)
	if p.err != nil {
		return prefixed || strings.HasPrefix(strings.TrimSpace(cmd), "secretctl exec"), false
	}
	// A redirect is no argument, and a <(...) argument reaches the call as a file name.
	var args, procs [][2]int
	span := func(from, to syntax.Node) [2]int { return [2]int{int(from.Pos().Offset()), int(to.End().Offset())} }
	for _, c := range effectiveCalls(p, false) {
		_, _, exec := matchPhrase(c, []string{"secretctl", "exec"})
		if !exec && (!prefixed || c.node.Pos().Offset() != 0) {
			continue
		}
		for _, w := range c.argv {
			if len(w.parts) == 0 {
				continue
			}
			args = append(args, span(w.parts[0], w.parts[len(w.parts)-1]))
			for _, part := range w.parts {
				if sub, ok := part.(*syntax.ProcSubst); ok {
					procs = append(procs, span(sub, sub))
				}
			}
		}
	}
	if len(args) == 0 {
		return false, false
	}
	for _, m := range templateRe.FindAllStringIndex(cmd, -1) {
		holds := func(s [2]int) bool { return s[0] <= m[0] && m[1] <= s[1] }
		if !slices.ContainsFunc(args, holds) || slices.ContainsFunc(procs, holds) {
			return false, true
		}
	}
	return true, false
}

func rewritePrefix(cfg *pipeline.ExecConfig) string {
	if cfg != nil && cfg.RewritePrefix != "" {
		return cfg.RewritePrefix
	}
	return pipeline.DefaultExec().RewritePrefix
}

// shellSingleQuote renders s as one shell argument. Without it the invoking
// shell consumes heredocs, pipes and operators before secretctl sees them, so
// templates outside the first simple command are never resolved.
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
