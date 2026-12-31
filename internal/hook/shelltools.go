package hook

import (
	"slices"
	"strings"

	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
	"github.com/eliminyro/claude-hook-engine/internal/stages"
)

// shellTool says where a tool keeps the shell text it runs.
type shellTool struct {
	field  string // holds one command or an array of them
	byLang bool   // judged only when tool_input.language is a shell
	// mcp tools match any server prefix. They have their own permission and fill
	// no template, so they get no allow and no rewrite.
	mcp bool
}

var shellTools = map[string]shellTool{
	"Bash":        {field: "command"},
	"Monitor":     {field: "command"},
	"ctx_execute": {field: "code", byLang: true, mcp: true},
	"ctx_batch":   {field: "commands", mcp: true},
}

var shellLanguages = []string{"shell", "bash", "sh", "zsh", "dash", "ksh", "fish"}

const mcpTemplateReason = "Secret templates are not allowed in this tool. Run the command with the Bash tool."

func shellToolFor(name string) (shellTool, bool) {
	bare := name
	if i := strings.LastIndex(name, "__"); i >= 0 {
		bare = name[i+2:]
	}
	t, ok := shellTools[bare]
	if !ok || (!t.mcp && bare != name) {
		return shellTool{}, false
	}
	return t, true
}

// commands returns the non-empty shell commands in a tool input.
func (t shellTool) commands(input map[string]any) []string {
	lang, _ := input["language"].(string)
	if t.field == "" || t.byLang && !slices.Contains(shellLanguages, strings.ToLower(lang)) {
		return nil
	}
	values, ok := input[t.field].([]any)
	if !ok {
		values = []any{input[t.field]}
	}
	var cmds []string
	for _, v := range values {
		if cmd, _ := v.(string); cmd != "" {
			cmds = append(cmds, cmd)
		}
	}
	return cmds
}

// judgeEach judges each command of an mcp tool as a Bash call; deny beats ask.
func judgeEach(inp preInput, cmds []string, judge func(preInput) pipeline.HookResult) pipeline.HookResult {
	var out pipeline.HookResult
	var contexts []string
	for _, cmd := range cmds {
		event := inp
		event.ToolName, event.ToolInput = "Bash", map[string]any{"command": cmd}
		res := judge(event)
		if res.PermissionDecision != "deny" && stages.HasTemplate(cmd) {
			res.PermissionDecision, res.SystemMessage = "deny", mcpTemplateReason
		}
		if res.PermissionDecision == "deny" && out.PermissionDecision != "deny" ||
			res.PermissionDecision == "ask" && out.PermissionDecision == "" {
			out.PermissionDecision, out.SystemMessage = res.PermissionDecision, res.SystemMessage
		}
		if res.AdditionalContext != "" && !slices.Contains(contexts, res.AdditionalContext) {
			contexts = append(contexts, res.AdditionalContext)
		}
	}
	out.AdditionalContext = strings.Join(contexts, "\n")
	return out
}
