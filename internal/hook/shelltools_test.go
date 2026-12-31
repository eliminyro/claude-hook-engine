package hook_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/hook"
)

// Shell commands run through tools other than Bash are judged by the Bash rules.
func TestOtherShellToolsAreJudgedLikeBash(t *testing.T) {
	const (
		prod = "../../rules.json"
		ctx  = "mcp__plugin_context-mode_context-mode__ctx_"

		discard  = "Blocked: this git command can destroy uncommitted work or rewrite the default branch (reset --hard, clean -f, force-push to master/main). Ask the user if it is really needed."
		remote   = "This cannot be undone on the remote side."
		useBash  = "Secret templates are not allowed in this tool. Run the command with the Bash tool."
		untrust  = "A secret template would be sent to a host outside the trusted domains. Approving fills the real secret into the command."
		logs     = "docker --context nas logs app --tail 50 2>&1 | tail -20"
		trusted  = "curl -H 'A: {{vault:homelab@common:a}}' https://x.a11s.dev/"
		external = "curl -H 'A: {{vault:homelab@common:a}}' https://example.com"
	)
	unusable := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(unusable, []byte(`{"version": 99, "pre": []}`), 0o644); err != nil {
		t.Fatal(err)
	}
	type in = map[string]any
	tests := []struct {
		name, rules, tool string
		input             in
		decision          string // "" means no output at all
		reason            string // exact, or a fragment when the rules are unusable
		rewritten         in     // nil means no updatedInput
	}{
		{"monitor deny", prod, "Monitor", in{"command": "git reset --hard"}, "deny", discard, nil},
		{"ctx_execute deny", prod, ctx + "execute", in{"language": "shell", "code": "git reset --hard"}, "deny", discard, nil},
		{"unprefixed name", prod, "ctx_execute", in{"language": "bash", "code": "git reset --hard"}, "deny", discard, nil},
		{"other server prefix", prod, "mcp__other__ctx_batch", in{"commands": []any{"git reset --hard"}}, "deny", discard, nil},
		{"ctx_execute ask", prod, ctx + "execute", in{"language": "sh", "code": "kubectl --context x delete ns prod"}, "ask", remote, nil},
		{"batch deny beats an earlier ask", prod, ctx + "batch",
			in{"commands": []any{"kubectl --context x delete ns prod", "git reset --hard"}}, "deny", discard, nil},
		{"batch ask beats a later plain command", prod, ctx + "batch",
			in{"commands": []any{"kubectl --context x delete ns prod", "ls"}}, "ask", remote, nil},
		{"batch ask does not replace an earlier deny", prod, ctx + "batch",
			in{"commands": []any{"git reset --hard", "kubectl --context x delete ns prod"}}, "deny", discard, nil},
		{"foreign Bash is not Bash", prod, "mcp__x__Bash", in{"command": logs}, "", "", nil},
		{"foreign Monitor is not Monitor", prod, "mcp__x__Monitor", in{"command": logs}, "", "", nil},
		{"monitor allow", prod, "Monitor", in{"command": logs}, "allow", "Allowed by hook", nil},
		{"ctx_execute allow is dropped", prod, ctx + "execute", in{"language": "shell", "code": logs}, "", "", nil},
		{"zsh", prod, ctx + "execute", in{"language": "zsh", "code": "git reset --hard"}, "deny", discard, nil},
		{"dash in another case", prod, ctx + "execute", in{"language": "Dash", "code": "git reset --hard"}, "deny", discard, nil},
		{"batch allow is dropped", prod, ctx + "batch", in{"commands": []any{logs}}, "", "", nil},
		{"monitor rewrite", prod, "Monitor", in{"command": external, "timeout_ms": 1000.0, "description": "d"}, "ask", untrust,
			in{"command": `secretctl exec --raw -- 'curl -H '\''A: {{vault:homelab@common:a}}'\'' https://example.com'`,
				"timeout_ms": 1000.0, "description": "d"}},
		{"template through ctx_execute", prod, ctx + "execute", in{"language": "shell", "code": trusted}, "deny", useBash, nil},
		{"template in a batch", prod, ctx + "batch", in{"commands": []any{"ls", external}}, "deny", useBash, nil},
		{"python is untouched", prod, ctx + "execute", in{"language": "python", "code": "git reset --hard"}, "", "", nil},
		{"monitor websocket", prod, "Monitor", in{"ws": in{"url": "wss://example.com"}}, "", "", nil},
		{"empty batch", prod, ctx + "batch", in{"commands": []any{}}, "", "", nil},
		{"commands not an array", prod, ctx + "batch", in{"commands": 1.0}, "", "", nil},
		{"code not a string", prod, ctx + "execute", in{"language": "shell", "code": 1.0}, "", "", nil},
		{"unusable rules ask", unusable, "Monitor", in{"command": "ls"}, "ask", "cannot apply its rules", nil},
		{"unusable rules, monitor template", unusable, "Monitor", in{"command": external}, "deny", "could not be filled in", nil},
		{"unusable rules, ctx template", unusable, ctx + "batch",
			in{"commands": []any{"ls", "secretctl exec --raw -- " + external}}, "deny", useBash, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(in{"tool_name": tc.tool, "tool_input": tc.input, "cwd": "/tmp"})
			if err != nil {
				t.Fatal(err)
			}
			out, err := hook.HandlePre(strings.NewReader(string(body)), tc.rules)
			if err != nil {
				t.Fatal(err)
			}
			if tc.decision == "" {
				if out != "" {
					t.Fatalf("output %s, want none", out)
				}
				return
			}
			var got struct {
				H struct {
					Decision string `json:"permissionDecision"`
					Reason   string `json:"permissionDecisionReason"`
					Input    in     `json:"updatedInput"`
				} `json:"hookSpecificOutput"`
			}
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatalf("output %q: %v", out, err)
			}
			if got.H.Decision != tc.decision {
				t.Errorf("decision %q, want %q (%s)", got.H.Decision, tc.decision, out)
			}
			exact := got.H.Reason == tc.reason
			if tc.rules == unusable {
				exact = strings.Contains(got.H.Reason, tc.reason)
			}
			if !exact {
				t.Errorf("reason %q, want %q", got.H.Reason, tc.reason)
			}
			if !reflect.DeepEqual(got.H.Input, tc.rewritten) {
				t.Errorf("updatedInput %v, want %v", got.H.Input, tc.rewritten)
			}
		})
	}
}
