package hook_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/hook"
)

func preReason(t *testing.T, command string) (decision, reason string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{
		"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "session_id": "s", "cwd": "/tmp",
	})
	out, err := hook.HandlePre(bytes.NewReader(b), "../../rules.json")
	if err != nil {
		t.Fatalf("%q: %v", command, err)
	}
	if out == "" {
		return "none", ""
	}
	var m map[string]map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("%q: %v", command, err)
	}
	d, _ := m["hookSpecificOutput"]["permissionDecision"].(string)
	if _, rewritten := m["hookSpecificOutput"]["updatedInput"]; d == "" && rewritten {
		d = "rewrite"
	}
	r, _ := m["hookSpecificOutput"]["permissionDecisionReason"].(string)
	return d, r
}

// The env-dump rule is judged by its reason text: other rules may also decide.
func TestProductionEnvDumpRule(t *testing.T) {
	const reason = "env dumps the environment"
	tests := []struct {
		cmd  string
		fire bool
	}{
		{"env", true},
		{"env -i", true},
		{"env -u HOME", true},
		{"env -0", true},
		{"sudo env", true},
		{"env | sort", true},
		{"bash -c 'env | sort'", true},
		{"echo \"$(env)\"", true},
		{"env FOO=1 true", false},
		{"grep -E '^\\+.*(SHADER_CACHE|env|--)' file.txt", false},
		{"git commit -m \"dump env | sort [no-task]\"", false},
		{"echo 'a; env; b'", false},
	}
	for _, tc := range tests {
		_, r := preReason(t, tc.cmd)
		if got := strings.Contains(r, reason); got != tc.fire {
			t.Errorf("%q: env-dump fired=%v, want %v (reason %q)", tc.cmd, got, tc.fire, r)
		}
	}
}

// Quoted text no longer trips rules that look at command names, while rules that
// read quoted content (commit message tag, remote commands) still see it.
func TestProductionQuotedText(t *testing.T) {
	tests := []struct {
		cmd      string
		decision string
		reason   string // substring of the reason, when set
	}{
		{"gcloud compute ssh vm --command 'kubectl config use-context prod'", "ask", "active docker or kubectl context"},
		{"docker context use x", "ask", "active docker or kubectl context"},
		{"bash -c 'docker context use x'", "ask", "active docker or kubectl context"},
		{"git commit -m \"chore: launchctl list [no-task]\"", "rewrite", ""},
		{"launchctl list", "ask", "system state"},
		{"git commit -m \"chore: fix the thing\"", "deny", "hilo task"},
		{"ssh nas 'sudo zpool destroy tank'", "ask", "cannot be undone"},
		{"ssh host 'npm publish'", "ask", ""},
		{"ssh host 'gh gist create f'", "ask", ""},
		{"git submodule foreach 'npm publish'", "ask", ""},
		{"git rebase -x 'npm publish' main", "ask", ""},
		{"git -c 'alias.p=!npm publish' p", "ask", ""},
		{"docker exec c sh -c 'npm publish'", "ask", ""},
		{"kubectl --context x exec p -- sh -c 'npm publish'", "ask", ""},
		{"npx -c 'npm publish'", "ask", ""},
		{"make --eval='x:; npm publish' x", "ask", ""},
		{"docker -H 'unix:///Users/me/Library/Application Support/docker.sock' ps", "deny", ""},
		{"DOCKER_HOST='unix:///Users/me/Library/Application Support/docker.sock' docker ps", "deny", ""},
	}
	for _, tc := range tests {
		d, r := preReason(t, tc.cmd)
		if d != tc.decision || !strings.Contains(r, tc.reason) {
			t.Errorf("%q: got %s %q, want %s containing %q", tc.cmd, d, r, tc.decision, tc.reason)
		}
	}
}

// A script payload must not satisfy the match of an allow rule.
func TestProductionVaultAllowIgnoresPayload(t *testing.T) {
	for _, cmd := range []string{
		"sh -c 'vault kv put secret/x a=b; rm -rf ~/mystuff'",
		"bash -c 'vault kv put secret/x a=b'",
	} {
		if d, r := preReason(t, cmd); d == "allow" {
			t.Errorf("%q: allowed (%q)", cmd, r)
		}
	}
}
