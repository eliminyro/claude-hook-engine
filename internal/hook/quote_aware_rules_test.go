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

func TestProductionSSHIAPProxyCommand(t *testing.T) {
	const g = `gcloud compute start-iap-tunnel vm 22 --listen-on-stdin --zone z`
	iap := `-o ProxyCommand='` + g + `'`
	tests := []struct {
		cmd     string
		blocked bool
	}{
		{"ssh " + iap + " vm", false},
		{"ssh -o 'ProxyCommand=" + g + "' vm", false},
		{"ssh -o 'ProxyCommand " + g + "' vm", false},
		{"ssh -oProxyCommand='" + g + "' vm", false},
		{"scp " + iap + " a vm:b", false},
		{"rsync -e \"ssh " + iap + "\" a vm:b", false},
		{"rsync -e \"ssh -o ProxyCommand=evil\" a vm:b", true},
		{"ssh " + iap + " -o StrictHostKeyChecking=no vm", false},
		{"ssh " + iap + " vm ls /tmp/*", false},
		{"scp " + iap + " a vm:/tmp/*.log", false},
		{"ssh -o ProxyCommand='gcloud compute start-iap-tunnel vm 22 --zone=z --project p --listen-on-stdin' vm", false},
		{"ssh -o ProxyCommand='gcloud compute start-iap-tunnel vm 22 --listen-on-stdin --project=p --zone z' vm", false},
		{"ssh -o ProxyCommand='gcloud compute start-iap-tunnel vm 22 --listen-on-stdin --flags-file=/tmp/f' vm", true},
		{"ssh -o ProxyCommand='gcloud compute start-iap-tunnel vm 22 --listen-on-stdin --configuration=x' vm", true},
		{"ssh -o ProxyCommand='gcloud compute start-iap-tunnel vm 22 --listen-on-stdin --zone -x' vm", true},
		{"ssh " + iap + " -o Include=/tmp/c vm", true},
		{"CLOUDSDK_PYTHON=/bin/sh CLOUDSDK_PYTHON_ARGS='-c id' ssh " + iap + " vm", true},
		{"export CLOUDSDK_PYTHON=/tmp/x; ssh " + iap + " vm", true},
		{"env CLOUDSDK_PYTHON=/tmp/x ssh " + iap + " vm", true},
		{"SHELL=/tmp/evil ssh " + iap + " vm", true},
		{"BASH_ENV=/tmp/evil ssh " + iap + " vm", true},
		{"PATH=/tmp/evil:$PATH ssh " + iap + " vm", true},
		{"declare -x X=1; ssh " + iap + " vm", true},
		{"sh -c 'X=1 ssh " + iap + " vm'", true},
		{"X=1; ssh " + iap + " vm", true},
		{"ssh -o 'ProxyCommand==" + g + "' vm", true},
		{"ssh -o 'ProxyCommand= =" + g + "' vm", true},
		{"ssh {-oProxyCommand=id,} vm", true},
		{"ssh {\"-oProxyCommand=id\",} vm", true},
		{"ssh {'-oProxyCommand=id',x} vm", true},
		{"sftp {\"-oProxyCommand=id\",} vm", true},
		{"scp {\"-oProxyCommand=id\",} a vm:b", true},
		{"rsync {\"--rsh=id\",} a vm:b", true},
		{"ssh -o{\"ProxyCommand=id\",} vm", true},
		{"ssh -o {\"ProxyCommand=id\",} vm", true},
		{"git -c {\"core.sshCommand=id\",} fetch", true},
		{"scp \"\"{,-oProxyCommand=id} a vm:b", true},
		{"scp a ''{,-S}id vm:b", true},
		{"rsync \"\"{,-e=id} a vm:b", true},
		{"scp ''* vm:b", true},
		{"ssh -o P* vm", true},
		{"ssh -o Proxy[C]ommand=id vm", true},
		{"ssh -oP* vm", true},
		{"scp -o P* a vm:b", true},
		{"sftp -o P* vm", true},
		{"ssh " + iap + " -o Strict* vm", true},
		{"rsync --rsh=s* a vm:b", true},
		{"rsync -e s* a vm:b", true},
		{"rsync -av --exclude=*.tmp src/ vm:dst/", false},
		{"rsync -av --include=*/ src/ vm:dst/", false},
		{"ssh vm echo {1..300}", true},
		{"ssh x{0..9223372036854775807} vm", true},
		{"ssh x{1..3}{0..9223372036854775806..2} host", true},
		{"ssh x{-9223372036854775808..9223372036854775807} host", true},
		{"ssh host {-oProxyCommand=evil,x}{1..300}", true},
		{"ssh h {9223372036854775806..9223372036854775807}", true},
		{"ssh h -oProxyCommand=id {9223372036854775806..9223372036854775807}", true},
		{"ssh h {1..100000000..-99999999}", true},
		{"ssh h {0..9223372036854775807..-9223372036854775807}", true},
		{"ssh h echo {1..100000000..-99999999}", true},
		{"ssh h {1..300..-200}", true},
		{"ssh h {1..100001}", true},
		{"ssh h {1..10..3}", false},
		{"ssh h x{1..3}{a..c}{x,y}", false},
		{"ssh h {a..z}{a..z}", true},
		{"ssh " + strings.Repeat("{", 30000) + " ls", true},
		{"ssh x" + strings.Repeat("{", 20000) + strings.Repeat("}", 20000) + " ls", true},
		{"ssh " + strings.Repeat("a", 5000) + " ls", false},
		{"ssh x{a,b}" + strings.Repeat("a", 5000) + " ls", true},
		{"ssh h {10..1..-3}", false},
		{"git {-ccore.sshCommand=evil,-cx.y=}{1..200} clone git@h:r", true},
		{"ssh {1..300} vm", true},
		{"ssh -o {1..300} vm", true},
		{"scp {1..300} vm:b", true},
		{"git -c {1..300} fetch", true},
		{"git log {1..300}", true},
		{"ssh vm echo {1..200}", false},
		{"ssh -o{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b} vm", true},
		{"scp *.log host:dst/", true},
		{"ssh vm {-oProxyCommand=id,}", true},
		{"ssh vm *", true},
		{"scp ./*.log host:dst/", false},
		{"rsync -av {a,b} host:dst/", false},
		{"ssh -i ~/.ssh/k{,} vm", false},
		{"scp host:'*.log' .", false},
		{"scp host:*.log .", false},
		{"ssh host ls *", false},
		{"ssh {-oLocalCommand=id,-oPermitLocalCommand=yes} vm", true},
		{"scp {-oProxyCommand=id,} a vm:b", true},
		{"ssh {-oProxyCommand=id,} " + iap + " vm", true},
		{"ssh -o{ProxyCommand=id,} vm", true},
		{"ssh {-o,ProxyCommand=id} vm", true},
		{"rsync -e \"ssh {-oProxyCommand=id,} " + iap + "\" a vm:b", true},
		{"ssh -o* vm", true},
		{"ssh * " + iap + " vm", true},
		{"ssh " + iap + " -o 'Host={a,b}' vm", false},
		{"for PATH in /tmp/evil; do ssh " + iap + " vm; done", true},
		{"read -r PATH <<< /tmp/evil; ssh " + iap + " vm", true},
		{"printf -v PATH /tmp/evil; ssh " + iap + " vm", true},
		{"printf -v HOME /tmp/evil; ssh " + iap + " vm", true},
		{"builtin export CLOUDSDK_PYTHON=/tmp/x; ssh " + iap + " vm", true},
		{"command export CLOUDSDK_PYTHON=/tmp/x; ssh " + iap + " vm", true},
		{"$'export' CLOUDSDK_PYTHON=/tmp/x; ssh " + iap + " vm", true},
		{"sudo CLOUDSDK_PYTHON=/tmp/x ssh " + iap + " vm", true},
		{"sudo ssh " + iap + " vm", true},
		{"timeout 5 ssh " + iap + " vm", true},
		{"mapfile PATH <<< /tmp/evil; ssh " + iap + " vm", true},
		{"let PATH=1; ssh " + iap + " vm", true},
		{"((X=1)); ssh " + iap + " vm", true},
		{"ssh " + iap + " vm | cat", true},
		{"ssh " + iap + " vm && true", true},
		{"ssh " + iap + " vm &", true},
		{"ssh " + iap + " vm > /tmp/o", true},
		{"(ssh " + iap + " vm)", true},
		{"ssh " + iap + " \"$(id)\"", true},
		{"ssh " + iap + " <(id)", true},
		{"GIT_SSH_COMMAND=\"ssh " + iap + "\" git fetch", true},
		{"ssh " + iap + " -o LocalCommand=x vm", true},
		{"ssh " + iap + " -o PermitLocalCommand=yes vm", true},
		{"ssh " + iap + " -o KnownHostsCommand=x vm", true},
		{"ssh -o KnownHostsCommand=x vm", true},
		{"ssh -o ProxyCommand='sh -c x' vm", true},
		{"ssh -o ProxyCommand='" + g + "; sh' vm", true},
		{"ssh -o ProxyCommand='" + g + "=$(id)' vm", true},
		{"ssh -o ProxyCommand='" + g + "\nsh' vm", true},
		{"ssh -o ProxyCommand=evil -o ProxyCommand='" + g + "' vm", true},
		{"ssh " + iap + " -o ProxyCommand=evil vm", true},
		{"ssh -oProxyCommand=evil -oProxyCommand='" + g + "' vm", true},
		{"ssh -o 'ProxyCommand evil' -o 'ProxyCommand " + g + "' vm", true},
		{"ssh -o \"$X\" " + iap + " vm", true},
		{"ssh -o ProxyCommand=evil vm; echo \"ProxyCommand='" + g + "' \"", true},
		{"ssh -o ProxyCommand=evil vm # ProxyCommand=" + g + " ", true},
		{"rsync -e 'ssh -o ProxyCommand=evil' a vm:b # ProxyCommand=" + g + " ", true},
		{"GIT_SSH_COMMAND='ssh -o ProxyCommand=evil' git fetch; echo ProxyCommand=" + g + " ", true},
		{"git -c core.sshCommand='ssh -o ProxyCommand=evil' fetch ProxyCommand=" + g + " ", true},
		{"ssh -F cfg " + iap + " vm", true},
		{"ssh -J jump " + iap + " vm", true},
		{"scp -S evil a vm:b", true},
	}
	for _, tc := range tests {
		d, r := preReason(t, tc.cmd)
		blocked := d == "deny" && (strings.Contains(r, "runs a local program") || strings.Contains(r, "unquoted glob") || strings.Contains(r, "too many words"))
		if strings.HasPrefix(tc.cmd, "ssh -F") || strings.HasPrefix(tc.cmd, "ssh -J") || strings.HasSuffix(tc.cmd, `"$(id)"`) || strings.HasSuffix(tc.cmd, "<(id)") {
			blocked = d != "none" // another rule may ask or deny; the command must not pass
		}
		if blocked != tc.blocked {
			t.Errorf("%q: got %s %q, want blocked=%v", tc.cmd, d, r, tc.blocked)
		}
	}
}
