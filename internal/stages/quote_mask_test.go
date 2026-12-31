package stages

import (
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

const (
	envSep    = `(^|[;&|(]\s*)env\s*($|[|;&>])`
	envPipe   = `env\s*\|`
	noTaskTag = `\[no-task\]`
)

func TestCommandRegexQuoteAware(t *testing.T) {
	tests := []struct {
		name    string
		cmd     string
		pattern string
		raw     bool
		want    bool
	}{
		{"grep pattern with pipes around env", `grep -E '^\+.*(SHADER_CACHE|env|--)' file.txt`, envSep, false, false},
		{"rg pattern with env between pipes", `rg 'a|env|b' src`, envSep, false, false},
		{"commit message with separators", `git commit -m "fix; env | sort in docs"`, envSep, false, false},
		{"echo string", `echo "a; env; b"`, envSep, false, false},
		{"ansi-c string", `echo $'a;env;b'`, envSep, false, false},
		{"quoted heredoc body", "git commit -F - <<'EOF'\nsubject\n\nrun; env | sort\nEOF", envSep, false, false},
		{"unquoted heredoc body text", "cat <<EOF\nrun; env | sort\nEOF", envSep, false, false},
		{"plain command still matches", `env | sort`, envSep, false, true},
		{"after a separator still matches", `cd /tmp && env | sort`, envSep, false, true},
		{"command substitution inside double quotes", `echo "$(env | sort)"`, envSep, false, true},
		{"command substitution in unquoted heredoc", "cat <<EOF\n$(env | sort)\nEOF", envSep, false, true},
		{"backticks inside double quotes", "echo \"`env | sort`\"", envPipe, false, true},
		{"bash -c payload", `bash -c 'env | sort'`, envSep, false, true},
		{"sh -c payload after flags", `sh -ec "echo x; env | sort"`, envSep, false, true},
		{"sudo bash -c payload", `sudo bash -c 'env | sort'`, envSep, false, true},
		{"payload nested twice", `bash -c "bash -c 'env | sort'"`, envSep, false, true},
		{"eval payload", `eval 'env | sort'`, envSep, false, true},
		{"env -S payload", `env -S 'env | sort'`, envPipe, false, true},
		{"quoted string piped into a shell", `echo 'env | sort' | bash`, envPipe, false, true},
		{"here-string into a shell", `bash <<< 'env | sort'`, envPipe, false, true},
		{"heredoc into a shell", "bash <<'EOF'\nenv | sort\nEOF", envPipe, false, true},
		{"eval of a variable", `eval "$cmd" 'env | sort'`, envPipe, false, true},
		{"find -exec payload", `find . -exec sh -c 'env | sort' \;`, envPipe, false, true},
		{"unknown command name", `$SHELL -c 'env | sort'`, envPipe, false, true},
		{"unparsable command is matched as written", `echo 'unterminated env | sort`, envPipe, false, true},
		{"plain quoted word stays readable", `kubectl "delete" pod x`, `\bdelete\b`, false, true},
		{"quoted sentence is blanked", `git commit -m "delete the pod"`, `\bdelete\b`, false, false},
		{"raw matches the commit message", `git commit -m "x [no-task]"`, noTaskTag, true, true},
		{"masked does not see the commit message", `git commit -m "x [no-task]"`, noTaskTag, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := runPipe(t, []config.StageConfig{{Stage: "command-regex", Raw: tc.raw, Patterns: []string{tc.pattern}}}, tc.cmd, "/tmp")
			if got != tc.want {
				t.Errorf("command %q pattern %q raw=%v: matched=%v, want %v", tc.cmd, tc.pattern, tc.raw, got, tc.want)
			}
		})
	}
}

func TestCommandRegexQuoteAwareNegate(t *testing.T) {
	// An allow list must not accept a command because an allowed name sits in a string.
	cfg := []config.StageConfig{{Stage: "command-regex", Negate: true, Patterns: []string{`(^|/)curl(\s|$)`}}}
	if !runPipe(t, cfg, `echo "curl x"`, "/tmp") {
		t.Error(`echo "curl x": a quoted curl must not count as the allowed command`)
	}
	if runPipe(t, cfg, `curl -H "a b" x`, "/tmp") {
		t.Error("curl with a quoted argument must still be allowed")
	}
}

func TestDumpsEnv(t *testing.T) {
	tests := []struct {
		cmd  string
		want bool
	}{
		{`env`, true},
		{`env -i`, true},
		{`env -u HOME`, true},
		{`env -0`, true},
		{`env --null`, true},
		{`env FOO=1`, true},
		{`env | sort`, true},
		{`sudo env`, true},
		{`timeout 5 env`, true},
		{`env -S env`, true},
		{`printenv`, true},
		{`bash -c 'env | sort'`, true},
		{`echo "$(env)"`, true},
		{`env FOO=1 make`, false},
		{`env -i FOO=1 make build`, false},
		{`env -u HOME make`, false},
		{`env -S 'ls -l'`, false},
		{`printenv HOME`, false},
		{`grep -E '^\+.*(SHADER_CACHE|env|--)' file.txt`, false},
		{`git commit -m "env | sort"`, false},
		{`echo env`, false},
		{`$'env'`, true},
		{`$'\x65nv' | sort`, true},
		{`find . -maxdepth 0 -exec env \;`, true},
		{`find . -exec sudo printenv +`, true},
		{`env -S ''`, true},
		{`set`, true},
		{`set | grep TOKEN`, true},
		{`export`, true},
		{`export -p`, true},
		{`bash -c 'export -p'`, true},
		{`command export -p`, true},
		{`declare`, true},
		{`declare -x`, true},
		{`typeset -p`, true},
		{`echo 'env' | sh`, true},
		{`set -e`, false},
		{`set -- a`, false},
		{`export FOO=x`, false},
		{`export FOO`, false},
		{`export "$name"`, false},
		{`declare -x FOO=1`, false},
		{`declare -A m`, false},
		{`declare -f`, false},
		{`declare -fp`, false},
		{`typeset -p HOME`, false},
		{`find . -name env -exec cat {} \;`, false},
		{`find . -exec env FOO=1 make \;`, false},
		{`env -S 'ls -l' ''`, false},
		{`echo $'env'`, false},
		{`compgen -v`, false},
	}
	for _, tc := range tests {
		if got := runPipe(t, []config.StageConfig{{Stage: "dumps-env"}}, tc.cmd, "/tmp"); got != tc.want {
			t.Errorf("%q: dumps-env=%v, want %v", tc.cmd, got, tc.want)
		}
	}
}

// firstStageMatches builds the rule and runs only its first stage.
func firstStageMatches(t *testing.T, cfgs []config.StageConfig, cmd string) bool {
	t.Helper()
	built, err := BuildPipeline(cfgs)
	if err != nil {
		t.Fatal(err)
	}
	res, err := built[0].Run(newTestCtx(cmd, "/tmp"))
	if err != nil {
		t.Fatal(err)
	}
	return res == pipeline.Continue
}

func TestCommandRegexAllowRuleIgnoresPayload(t *testing.T) {
	vault := config.StageConfig{Stage: "command-regex", Patterns: []string{`^vault\s+kv\s+put`}}
	for cmd, want := range map[string]bool{
		`vault kv put secret/x a=b`:                   true,
		`sh -c 'vault kv put secret/x a=b; rm -rf ~'`: false,
		`bash -c "vault kv put secret/x a=b"`:         false,
	} {
		if got := firstStageMatches(t, []config.StageConfig{vault, {Stage: "allow"}}, cmd); got != want {
			t.Errorf("%q: allow rule matched=%v, want %v", cmd, got, want)
		}
	}
	if !firstStageMatches(t, []config.StageConfig{vault, {Stage: "deny"}}, `sh -c 'vault kv put x a=b'`) {
		t.Error("a deny rule must still see the payload")
	}
	// a negated stage keeps reading payloads, so a bad flag inside one blocks the allow
	bad := config.StageConfig{Stage: "command-regex", Negate: true, Patterns: []string{`\s-address`}}
	if firstStageMatches(t, []config.StageConfig{bad, {Stage: "allow"}}, `sh -c 'vault -address x'`) {
		t.Error("a bad flag in a payload must stop the allow")
	}
}

func TestCommandRegexIndirectRunnersStayRaw(t *testing.T) {
	for _, cmd := range []string{
		`ssh host 'npm publish'`,
		`git submodule foreach 'npm publish'`,
		`git rebase -x 'npm publish' main`,
		`git rebase --exec='npm publish' main`,
		`git -c 'alias.p=!npm publish' p`,
		`docker exec c sh -c 'npm publish'`,
		`kubectl exec p -- sh -c 'npm publish'`,
		`npx -c 'npm publish'`,
		`make --eval='x:; npm publish' x`,
		`fish -c 'npm publish'`,
		`busybox sh -c 'npm publish'`,
		`trap 'npm publish' EXIT`,
	} {
		if !runPipe(t, []config.StageConfig{{Stage: "command-regex", Patterns: []string{`npm\s+publish`}}}, cmd, "/tmp") {
			t.Errorf("%q: quoted publish was hidden by masking", cmd)
		}
	}
}
