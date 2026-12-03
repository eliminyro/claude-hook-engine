package stages_test

import (
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
	"github.com/eliminyro/claude-hook-engine/internal/stages"
)

// marker is assembled at runtime. Written whole, the deployed strip rule edits
// this file's own fixtures before the test can use them.
var marker = "[no" + "-task]"

func runInvokes(t *testing.T, command string, args []string, negate bool) pipeline.StageResult {
	t.Helper()
	stage, err := stages.Build(config.StageConfig{Stage: "invokes", Args: args, Negate: negate})
	if err != nil {
		t.Fatalf("build invokes: %v", err)
	}
	result, err := stage.Run(newCtx(command))
	if err != nil {
		t.Fatalf("run invokes: %v", err)
	}
	return result
}

func TestInvokesMatchesARealCall(t *testing.T) {
	commands := []string{
		`git commit -m "422 | fix: x"`,
		`cd /tmp/repo && git commit -m "422 | fix: x"`,
		`git add -A && git commit -m "422 | fix: x"`,
	}
	for _, cmd := range commands {
		if got := runInvokes(t, cmd, []string{"git commit"}, false); got != pipeline.Continue {
			t.Errorf("%q: expected Continue, got %d", cmd, got)
		}
	}
}

func TestInvokesSkipsGitGlobalOptions(t *testing.T) {
	commands := []string{
		`git -C /tmp/repo commit --allow-empty -m "422 | fix: x"`,
		`git -C "$W" commit -q --amend --no-edit`,
		`git -c user.name=x commit -m "422 | fix: x"`,
		`git --git-dir=/tmp/repo/.git commit -m "422 | fix: x"`,
		`git --work-tree /tmp/repo --no-pager commit -m "422 | fix: x"`,
		`for d in a b; do git -C ~/w/$d commit -m "422 | fix: x"; done`,
	}
	for _, cmd := range commands {
		if got := runInvokes(t, cmd, []string{"git commit"}, false); got != pipeline.Continue {
			t.Errorf("%q: expected Continue, got %d", cmd, got)
		}
	}
	skips := []string{
		`git -C /tmp/repo log --oneline`,
		`git -C commit log`,
		`echo "git -C /tmp/repo commit -m x"`,
	}
	for _, cmd := range skips {
		if got := runInvokes(t, cmd, []string{"git commit"}, false); got != pipeline.Skip {
			t.Errorf("%q: expected Skip, got %d", cmd, got)
		}
	}
}

func TestInvokesIgnoresQuotedAndHeredocText(t *testing.T) {
	commands := []string{
		`echo "git commit -m 'fix: x'"`,
		`grep -r 'git commit' internal/ | head -5`,
		"python3 - <<'PY'\nprint('git commit -m \"fix: x\"')\nPY",
	}
	for _, cmd := range commands {
		if got := runInvokes(t, cmd, []string{"git commit"}, false); got != pipeline.Skip {
			t.Errorf("%q: expected Skip, got %d", cmd, got)
		}
	}
}

func TestInvokesDistinguishesTheSecondWord(t *testing.T) {
	if got := runInvokes(t, "git checkout -b feat/1-x", []string{"git commit"}, false); got != pipeline.Skip {
		t.Errorf("git checkout must not match the git commit phrase, got %d", got)
	}
	if got := runInvokes(t, "git switch -c feat/1-x", []string{"git checkout", "git switch"}, false); got != pipeline.Continue {
		t.Errorf("git switch must match, got %d", got)
	}
}

func TestInvokesNegate(t *testing.T) {
	if got := runInvokes(t, "ls -la", []string{"git commit"}, true); got != pipeline.Continue {
		t.Errorf("negate must continue when nothing matches, got %d", got)
	}
}

func TestInvokesRequiresArgs(t *testing.T) {
	if _, err := stages.Build(config.StageConfig{Stage: "invokes"}); err == nil {
		t.Fatal("expected an error when no command phrase is given")
	}
	if _, err := stages.Build(config.StageConfig{Stage: "invokes", Prefixes: []string{"mkfs."}}); err != nil {
		t.Fatalf("prefixes alone must be enough: %v", err)
	}
}

func TestInvokesSeesThroughWrappersAndNames(t *testing.T) {
	hits := []string{
		"reboot", "sudo reboot", "sudo -u root reboot", "sudo -n -- reboot", "doas reboot", "/sbin/reboot", `"reboot"`, `\reboot`, "=reboot",
		"'/sbin/reboot'", "nohup reboot", "env FOO=1 reboot", "env -i reboot", "env -u X reboot", "env -S 'reboot now'",
		"timeout 5 reboot", "timeout -s KILL 5 reboot", "timeout --signal=KILL 5 reboot", "nice -n 5 reboot", "nice -5 reboot",
		"time -p reboot", "exec -a x reboot", "command reboot", "stdbuf -oL reboot", "stdbuf -o L reboot", "watch -n 5 reboot",
		"watch 'reboot'", "x; sudo reboot", "echo $(reboot)", "$DIR/reboot", "sudo env X=1 timeout 3 nohup reboot",
		"sh -c 'reboot'", `bash -lc "sudo reboot"`, "sh -o pipefail -c reboot", "eval reboot", `eval "echo x; reboot"`,
		"xargs -n1 reboot", "echo | xargs -I{} sudo reboot", "sshpass -p x reboot", "sh -c \"sh -c 'reboot'\"",
		"ls\rsudo reboot", "ls reboot", "ls\u0085timeout 5 reboot",
		"sudo -Eu root reboot", "timeout -vs KILL 5 reboot", "exec -ca x reboot", "xargs -0n 1 reboot", "env -iu X reboot",
		"nice -n5 reboot", "builtin reboot", "sudo --user root reboot", "sudo --user=root reboot", "sudo --chdir /tmp reboot",
		"sudo --other-user x --close-from 5 reboot", "nice --adjustment 5 reboot", "nice --adjustment=5 reboot",
		"xargs -l reboot cat", "xargs -e reboot cat", "xargs -i reboot", "xargs -l5 reboot", "xargs --max-lines reboot",
		"sudo -h reboot", "sudo --host x reboot", "env -a x reboot", "env --argv0 x reboot",
		"env -P /usr/bin reboot", "env -L x -U y reboot", "timeout --kill-after 5 10 reboot", "watch --interval 5 reboot",
	}
	for _, cmd := range hits {
		if got := runInvokes(t, cmd, []string{"reboot"}, false); got != pipeline.Continue {
			t.Errorf("%q: want Continue", cmd)
		}
	}
	misses := []string{
		"command -v reboot", "command -V reboot", "command -pv reboot", "echo reboot", `echo "sudo reboot"`, "rebooted", "reboot_x",
		"sudo -u reboot ls", "timeout 5 echo reboot", "man reboot", "ssh nas reboot", "sh -c 'echo reboot'", "sh reboot.sh",
		"sudo", "xargs", "$X reboot", "sudo --bogus x reboot", "nice --bogus reboot", "env --bogus reboot", "env -Z reboot",
		"timeout -Z 5 reboot", "sudo $X", "eval echo reboot", "ls\recho reboot", "sh -c 'sh -c \"sh -c \\\"sh -c reboot\\\"\"'",
	}
	for _, cmd := range misses {
		if got := runInvokes(t, cmd, []string{"reboot"}, false); got != pipeline.Skip {
			t.Errorf("%q: want Skip", cmd)
		}
	}
}

func TestInvokesPrefixes(t *testing.T) {
	run := func(cmd string) pipeline.StageResult {
		s, err := stages.Build(config.StageConfig{Stage: "invokes", Prefixes: []string{"mkfs."}})
		if err != nil {
			t.Fatal(err)
		}
		res, _ := s.Run(newCtx(cmd))
		return res
	}
	for _, cmd := range []string{"mkfs.ext4 /dev/x", "sudo /sbin/mkfs.xfs /dev/x", `"mkfs.ext4" x`, "true; mkfs.vfat x", "sh -c 'mkfs.ext4 x'"} {
		if run(cmd) != pipeline.Continue {
			t.Errorf("%q: want Continue", cmd)
		}
	}
	for _, cmd := range []string{"mkfs /dev/x", "echo mkfs.ext4", "ssh nas 'mkfs.ext4 x'", "mkfsx.ext4 y"} {
		if run(cmd) != pipeline.Skip {
			t.Errorf("%q: want Skip", cmd)
		}
	}
}

func TestInvokesMkfsRuleShape(t *testing.T) {
	s, err := stages.Build(config.StageConfig{Stage: "invokes", Args: []string{"mkfs"}, Prefixes: []string{"mkfs."}})
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"mkfs -t ext4 /dev/x", "sudo -Eu root mkfs.ext4 /dev/x", "mkfs.xfs x"} {
		if res, _ := s.Run(newCtx(cmd)); res != pipeline.Continue {
			t.Errorf("%q: want Continue", cmd)
		}
	}
	if res, _ := s.Run(newCtx("echo mkfs")); res != pipeline.Skip {
		t.Error("echo mkfs must Skip")
	}
}

func TestInvokesSkipsDockerAndKubectlGlobalOptions(t *testing.T) {
	cases := []struct {
		cmd     string
		phrases []string
		want    pipeline.StageResult
	}{
		{"docker --context nas cp a b", []string{"docker cp"}, pipeline.Continue},
		{"docker -c nas cp a b", []string{"docker cp"}, pipeline.Continue},
		{"docker --context=nas cp a b", []string{"docker cp"}, pipeline.Continue},
		{"docker -H tcp://x:1 --tls cp a b", []string{"docker cp"}, pipeline.Continue},
		{"podman --config /x cp a b", []string{"podman cp"}, pipeline.Continue},
		{"/usr/bin/docker --context nas cp a b", []string{"docker cp"}, pipeline.Continue},
		{"docker --context nas exec app cp a b", []string{"docker cp"}, pipeline.Skip},
		{"docker --context cp ps", []string{"docker cp"}, pipeline.Skip},
		{"kubectl --context x -n y delete pod a", []string{"kubectl delete"}, pipeline.Continue},
		{"kubectl -v 5 --kubeconfig k delete pod a", []string{"kubectl delete"}, pipeline.Continue},
		{"kubectl -n delete get pods", []string{"kubectl delete"}, pipeline.Skip},
		{"kubectl get pods delete", []string{"kubectl delete"}, pipeline.Skip},
	}
	for _, c := range cases {
		if got := runInvokes(t, c.cmd, c.phrases, false); got != c.want {
			t.Errorf("%q: got %d, want %d", c.cmd, got, c.want)
		}
	}
}

func TestStripTokenTouchesOnlyTheMessage(t *testing.T) {
	stage, err := stages.Build(config.StageConfig{Stage: "strip-token", Patterns: []string{`\s*\` + `[no-task\]`}})
	if err != nil {
		t.Fatalf("build strip-token: %v", err)
	}
	// The marker appears twice: inside the message, and in a trailing comment
	// that is not part of it. Only the first may be removed.
	command := `git commit -m "fix: typo ` + marker + `" # keep ` + marker
	ctx := newCtx(command)

	if _, err := stage.Run(ctx); err != nil {
		t.Fatalf("run strip-token: %v", err)
	}
	got, _ := ctx.ToolInput["command"].(string)
	want := `git commit -m "fix: typo" # keep ` + marker
	if got != want {
		t.Errorf("command = %q, want %q", got, want)
	}
}

func TestStripTokenLeavesAHeredocFixtureAlone(t *testing.T) {
	stage, err := stages.Build(config.StageConfig{Stage: "strip-token", Patterns: []string{`\s*\` + `[no-task\]`}})
	if err != nil {
		t.Fatalf("build strip-token: %v", err)
	}
	// A script that merely quotes a commit command: no -m of its own to rewrite.
	command := "python3 - <<'PY'\ncases = ['x " + marker + "']\nPY"
	ctx := newCtx(command)

	result, err := stage.Run(ctx)
	if err != nil {
		t.Fatalf("run strip-token: %v", err)
	}
	if result != pipeline.Skip {
		t.Fatalf("expected Skip, got %d", result)
	}
	if got := ctx.ToolInput["command"]; got != command {
		t.Errorf("command was rewritten to %q", got)
	}
	if !strings.Contains(ctx.ToolInput["command"].(string), marker) {
		t.Error("the fixture's marker was stripped")
	}
}

func TestStripTokenHandlesAHeredocMessage(t *testing.T) {
	stage, err := stages.Build(config.StageConfig{Stage: "strip-token", Patterns: []string{`\s*\` + `[no-task\]`}})
	if err != nil {
		t.Fatalf("build strip-token: %v", err)
	}
	command := "git commit -m \"$(cat <<'EOF'\nfix: typo " + marker + "\n\nWith a body.\nEOF\n)\""
	ctx := newCtx(command)

	if _, err := stage.Run(ctx); err != nil {
		t.Fatalf("run strip-token: %v", err)
	}
	got, _ := ctx.ToolInput["command"].(string)
	if strings.Contains(got, marker) {
		t.Errorf("marker survived in %q", got)
	}
	if !strings.Contains(got, "fix: typo\n") || !strings.Contains(got, "With a body.") {
		t.Errorf("message body was damaged: %q", got)
	}
}
