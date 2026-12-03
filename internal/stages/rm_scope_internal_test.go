package stages

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

// rmEnv is a throwaway home with a repos root, a temp dir and a repo, so no test touches the real home.
type rmEnv struct {
	home, tmp, root, repo, plain string
	repl                         *strings.Replacer
}

func newRmEnv(t *testing.T) *rmEnv {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &rmEnv{home: base + "/home", tmp: base + "/tmp"}
	e.root = e.home + "/mystuff"
	e.repo = e.root + "/repo"
	e.plain = e.root + "/plain"
	for _, d := range []string{e.repo + "/build", e.plain, e.home + "/.ssh", e.home + "/Downloads", e.tmp} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("git", "init", "-q", e.repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	// A link leading out of the safe place, in a temp dir and inside the repo.
	for _, l := range []string{e.tmp + "/link", e.repo + "/out"} {
		if err := os.Symlink(e.home+"/.ssh", l); err != nil {
			t.Fatal(err)
		}
	}
	e.repl = strings.NewReplacer("@HOME", e.home, "@TD", e.tmp, "@ROOT", e.root, "@REPO", e.repo, "@PLAIN", e.plain)
	return e
}

// rmTestCfg leaves out /tmp, which on Linux holds the test's own directories.
var rmTestCfg = config.StageConfig{Dirs: []string{"$TMPDIR", "~/Downloads"}}

func (e *rmEnv) run(safeOnly bool, cwd, cmd string) (pipeline.StageResult, *pipeline.PipelineContext) {
	ctx := &pipeline.PipelineContext{
		ToolInput: map[string]any{"command": e.repl.Replace(cmd)},
		Bag:       map[string]any{"cwd": e.repl.Replace(cwd)},
		Result:    &pipeline.HookResult{},
	}
	s := newRmScope(rmTestCfg, safeOnly)
	s.home, s.tmp = e.home, e.tmp
	res, _ := s.Run(ctx)
	return res, ctx
}

// decide mirrors the two rules: the ask rule first, then the allow rule.
func (e *rmEnv) decide(cwd, cmd string) string {
	if r, _ := e.run(false, cwd, cmd); r == pipeline.Continue {
		return "ask"
	}
	if r, _ := e.run(true, cwd, cmd); r == pipeline.Continue {
		return "allow"
	}
	return "none"
}

func TestRmScopeDecisions(t *testing.T) {
	e := newRmEnv(t)
	for _, c := range []struct{ want, cwd, cmd string }{
		// Plain deletions strictly inside a repo, a temp dir or Downloads.
		{"allow", "@REPO", "rm -rf build"},
		{"allow", "@REPO", "rm -f build/b.txt"},
		{"allow", "@REPO", "rm -rf ./build"},
		{"allow", "@HOME", "rm -rf @TD/x"},
		{"allow", "@HOME", "rm -rf ~/Downloads/x"},
		{"allow", "@REPO", "find build -type f -maxdepth 2 -name foo.pyc -empty -delete"},
		{"allow", "@REPO", "rm -- -x"},
		{"allow", "@TD", "rm link"}, // the link itself, not its target
		// Outside the places, or the place itself.
		{"ask", "@HOME", "rm -rf @REPO"},
		{"ask", "@REPO", "rm -rf .git/x"},
		{"ask", "@REPO", "rm ../x"},
		{"ask", "@HOME", "rm -rf ~/mystuff"},
		{"ask", "@HOME", "rm ~/.config/x"},
		{"ask", "@HOME", "rm -rf @PLAIN/x"},
		{"ask", "@HOME", "rm -rf @TD"},
		{"ask", "@HOME", "rm -rf ~/Downloads"},
		{"ask", "@REPO", "rm -rf out/"},
		{"ask", "@REPO", "rm out/x"},
		{"ask", "@REPO", "rm -rf .GIT"},
		{"ask", "@HOME", "rm -rf ~/MyStuff/repo"}, // the repo root in other case
		{"ask", "@HOME", "find @REPO/.GIT -delete"},
		{"ask", "@REPO", "rm x -rf"},
		{"ask", "@HOME", "rm @TD/a -- @TD/b"},
		{"ask", "@HOME", "find @REPO -delete"},
		{"ask", "@HOME", "find /etc -name x -delete"},
		// Anything past the narrow shape.
		{"ask", "@REPO", "cd build && rm y"},
		{"ask", "@REPO", "rm -rf build/*"},
		{"ask", "@REPO", `rm "$TMPDIR/x"`},
		{"ask", "@REPO", "rm x; ls"},
		{"ask", "@REPO", "rm x && make"},
		{"ask", "@REPO", "rm x && rm -rf build"}, // chains are split into units before the stage runs
		{"ask", "@REPO", "rm x &"},
		{"ask", "@REPO", "A=$(true) rm x"},
		{"ask", "@REPO", "rm 'x"},
		{"ask", "@REPO", "for f in a b; do rm $f; done"},
		{"ask", "@REPO", "sudo rm x"},
		{"ask", "@REPO", "ls | xargs rm"},
		{"ask", "@REPO", "bash -c 'rm x'"},
		{"ask", "@REPO", "=rm x"},
		{"ask", "@REPO", "caffeinate rm x"},
		{"ask", "@REPO", `eval r"m" x`},
		{"ask", "@REPO", "echo rm x | sh"},
		{"ask", "@REPO", "echo rm x | bash --norc"},
		{"ask", "@REPO", "watch rm x"},
		{"ask", "@REPO", "echo $(rm x)"},
		{"ask", "@REPO", "find . -exec rm {} \\;"},
		{"ask", "@REPO", "find build -name '*.pyc' -delete"},
		{"ask", "@REPO", "docker exec c rm -rf /data"},
		{"ask", "@REPO", `docker exec "$C" rm x`},
		{"ask", "@REPO", "kubectl exec p -- rm -rf /data"},
		{"ask", "@REPO", `$'r\x6d' x`},
		{"ask", "@REPO", "$DIR/RM -rf /etc"},
		{"ask", "@REPO", "RM -rf /etc/x"},
		{"ask", "@REPO", "$DIR/r? -rf /etc"},
		{"ask", "@REPO", "{rm,-rf,/etc/x}"},
		{"ask", "@REPO", "$DIR/{rm,-rf,/etc/x}"},
		{"ask", "@REPO", "$X -rf /etc"},
		{"ask", "@REPO", "$(which rm) -rf /etc"},
		// No deletion, no decision.
		{"none", "@REPO", "$TMPDIR/che check-rules rules.json"},
		{"none", "@REPO", `"$GOBIN/golangci-lint" run`},
		{"none", "@REPO", "ls"},
		{"none", "@REPO", "[ -d /etc ]"},
		{"none", "@REPO", "[ -f x ] && echo y"},
		{"none", "@REPO", "'*' x"},
		{"none", "@REPO", "git rm x"},
		{"none", "@REPO", "echo rm"},
		{"none", "@REPO", "echo hi | sh"},
		{"none", "@REPO", "command -v rm"},
		{"none", "@REPO", "find . -name x"},
		{"none", "@REPO", "docker exec c ls /data"},
	} {
		if got := e.decide(c.cwd, c.cmd); got != c.want {
			t.Errorf("want=%s got=%s cwd=%s cmd=%q", c.want, got, c.cwd, c.cmd)
		}
	}
}

func TestRmScopeMessage(t *testing.T) {
	e := newRmEnv(t)
	for _, c := range []struct{ cmd, want string }{
		{"rm build @TD/ok ~/.config/x", "~/.config/x"},
		{"sudo rm x", "command is not a plain deletion"},
	} {
		_, ctx := e.run(false, "@REPO", c.cmd)
		if got := ctx.Bag["rm_unsafe"]; got != c.want {
			t.Errorf("%q: rm_unsafe=%q want %q", c.cmd, got, c.want)
		}
	}
}
