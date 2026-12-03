package stages

import (
	"reflect"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func runSingle(t *testing.T, extra map[string]any, cmd, cwd string) (*mainCall, bool) {
	t.Helper()
	s := mustBuild(t, singleCallCfg(extra))
	ctx := newTestCtx(cmd, cwd)
	res, err := s.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mc, _ := ctx.Bag[singleCallKey].(*mainCall)
	return mc, res == pipeline.Continue
}

var singleCallAccepted = []string{
	"docker ps",
	"docker ps 2>&1",
	"docker ps 2>/dev/null", "docker ps >/dev/null", "docker ps &>/dev/null", "docker ps 2>&1 >/dev/null",
	"docker ps 2>&1 | tail -20",
	"kubectl get pods | sort -r | head",
	"kubectl get pods | head -n 5",
	"kubectl get pods | tail -20",
	"kubectl get pods | grep 'foo$'",
	"kubectl get pods | grep -e a -e b",
	"kubectl get pods | grep -A 3 --color=auto x",
	"kubectl get pods | cut -d, -f1,2",
	"kubectl get pods | jq -r .items",
	"kubectl get pods | wc -l",
	"docker ps | column -t",
	"cd /tmp && docker ps",
	"cd /a && cd b && docker ps",
	"timeout 5 docker ps",
	"docker ps # note",
	"docker run -v 'x\ny' img",
	"ls *",
}

func TestSingleCallAccepts(t *testing.T) {
	for _, cmd := range singleCallAccepted {
		if _, ok := runSingle(t, map[string]any{"wrappers": []string{"timeout"}}, cmd, "/h"); !ok {
			t.Errorf("%q: want Continue", cmd)
		}
	}
}

func TestSingleCallRejects(t *testing.T) {
	rejected := []string{
		"docker ps; ls", "docker ps\nls", "docker ps && ls", "docker ps || ls", "cd x; docker ps",
		"docker ps &", "! docker ps", "coproc docker ps", "(docker ps)", "{ docker ps; }", "if true; then docker ps; fi",
		"docker ps > f", "docker ps 2>&1 2>&1", "docker ps 2>/dev/null >f", "docker ps >>/dev/null", "docker ps 3>/dev/null",
		"docker ps </dev/null", "docker ps 2>/dev/null$X", "docker ps | head >/dev/null", "docker ps <<EOF\nx\nEOF", "docker ps <<< x",
		"docker ps $(id)", "docker ps `id`", "docker $X ps", "docker ps \"$X\"", "docker ps $((1+1))", "docker ps <(x)",
		"docker ps $'a'", "FOO=1 docker ps", "docker ps\rls", "docker ps ls",
		"d*ker ps", "=docker ps", "docker ps ~root", "cd $X && docker ps", "cd -P /a && docker ps", "cd /a b && docker ps",
		"docker ps | sh", "docker ps |& head", "docker ps | head file", "docker ps | grep a b", "docker ps | grep -f x",
		"docker ps | grep", "docker ps | head -n x", "docker ps | jq env", "docker ps | jq input_filename",
		"docker ps | sort -o x", "docker ps | cut -f", "docker ps | cut -d abc -f1", "docker ps | tail -n +5",
		"docker ps | head -- x", "docker ps | head *", "docker ps | evil", "docker ps | head > f", "docker ps | head | evil",
		"docker ps | grep --color=Auto x", "docker ps | grep --regexp=x",
	}
	for _, cmd := range rejected {
		if _, ok := runSingle(t, nil, cmd, "/h"); ok {
			t.Errorf("%q: want Skip", cmd)
		}
	}
}

func TestSingleCallWrappersAndEnv(t *testing.T) {
	if mc, ok := runSingle(t, map[string]any{"wrappers": []string{"timeout"}}, "timeout -s KILL 5 docker ps", ""); !ok || mc.call.name != "docker" {
		t.Errorf("timeout must be stripped to the inner call, got %+v", mc)
	}
	if mc, ok := runSingle(t, nil, "sudo docker ps", ""); !ok || mc.call.name != "sudo" {
		t.Errorf("an unlisted wrapper stays the main call, got %+v", mc)
	}
	if _, ok := runSingle(t, map[string]any{"wrappers": []string{"timeout"}}, "timeout $T docker ps", ""); ok {
		t.Error("a dynamic wrapper argument must be rejected")
	}
	env := map[string]any{"env": []string{"LANG"}}
	if _, ok := runSingle(t, env, "LANG=C docker ps", ""); !ok {
		t.Error("a listed assignment must pass")
	}
	for _, cmd := range []string{"PATH=/x docker ps", "LANG=$X docker ps", "LANG=C PATH=/x docker ps"} {
		if _, ok := runSingle(t, env, cmd, ""); ok {
			t.Errorf("%q: want Skip", cmd)
		}
	}
}

func TestSingleCallEffectiveCwd(t *testing.T) {
	cases := []struct{ cmd, cwd, want string }{
		{"docker ps", "/h", "/h"},
		{"cd /a && cd b && docker ps", "/h", "/a/b"},
		{"cd sub && docker ps", "/h", "/h/sub"},
		{"cd sub && docker ps", "", ""},
		{"cd /a/../b && docker ps", "/h", "/b"},
	}
	for _, c := range cases {
		mc, ok := runSingle(t, nil, c.cmd, c.cwd)
		if !ok || mc.cwd != c.want {
			t.Errorf("%q in %q: cwd %v, want %q", c.cmd, c.cwd, mc, c.want)
		}
	}
	st := mustBuild(t, singleCallCfg(nil)).(*singleCallStage)
	st.home = "/home/u"
	ctx := newTestCtx("cd ~/x && docker ps", "/h")
	if res, _ := st.Run(ctx); res != pipeline.Continue || ctx.Bag[singleCallKey].(*mainCall).cwd != "/home/u/x" {
		t.Error("~ in a cd prefix must expand to the home directory")
	}
}

func TestSingleCallPrefixNeedsConfig(t *testing.T) {
	s := mustBuild(t, withCfg("single-call", nil))
	if res, _ := s.Run(newTestCtx("cd /a && ls", "")); res != pipeline.Skip {
		t.Error("cd prefix is off unless configured")
	}
	if res, _ := s.Run(newTestCtx("ls 2>&1", "")); res != pipeline.Skip {
		t.Error("2>&1 is off unless configured")
	}
}

// An accepted command, printed and parsed again, must still be one call with the same words.
func TestSingleCallSurvivesPrintAndReparse(t *testing.T) {
	for _, cmd := range singleCallAccepted {
		first, ok := runSingle(t, map[string]any{"wrappers": []string{"timeout"}}, cmd, "/h")
		if !ok {
			t.Fatalf("%q: not accepted", cmd)
		}
		var b strings.Builder
		if err := syntax.NewPrinter().Print(&b, parseShell(cmd).file); err != nil {
			t.Fatal(err)
		}
		second, ok := runSingle(t, map[string]any{"wrappers": []string{"timeout"}}, b.String(), "/h")
		if !ok || !reflect.DeepEqual(argvOf(first.call), argvOf(second.call)) || first.cwd != second.cwd {
			t.Errorf("%q printed as %q: accepted=%v, argv %v vs %v", cmd, b.String(), ok, argvOf(first.call), argvOf(second.call))
		}
	}
}

func TestSingleCallBuildErrors(t *testing.T) {
	bad := []map[string]any{
		{"wrappers": []string{"nonesuch"}},
		{"filters": []string{"nospec"}},
		{"typo_key": true},
	}
	for _, w := range bad {
		cfg := singleCallCfg(nil)
		cfg.With = w
		if _, err := Build(cfg); err == nil {
			t.Errorf("with %v: expected a build error", w)
		}
	}
}

func TestMainScopeNeedsSingleCallInTheRule(t *testing.T) {
	zone := map[string]any{"zones": []string{"/tmp"}, "scope": "main", "select": []map[string]any{{"call": []string{"git diff"}, "flags": []string{"--output"}}}}
	if _, err := BuildPipeline([]config.StageConfig{withCfg("path-zone", zone)}); err == nil {
		t.Error("path-zone with main scope and no single-call must not build")
	}
	if _, err := BuildPipeline([]config.StageConfig{singleCallCfg(nil), withCfg("path-zone", zone)}); err != nil {
		t.Errorf("with a single-call first it must build: %v", err)
	}
	if _, err := BuildPipeline([]config.StageConfig{withCfg("cli-args", map[string]any{"command": "docker"})}); err == nil {
		t.Error("cli-args defaults to main scope and needs a single-call")
	}
}

func TestUnknownWrapperStage(t *testing.T) {
	hits := []string{`sudo "$X" cat f`, "nice -n 5 $(echo rm) ls", `env "$X" cat`, `timeout 5 "$X" cat`, "sudo --bogus x reboot",
		"sudo `id` ls", "env -Z ls", "xargs $X"}
	misses := []string{"sudo cat f", "ls $X", "$X ls", "sudo -u root cat", "timeout 5 cat"}
	s := mustBuild(t, withCfg("unknown-wrapper", nil))
	for _, cmd := range hits {
		if res, _ := s.Run(newTestCtx(cmd, "")); res != pipeline.Continue {
			t.Errorf("%q: want Continue", cmd)
		}
	}
	for _, cmd := range misses {
		if res, _ := s.Run(newTestCtx(cmd, "")); res != pipeline.Skip {
			t.Errorf("%q: want Skip", cmd)
		}
	}
}

func TestParsesStage(t *testing.T) {
	cases := []struct {
		cmd    string
		negate bool
		want   pipeline.StageResult
	}{
		{"ls -la", false, pipeline.Continue},
		{"ls &&", false, pipeline.Skip},
		{"ls &&", true, pipeline.Continue},
		{"ls -la", true, pipeline.Skip},
	}
	for _, c := range cases {
		cfg := withCfg("parses", nil)
		cfg.Negate = c.negate
		if res, _ := mustBuild(t, cfg).Run(newTestCtx(c.cmd, "")); res != c.want {
			t.Errorf("%q negate=%v: got %d, want %d", c.cmd, c.negate, res, c.want)
		}
	}
}
