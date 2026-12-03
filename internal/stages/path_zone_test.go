package stages

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

var gitOutputSelect = []map[string]any{
	{"call": []string{"git diff", "git log", "git show", "git format-patch"}, "flags": []string{"--output", "--output-directory"}, "chdir_flags": []string{"-C"}},
	{"call": []string{"git format-patch"}, "flags": []string{"-o"}, "chdir_flags": []string{"-C"}},
}

var inplaceSelect = []map[string]any{
	{"call": []string{"sort"}, "flags": []string{"-o", "--output"}},
	{"call": []string{"yq"}, "when_flags": []string{"-i", "--inplace"}, "rooted_words": true},
	{"call": []string{"docker cp", "docker container cp"}, "rooted_words": true},
}

func zoneStage(t *testing.T, zone string, sel []map[string]any, home string) *pathZoneStage {
	t.Helper()
	s := mustBuild(t, withCfg("path-zone", map[string]any{"zones": []string{zone}, "select": sel})).(*pathZoneStage)
	s.env = zoneEnv{home: home, tmp: zone}
	return s
}

func outside(t *testing.T, s *pathZoneStage, cmd, cwd string) bool {
	t.Helper()
	res, err := s.Run(newTestCtx(cmd, cwd))
	if err != nil {
		t.Fatal(err)
	}
	return res == pipeline.Continue
}

func TestPathZoneGitOutput(t *testing.T) {
	zone, elsewhere := t.TempDir(), t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(zone, "link")); err != nil {
		t.Fatal(err)
	}
	s := zoneStage(t, zone, gitOutputSelect, zone)
	cases := []struct {
		cmd, cwd string
		want     bool
	}{
		{"git diff --output=out.txt", zone, false},
		{"git diff --output=out.txt", elsewhere, true},
		{"git diff --output=out.txt", "", true},
		{"git diff --output=/etc/x", zone, true},
		{"git diff --output /etc/x", zone, true},
		{"git diff --output-directory=/etc/x", zone, true},
		{"git diff --output=" + zone + "/new/dir/file", zone, false},
		{"git diff --output=" + strings.ToUpper(zone) + "/x", zone, runtime.GOOS != "darwin"},
		{"c=cd; $c /etc; git diff --output=x", zone, true},
		{`eval "$X"; git diff --output=x`, zone, true},
		{"sudo --chdir /etc git diff --output=x", zone, true},
		{"sudo --user root git diff --output=/etc/x", zone, true},
		{"nice --adjustment 5 git diff --output=/etc/x", zone, true},
		{"env -P /usr/bin git diff --output=/etc/x", zone, true},
		{"builtin cd /etc && git diff --output=x", zone, true},
		{"command cd /etc && git diff --output=x", zone, true},
		{"env -C /etc git diff --output=x", zone, true},
		{"env -iC /etc git diff --output=x", zone, true},
		{"env --chdir=/etc git diff --output=x", zone, true},
		{"sudo -D /etc git diff --output=x", zone, true},
		{"CDPATH=/etc git diff --output=x", zone, true},
		{"export CDPATH=/etc; git diff --output=x", zone, true},
		{`git format-patch -o"$X"`, zone, true},
		{`git format-patch -vo"$X"`, zone, true},
		{"git diff --output=../x", zone, true},
		{"git diff --output=" + zone + "/a/../../x", zone, true},
		{"git diff --output=$X", zone, true},
		{"git diff --output=link/f", zone, true},
		{"git diff --output=~/x", zone, false},
		{"git diff --output=~/x", elsewhere, true},
		{"git diff --output ~/x", elsewhere, false},
		{"git diff --output=~/../x", zone, true},
		{`git diff --output="~/x"`, zone, false},
		{`git diff --output="~/x"`, elsewhere, true},
		{"git diff --output=$HOME/x", elsewhere, false},
		{"git diff --output ${HOME}/x", elsewhere, false},
		{"git diff --output $TMPDIR/x", elsewhere, false},
		{"HOME=/etc git diff --output=$HOME/x", elsewhere, true},
		{"git -C /etc diff --output=x", zone, true},
		{"git -C " + zone + " diff --output=x", elsewhere, false},
		{"git -C \"$W\" diff --output=x", zone, true},
		{"git -C sub log --output=x", zone, false},
		{"git format-patch -o /etc", zone, true},
		{"git format-patch -o out", zone, false},
		{"git format-patch -oout", elsewhere, true},
		{"git log -o /etc", zone, false},
		{"git log --stat", zone, false},
		{"cd /etc && git diff --output=x", zone, true},
		{"echo ok; sudo git diff --output=/etc/x", zone, true},
	}
	for _, c := range cases {
		if got := outside(t, s, c.cmd, c.cwd); got != c.want {
			t.Errorf("%q in %q: outside=%v, want %v", c.cmd, c.cwd, got, c.want)
		}
	}
}

func TestPathZoneInplaceAndCopy(t *testing.T) {
	zone := t.TempDir()
	s := zoneStage(t, zone, inplaceSelect, zone)
	cases := []struct {
		cmd  string
		want bool
	}{
		{"sort -o /etc/x f", true},
		{"sort -o out f", false},
		{"sort --output=/etc/x f", true},
		{"sort -ro /etc/x f", true},
		{"sort -k1 f", false},
		{"cat f | sort -o /etc/x", true},
		{"yq -i '.a=1' /etc/x", true},
		{"yq '.a=1' /etc/x", false},
		{"yq -i '.a=1' x.yml", false},
		{"yq -i '.a=1' ../x", true},
		{"yq --inplace .a=1 ~/x", false},
		{"yq -i .a=1 -- /etc/x", true},
		{"docker --context nas cp app:/x /etc/y", true},
		{"docker cp app:/x ./y", false},
		{"docker container cp ../a app:/x", true},
		{"docker --context nas exec app cp /etc/a /etc/b", false},
		{"docker cp --archive=/etc/x a b", true},
	}
	for _, c := range cases {
		if got := outside(t, s, c.cmd, zone); got != c.want {
			t.Errorf("%q: outside=%v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestHasUnderFoldsCaseOnlyOnDarwin(t *testing.T) {
	if got, want := hasUnder("/Root/x", "/root"), runtime.GOOS == "darwin"; got != want {
		t.Errorf("hasUnder with different case = %v on %s, want %v", got, runtime.GOOS, want)
	}
	if !hasUnder("/root/x", "/root") || hasUnder("/root", "/root") || hasUnder("/rootx/y", "/root") {
		t.Error("hasUnder must accept only strict descendants")
	}
}

func TestPathZoneUnparsableMatchesNothing(t *testing.T) {
	zone := t.TempDir()
	for _, negate := range []bool{false, true} {
		cfg := withCfg("path-zone", map[string]any{"zones": []string{zone}, "select": inplaceSelect})
		cfg.Negate = negate
		if res, _ := mustBuild(t, cfg).Run(newTestCtx("sort -o /etc/x &&", zone)); res != pipeline.Skip {
			t.Errorf("negate=%v: an unparsable command must Skip", negate)
		}
	}
}

func TestPathZoneAllowFormAfterSingleCall(t *testing.T) {
	zone := t.TempDir()
	build := []map[string]any{
		{"call": []string{"docker build", "docker buildx", "docker image build"}, "rooted_words": true},
		{"call": []string{"docker compose"}, "flags": []string{"-f", "--file", "--project-directory"}},
	}
	pipe := func() []config.StageConfig {
		z := withCfg("path-zone", map[string]any{"scope": "main", "zones": []string{zone}, "select": build})
		z.Negate = true
		return []config.StageConfig{singleCallCfg(nil), z}
	}
	cases := []struct {
		cmd, cwd string
		want     bool
	}{
		{"docker build -t img:1 .", zone + "/sub", true},
		{"docker build -t img:1 .", "/etc", false},
		{"docker build sub", "/etc", false},
		{"docker build --file=Dockerfile .", "/etc", false},
		{"docker build /etc", zone, false},
		{"docker build -t x ../y", zone, false},
		{"docker build --file=/etc/Dockerfile .", zone, false},
		{"docker build " + zone + "/ctx", "", true},
		{"docker compose -f /etc/x.yml up", zone, false},
		{"docker compose -f x.yml up", zone, true},
		{"docker compose -f x.yml up", "", false},
		{"cd /etc && docker compose -f x.yml up", zone, false},
		{"cd " + zone + " && docker compose -f x.yml up", "/etc", true},
		{"docker ps", "/etc", true},
	}
	for _, c := range cases {
		if got := runPipe(t, pipe(), c.cmd, c.cwd); got != c.want {
			t.Errorf("%q in %q: allowed=%v, want %v", c.cmd, c.cwd, got, c.want)
		}
	}
}

func TestPathZoneBuildErrors(t *testing.T) {
	sel := []map[string]any{{"call": []string{"git diff"}, "flags": []string{"--output"}}}
	bad := []map[string]any{
		{"select": sel},
		{"zones": []string{"/tmp"}},
		{"zones": []string{"/tmp"}, "select": sel, "scope": "sideways"},
		{"zones": []string{"/tmp"}, "select": []map[string]any{{"flags": []string{"-o"}}}},
		{"zones": []string{"/tmp"}, "select": sel, "typo": true},
	}
	for _, w := range bad {
		if _, err := Build(withCfg("path-zone", w)); err == nil {
			t.Errorf("with %v: expected a build error", w)
		}
	}
}
