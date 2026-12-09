package stages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
)

func sshFactCfg(match ...string) config.StageConfig {
	return withCfg("ssh-target", map[string]any{
		"match":         match,
		"self_hosts":    []string{"home-mac", "home-mac.*", "localhost", "eliminyros-macbook-pro"},
		"loopback":      true,
		"redirect_keys": []string{"hostname", "proxyjump"},
		"exec_keys":     []string{"proxycommand", "localcommand", "permitlocalcommand", "knownhostscommand"},
	})
}

func TestSSHTargetFacts(t *testing.T) {
	cases := map[string]struct {
		hits   []string
		misses []string
	}{
		"self-host": {
			hits: []string{"ssh home-mac ls", "ssh user@HOME-MAC.local ls", "ssh 127.0.0.1 x", "ssh 2130706433 x", "ssh 0.0.0.0 x",
				"ssh ::1 x", "ssh '[::1]' x", "ssh ::ffff:127.0.0.1 x", "ssh ssh://localhost:22 x", "scp a localhost:/b",
				"rsync -a a eliminyros-macbook-pro:/x", `ssh "$(hostname)" ls`, "ssh $H ls", "scp a $H:/b", "sudo ssh home-mac ls", "sh -c 'ssh home-mac ls'",
				"sftp localhost", "sftp user@home-mac", "sftp -P 22 localhost"},
			misses: []string{"sftp nas", "sftp nas:/x", "ssh nas ls", "ssh 10.0.0.5 x", "scp a nas:/b", "ssh nas 'ssh home-mac ls'", "rsync -a a ./b"},
		},
		"redirect-option": {
			hits: []string{"ssh -J jump nas", "ssh -4J jump nas", "ssh -oProxyJump=j nas", "ssh nas -o hostname=x",
				"ssh -o=ProxyJump=x nas", "scp -J j a nas:/b", "rsync -e 'ssh -J j' a nas:/b", "sudo ssh -J j nas"},
			misses: []string{"ssh nas 'ls -J x'", "ssh -p22 nas", "ssh nas ls -o hostname=x", "rsync -J a nas:/b"},
		},
		"exec-option": {
			hits: []string{"ssh -o ProxyCommand=x nas", "ssh -oProxyCommand=x nas", "ssh -o 'ProxyCommand x' nas",
				"scp -o LocalCommand=x a nas:/b", "ssh -o KnownHostsCommand=x nas", "ssh -o ' ProxyCommand=x' nas", "ssh -o 'ProxyCommand =x' nas", "scp -S /tmp/prog a nas:/b",
				"sftp -S /tmp/prog nas", "sftp -D /tmp/prog nas", "scp -D x a nas:/b",
				"rsync -e 'ssh; evil' a nas:/b", "rsync -e 'sudo ssh' a nas:/b", "rsync -e /tmp/evil a nas:/b", "rsync -e '' a nas:/b",
				"RSYNC_RSH=/tmp/evil rsync a nas:/b", "export RSYNC_RSH=/tmp/evil; rsync a nas:/b", "declare -x RSYNC_RSH=/tmp/evil; rsync a nas:/b",
				"RSYNC_RSH=x; export RSYNC_RSH; rsync a nas:/b", "RSYNC_RSH=x; rsync a nas:/b", "env RSYNC_RSH=evil rsync a nas:/b",
				"env RSYNC_RSH='ssh -o ProxyCommand=x' rsync a nas:/b", "ssh -o 'ProxyCommand\nx' nas", `ssh -o "'ProxyCommand'=x" nas`,
				`ssh -o 'Proxy\Command=x' nas`, "rsync -e 'ssh -o ProxyCommand=x' a nas:/b", "rsync --rsh='ssh -o PermitLocalCommand=yes' a nas:/b",
				"GIT_SSH_COMMAND='ssh -o ProxyCommand=x' git fetch", "env GIT_SSH_COMMAND='ssh -o ProxyCommand=x' git fetch",
				"GIT_SSH=/tmp/evil git fetch", "export GIT_SSH=/tmp/x; RSYNC_RSH=ssh git fetch", "export GIT_SSH_COMMAND=/tmp/evil; git fetch", "GIT_SSH_COMMAND=x; git pull",
				"git -c core.sshCommand='ssh -o ProxyCommand=x' fetch", "git -c core.sshcommand=/tmp/evil fetch",
				"git -ccore.sshCommand='ssh -o LocalCommand=x' fetch"},
			misses: []string{"GIT_SSH_COMMAND='ssh -i /tmp/k' git fetch", "git -c core.sshCommand='ssh -i /tmp/k' fetch",
				"git -c user.name=x commit", "git fetch", "ssh -o BatchMode=yes nas", "ssh nas 'grep ProxyCommand /etc/ssh/ssh_config'", "ssh -S /tmp/sock nas",
				"rsync -e ssh a nas:/b", "rsync -e 'ssh -p 22' a nas:/b", "ssh -o BatchMode=yes nas"},
		},
		"config-file": {
			hits: []string{"ssh -F c nas", "ssh nas -F c", "ssh -p22 nas -F c", `ssh nas "-F" x`, "ssh nas '-F' x", `ssh nas \-F x`,
				`ssh nas ""-F x`, "scp '-F' /tmp/c a nas:/b"},
			misses: []string{"ssh nas ls -F x", "ssh nas 'echo -F'", "rsync -F a nas:/b"},
		},
		"glob-option": {
			hits:   []string{"ssh -o* nas", "ssh * nas", "scp *.log nas:/b", "scp ''* nas:/b", "ssh nas *", "ssh -o *x nas", "rsync -e 'ssh -o*' a nas:/b", "ssh -o{x,y}* nas", "ssh -o P* nas", "ssh -oP* nas", "scp -o Proxy[C]ommand=id a nas:/b", "sftp -o P* nas"},
			misses: []string{"scp ./*.log nas:/b", "ssh nas ls *", "scp nas:*.log .", "scp nas:'*.log' .", "ssh -o 'Host=*' nas", "ssh '*' nas", "rsync --exclude=*.tmp a nas:/b", "rsync --rsh=s* a nas:/b", "rsync --include=*/ a nas:/b", "ssh -o 'P*' nas"},
		},
		"brace-overflow": {
			hits:   []string{"ssh {1..300} nas", "ssh -o {1..300} nas", "scp {1..300} a nas:/b", "git -c {1..300} fetch", "ssh host {-oProxyCommand=evil,x}{1..300}", "git {-ccore.sshCommand=evil,-cx.y=}{1..200} clone git@h:r", "ssh vm echo {1..300}", "git log {1..300}", "ssh x{0..9223372036854775807} nas", "ssh nas {9223372036854775806..9223372036854775807}", "ssh nas {1..300..-200}", "ssh nas {a..z}{a..z}", "ssh " + strings.Repeat("{", 30000) + " ls", "ssh nas {1..100000000..-99999999}", "ssh x{1..3}{0..9223372036854775806..2} nas", "ssh -o{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b} nas"},
			misses: []string{"ssh nas ls {a,b}", "ssh nas echo {1..100}", "git log {1..5}", "ssh nas {1..10..3}", "ssh nas {10..1..-3}", "ssh nas x{1..3}{a..c}{x,y}", "ssh " + strings.Repeat("a", 5000) + " ls"},
		},
		"dynamic-option": {
			hits:   []string{`ssh -o"$X" nas`, "ssh -o $X nas", "ssh -$X nas", `rsync -e "$X" a nas:/b`},
			misses: []string{"ssh $X ls", "ssh nas $X"},
		},
	}
	for fact, c := range cases {
		s := mustBuild(t, sshFactCfg(fact))
		for _, cmd := range c.hits {
			if res, _ := s.Run(newTestCtx(cmd, "/h")); res != 0 {
				t.Errorf("%s: %q should match", fact, cmd)
			}
		}
		for _, cmd := range c.misses {
			if res, _ := s.Run(newTestCtx(cmd, "/h")); res == 0 {
				t.Errorf("%s: %q should not match", fact, cmd)
			}
		}
	}
}

func TestSSHTargetExecAllow(t *testing.T) {
	cfg := func(allow map[string]any) config.StageConfig {
		return withCfg("ssh-target", map[string]any{
			"match": []string{"exec-option"}, "exec_keys": []string{"proxycommand", "localcommand"}, "exec_allow": allow,
		})
	}
	good := map[string]any{"proxycommand": []string{`^ok [a-z]+$`}}
	cases := []struct {
		cmd   string
		allow map[string]any
		hit   bool
	}{
		{"ssh -o 'ProxyCommand=ok abc' nas", good, false},
		{"ssh -o 'ProxyCommand ok abc' nas", good, false},
		{"scp -o 'ProxyCommand=ok abc' a nas:/b", good, false},
		{"ssh -o 'ProxyCommand=ok ABC' nas", good, true},
		{"ssh -o 'ProxyCommand=ok abc' -o 'ProxyCommand=bad' nas", good, true},
		{"ssh -o 'ProxyCommand=bad' -o 'ProxyCommand=ok abc' nas", good, true},
		{"ssh -o 'ProxyCommand=ok abc\nx' nas", map[string]any{"proxycommand": []string{`^ok [a-z\n]+$`}}, true},
		{"ssh -o 'ProxyCommand=ok abc' -o LocalCommand=x nas", good, true},
		{"ssh -o 'ProxyCommand=ok abc' -o \"$X\" nas", good, true},
		{"ssh -o 'ProxyCommand=ok abc' nas", nil, true},
		{"rsync -e \"ssh -o 'ProxyCommand=ok abc'\" a nas:/b", good, false},
		{"rsync -e \"ssh -o 'ProxyCommand=bad'\" a nas:/b", good, true},
		{"rsync -e \"ssh -o 'ProxyCommand=ok abc'\" a nas:/b; ssh -o ProxyCommand=bad nas", good, true},
		{"git -c core.sshCommand=\"ssh -o 'ProxyCommand=ok abc'\" fetch", good, false},
		{"git -c core.sshCommand=\"ssh -o 'ProxyCommand=bad'\" fetch", good, true},
		{"X=1; ssh -o 'ProxyCommand=ok abc' nas", good, true},
		{"ssh -o 'ProxyCommand==ok abc' nas", good, true},
		{"ssh {-oProxyCommand=id,} -o 'ProxyCommand=ok abc' nas", good, true},
		{"ssh -o{ProxyCommand=id,} nas", good, true},
		{"ssh {-o,ProxyCommand=id} nas", good, true},
		{"scp {-oProxyCommand=id,} a nas:/b", good, true},
		{"ssh '{-oProxyCommand=id,}' nas", good, false},
		{"ssh -o 'ProxyCommand=ok abc' nas 'ls *'", good, false},
		{"scp -o 'ProxyCommand=ok abc' a nas:/tmp/*.log", good, false},
		{"X=1 ssh -o 'ProxyCommand=ok abc' nas", good, true},
		{"sudo ssh -o 'ProxyCommand=ok abc' nas", good, true},
		{"ssh -o 'ProxyCommand=ok abc' nas | cat", good, true},
		{"ssh -o 'ProxyCommand=ok abc' nas && true", good, true},
		{"(ssh -o 'ProxyCommand=ok abc' nas)", good, true},
		{"ssh -o 'ProxyCommand=ok abc' nas \"$(id)\"", good, true},
		{"/usr/bin/ssh -o 'ProxyCommand=ok abc' nas", good, true},
	}
	for _, tc := range cases {
		res, _ := mustBuild(t, cfg(tc.allow)).Run(newTestCtx(tc.cmd, "/h"))
		if got := res == 0; got != tc.hit {
			t.Errorf("%q: hit=%v, want %v", tc.cmd, got, tc.hit)
		}
	}
}

func TestSSHTargetOddSeparatorsCountForDenies(t *testing.T) {
	s := mustBuild(t, sshFactCfg("self-host"))
	if res, _ := s.Run(newTestCtx("ssh nas ls ssh home-mac ls", "")); res != 0 {
		t.Error("a self-host call behind an odd separator must match")
	}
}

type allowEnv struct{ zone, other string }

func newAllowEnv(t *testing.T) allowEnv {
	t.Helper()
	zone, other := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(zone, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(zone, "link")); err != nil {
		t.Fatal(err)
	}
	return allowEnv{zone, other}
}

func sshAllowPipe(zone string, push bool) []config.StageConfig {
	return []config.StageConfig{
		singleCallCfg(nil),
		withCfg("ssh-target", map[string]any{
			"match":        []string{"allowed"},
			"hosts":        []string{"nas", "flatbox"},
			"user_pattern": "^[a-z_][a-z0-9_.-]*$",
			"ssh":          map[string]any{"flags": "46qvTtnNC", "value_flags": map[string]string{"-p": "int", "-l": "user"}},
			"scp":          map[string]any{"flags": "rpqCO346v", "value_flags": map[string]string{"-P": "int"}},
			"rsync": map[string]any{"flags": "avzrltpgoDnPhiu", "long": []string{"--progress", "--partial", "--dry-run", "--stats"},
				"push_long": []string{"--delete"}},
			"options": map[string]any{
				"stricthostkeychecking": []string{"yes", "no", "accept-new", "ask", "off"},
				"connecttimeout":        "int", "batchmode": []string{"yes", "no"},
				"forwardagent": []string{"no"}, "userknownhostsfile": []string{"/dev/null"},
			},
			"push":       push,
			"pull_zones": []string{zone},
		}),
	}
}

func TestSSHTargetAllowed(t *testing.T) {
	e := newAllowEnv(t)
	allowed := []string{
		"ssh nas uptime", "ssh -p 22 nas uptime", "ssh -t flatbox sudo shutdown -r now", "ssh nas", "ssh nas -t cmd",
		"ssh -l root nas ls", "ssh root@nas ls", "ssh ssh://nas ls", "ssh nas ls 2>&1 | head -5", "cd /tmp && ssh nas ls",
		"ssh -o StrictHostKeyChecking=no nas ls", "ssh -oStrictHostKeyChecking=no nas ls", "ssh -o 'StrictHostKeyChecking no' nas ls",
		"ssh -o BatchMode=yes -o ConnectTimeout=5 nas ls", "ssh nas 'sudo systemctl restart docker'",
		"scp ./compose.yml nas:/opt/app/", "scp -P 22 -r ./a nas:/b", "scp -o BatchMode=yes a nas:/b", "scp -r a b nas:/c",
		"rsync -avz --delete ./x nas:/opt/", "rsync -a --progress ./x flatbox:/y",
		"scp nas:/x ./out/", "scp -r nas:/a nas:/b ./out", "rsync -a nas:/a nas:/b ./sub/", "scp nas:/x sub/f", "scp nas:/x " + e.zone + "/new",
	}
	for _, cmd := range allowed {
		if !runPipe(t, sshAllowPipe(e.zone, true), cmd, e.zone) {
			t.Errorf("%q: want allowed", cmd)
		}
	}
	refused := []string{
		"ssh evil ls", "ssh NAS ls", "ssh nas -F c", "ssh -J j nas", "ssh -o ProxyCommand=x nas", "ssh -o Foo=bar nas",
		"ssh -o StrictHostKeyChecking=maybe nas", "ssh -i k nas", "ssh -oForwardAgent=yes nas", "ssh -p x nas",
		"ssh -l 'Bad User' nas", "ssh nas *", "ssh $X ls", "ssh -p nas", "ssh -$X nas", "sftp nas", "ssh -S x nas",
		"scp nas:/a flatbox:/b", "scp a nas:/b x", "scp a b", "scp ./a otherhost:/b", "scp nas:/a otherhost:/b", "rsync nas:/x",
		"rsync -e ssh a nas:/b", "rsync -a --exclude x ./a nas:/b", "rsync -avz --delete nas:/x ./out/",
		"scp nas:/x /etc/", "scp nas:/x ../y", "scp nas:/x link/f", "scp nas:/x ./o*", "scp nas:/x $HOME/y",
		"scp -Z a nas:/b", "scp -F c a nas:/b", "scp '-F' /tmp/c a nas:/b",
		"ssh nas ls; ssh nas ls", "FOO=1 ssh nas ls", "ssh nas > f", "sudo ssh nas ls",
	}
	for _, cmd := range refused {
		if runPipe(t, sshAllowPipe(e.zone, true), cmd, e.zone) {
			t.Errorf("%q: want refused", cmd)
		}
	}
}

func TestSSHTargetPullDependsOnWorkingDirectory(t *testing.T) {
	e := newAllowEnv(t)
	if runPipe(t, sshAllowPipe(e.zone, true), "scp nas:/x ./out/", e.other) {
		t.Error("a relative pull from a directory outside the zone must be refused")
	}
	if !runPipe(t, sshAllowPipe(e.zone, true), "cd "+e.zone+" && scp nas:/x ./out/", e.other) {
		t.Error("a cd prefix into the zone must make the relative pull allowed")
	}
	if runPipe(t, sshAllowPipe(e.zone, true), "cd "+e.other+" && scp nas:/x ./out/", e.zone) {
		t.Error("a cd prefix out of the zone must make the relative pull refused")
	}
	if runPipe(t, sshAllowPipe(e.zone, true), "scp nas:/x ./out/", "") {
		t.Error("an unknown working directory must refuse a relative pull")
	}
}

func TestSSHTargetPushNeedsPermission(t *testing.T) {
	e := newAllowEnv(t)
	if runPipe(t, sshAllowPipe(e.zone, false), "scp a nas:/b", e.zone) {
		t.Error("push must be refused when push is off")
	}
	if !runPipe(t, sshAllowPipe(e.zone, false), "scp nas:/b ./a", e.zone) {
		t.Error("pull must still pass when push is off")
	}
}

func TestSSHTargetBuildErrors(t *testing.T) {
	bad := []map[string]any{
		{"match": []string{"nonsense"}},
		{"match": []string{}},
		{"match": []string{"self-host"}, "typo": 1},
		{"match": []string{"exec-option"}, "exec_keys": []string{"a"}, "exec_allow": map[string]any{"b": []string{"x"}}},
		{"match": []string{"exec-option"}, "exec_keys": []string{"a"}, "exec_allow": map[string]any{"a": []string{"["}}},
		{"match": []string{"allowed"}, "user_pattern": "["},
		{"match": []string{"allowed"}, "user_pattern": "^x$", "options": map[string]any{"a": "nonesuch"}},
	}
	for _, w := range bad {
		if _, err := Build(withCfg("ssh-target", w)); err == nil {
			t.Errorf("with %v: expected a build error", w)
		}
	}
	if _, err := BuildPipeline(sshAllowPipe("/tmp", true)[1:]); err == nil {
		t.Error("match allowed without a single-call must not build")
	}
}
