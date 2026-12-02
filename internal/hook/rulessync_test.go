package hook

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
)

// TestMain keeps every test off the real raw.githubusercontent.com.
func TestMain(m *testing.M) {
	rawGitHubBase = "http://127.0.0.1:1"
	os.Exit(m.Run())
}

type rulesFixture struct {
	live    string
	local   string
	cfg     config.SelfUpdateConfig
	checked *[]string
}

// newRulesFixture serves `remote` as the repo's rules.json and writes `current`
// as the live file. check is the fake installed binary.
func newRulesFixture(t *testing.T, current, remote string, check func(path string) error) rulesFixture {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+testRepo+"/master/rules.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(remote))
	}))
	t.Cleanup(srv.Close)
	prevBase, prevCheck := rawGitHubBase, rulesChecker
	rawGitHubBase = srv.URL
	var seen []string
	rulesChecker = func(binary, path string) error {
		seen = append(seen, path)
		return check(path)
	}
	t.Cleanup(func() { rawGitHubBase, rulesChecker = prevBase, prevCheck })

	dir := t.TempDir()
	live := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(live, []byte(current), 0o640); err != nil {
		t.Fatal(err)
	}
	return rulesFixture{
		live: live, local: config.LocalPath(live), checked: &seen,
		cfg: config.SelfUpdateConfig{Repo: testRepo, BinaryPath: installedBinary(t)},
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func ok(string) error { return nil }

func TestSyncRules_UnchangedTouchesNothing(t *testing.T) {
	f := newRulesFixture(t, `{"pre":[]}`, `{"pre":[]}`, ok)
	line, updated := syncRules(f.cfg, f.live)
	if updated || !strings.Contains(line, "unchanged") {
		t.Errorf("got %q, updated=%v", line, updated)
	}
	if len(*f.checked) != 0 {
		t.Error("identical bytes must not run the checker")
	}
	if _, err := os.Stat(f.live + ".bak"); err == nil {
		t.Error("no backup for an unchanged file")
	}
}

func TestSyncRules_ValidReplacesWithBackupAndKeepsMode(t *testing.T) {
	f := newRulesFixture(t, `{"pre":[]}`, `{"pre":[{"id":"new"}]}`, ok)
	line, updated := syncRules(f.cfg, f.live)
	if !updated {
		t.Fatalf("expected replacement, got %q", line)
	}
	if got := readFile(t, f.live); got != `{"pre":[{"id":"new"}]}` {
		t.Errorf("live = %q", got)
	}
	baks, _ := filepath.Glob(f.live + ".bak.*")
	if len(baks) != 1 {
		t.Fatalf("want one timestamped backup, got %v", baks)
	}
	if got := readFile(t, baks[0]); got != `{"pre":[]}` {
		t.Errorf("backup = %q", got)
	}
	if st, _ := os.Stat(f.live); st.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, want 0640", st.Mode().Perm())
	}
}

func TestSyncRules_InvalidKeepsLiveFile(t *testing.T) {
	f := newRulesFixture(t, `{"pre":[]}`, `{"pre":[{"id":"x"}]}`, func(string) error { return errors.New("unknown stage \"zap\"") })
	line, updated := syncRules(f.cfg, f.live)
	if updated || !strings.HasPrefix(line, "rules kept:") || !strings.Contains(line, "zap") {
		t.Errorf("got %q, updated=%v", line, updated)
	}
	if got := readFile(t, f.live); got != `{"pre":[]}` {
		t.Errorf("live file changed: %q", got)
	}
	if _, err := os.Stat(f.local); err == nil {
		t.Error("a rejected sync must not write the local file")
	}
}

func TestSyncRules_MigratesMachineKeysBeforeReplacing(t *testing.T) {
	live := `{"pre":[],"memory_mcp":{"url":"u"},"self_update":{"repo":"o/r"},"journal":{"enabled":true}}`
	f := newRulesFixture(t, live, `{"pre":[{"id":"new"}],"journal":{}}`, ok)
	// A key already in the local file must not be overwritten by the live one.
	if err := os.WriteFile(f.local, []byte(`{"self_update":{"repo":"local/r"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, updated := syncRules(f.cfg, f.live); !updated {
		t.Fatal("expected replacement")
	}
	cfg, err := config.Load(f.live)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MemoryMCP.URL != "u" {
		t.Errorf("memory_mcp lost in the replace: %+v", cfg.MemoryMCP)
	}
	if cfg.SelfUpdate.Repo != "local/r" {
		t.Errorf("local self_update must win; got %q", cfg.SelfUpdate.Repo)
	}
	if cfg.Journal.Enabled {
		t.Error("journal exists in the fetched file, so it must not migrate")
	}
	if strings.Contains(readFile(t, f.local), `"pre"`) {
		t.Error("rules must never move to the local file")
	}
}

func TestSyncRules_MigrationCreatesLocalFileWithPrivateMode(t *testing.T) {
	f := newRulesFixture(t, `{"pre":[],"memory_mcp":{"url":"u"}}`, `{"pre":[]}`, ok)
	syncRules(f.cfg, f.live)
	st, err := os.Stat(f.local)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("local mode = %v, want 0600", st.Mode().Perm())
	}
}

func TestSyncRules_MigrationKeepsExistingLocalMode(t *testing.T) {
	f := newRulesFixture(t, `{"pre":[],"memory_mcp":{"url":"u"}}`, `{"pre":[]}`, ok)
	if err := os.WriteFile(f.local, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.local, 0o644); err != nil {
		t.Fatal(err)
	}
	syncRules(f.cfg, f.live)
	if st, _ := os.Stat(f.local); st.Mode().Perm() != 0o644 {
		t.Errorf("local mode = %v, want the existing 0644 kept", st.Mode().Perm())
	}
}

func TestSyncRules_HTTPErrorKeepsLiveFile(t *testing.T) {
	f := newRulesFixture(t, `{"pre":[]}`, `x`, ok)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"pre":[{"id":"new"}]}`))
	}))
	t.Cleanup(srv.Close)
	rawGitHubBase = srv.URL
	line, updated := syncRules(f.cfg, f.live)
	if updated || !strings.HasPrefix(line, "rules kept:") || !strings.Contains(line, "fetching rules") {
		t.Errorf("got %q, updated=%v", line, updated)
	}
	if got := readFile(t, f.live); got != `{"pre":[]}` {
		t.Errorf("live file changed: %q", got)
	}
}

func TestSyncRules_BadBranchIsSkipped(t *testing.T) {
	for _, branch := range []string{"../x", "a/../b", "a b", "a?b"} {
		f := newRulesFixture(t, `{"pre":[]}`, `{"pre":[{"id":"n"}]}`, ok)
		f.cfg.RulesBranch = branch
		line, updated := syncRules(f.cfg, f.live)
		if updated || !strings.Contains(line, "rules_branch") {
			t.Errorf("branch %q: got %q, updated=%v", branch, line, updated)
		}
	}
}

func TestSyncRules_SymlinkedLiveFileIsSkipped(t *testing.T) {
	f := newRulesFixture(t, `{"pre":[]}`, `{"pre":[{"id":"n"}]}`, ok)
	target := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(target, []byte(`{"pre":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.live); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, f.live); err != nil {
		t.Fatal(err)
	}
	line, updated := syncRules(f.cfg, f.live)
	if updated || !strings.Contains(line, "rules file is a symlink") {
		t.Errorf("got %q, updated=%v", line, updated)
	}
	if st, _ := os.Lstat(f.live); st.Mode()&os.ModeSymlink == 0 {
		t.Error("symlink was replaced")
	}
}

func TestSyncRules_BackupNeverOverwritesEarlierOne(t *testing.T) {
	f := newRulesFixture(t, `{"pre":[]}`, `{"pre":[{"id":"n"}]}`, ok)
	if err := os.WriteFile(f.live+".bak", []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	syncRules(f.cfg, f.live)
	if got := readFile(t, f.live+".bak"); got != "old" {
		t.Errorf("existing .bak overwritten: %q", got)
	}
	matches, _ := filepath.Glob(f.live + ".bak.*")
	if len(matches) != 1 {
		t.Errorf("want one timestamped backup, got %v", matches)
	}
}

func TestRulesChecker_ReportsLastLineOfOutput(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "fake")
	script := "#!/bin/sh\necho 'usage: fake check-rules FILE'\necho 'error: bad stage' >&2\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	err := rulesChecker(bin, "rules.json")
	if err == nil || err.Error() != "error: bad stage" {
		t.Errorf("got %v, want the error line", err)
	}
}

func TestSyncRules_ValidatesWithTheLocalFileBeside(t *testing.T) {
	f := newRulesFixture(t, `{"pre":[]}`, `{"pre":[{"id":"new"}]}`, func(path string) error {
		if _, err := os.Stat(config.LocalPath(path)); err != nil {
			return errors.New("local settings missing next to the checked file")
		}
		return nil
	})
	if err := os.WriteFile(f.local, []byte(`{"self_update":{"repo":"o/r"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if line, updated := syncRules(f.cfg, f.live); !updated {
		t.Errorf("got %q", line)
	}
}

func TestSyncRules_NonJSONLiveFileIsSkipped(t *testing.T) {
	f := newRulesFixture(t, "pre: []\n", `{"pre":[]}`, ok)
	yaml := filepath.Join(filepath.Dir(f.live), "rules.yaml")
	if err := os.Rename(f.live, yaml); err != nil {
		t.Fatal(err)
	}
	line, updated := syncRules(f.cfg, filepath.Join(filepath.Dir(f.live), "rules"))
	if line != "" || updated || len(*f.checked) != 0 {
		t.Errorf("yaml live file must be left alone; got %q", line)
	}
}

func TestHandlePre_BrokenLocalFileNamedInFailClosedReason(t *testing.T) {
	live := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(live, []byte(`{"version":2,"pre":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	local := config.LocalPath(live)
	if err := os.WriteFile(local, []byte(`{not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := HandlePre(strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"ls"}}`), live)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "rules.local.json named above") || !strings.Contains(out, local) {
		t.Errorf("reason does not name the local file: %s", out)
	}
}

func TestCheckRules_RejectsUnknownStage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	body := `{"version":2,"pre":[{"id":"bad","tool":"Bash","pipeline":[{"stage":"no-such-stage"}]}]}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	err := CheckRules(path)
	if err == nil || !strings.Contains(err.Error(), "bad") {
		t.Errorf("want an error naming the rule, got %v", err)
	}
}

func TestCheckRules_RejectsEmptyOrUnversioned(t *testing.T) {
	for name, body := range map[string]string{
		"empty object": `{}`,
		"no pre":       `{"version":2,"pre":[]}`,
		"no version":   `{"pre":[{"id":"a","tool":"Bash","pipeline":[]}]}`,
	} {
		path := filepath.Join(t.TempDir(), "rules.json")
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := CheckRules(path); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
