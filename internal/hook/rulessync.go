package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/stages"
)

// rawGitHubBase is a var so tests can aim the rules fetch at httptest.
var rawGitHubBase = "https://raw.githubusercontent.com"

const (
	maxRulesBytes = 4 << 20
	localFileMode = 0o600
)

// rulesChecker validates a rules file with the installed binary. A var so tests
// can stand in for it.
var rulesChecker = func(binary, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), smokeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, "check-rules", path).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", lastLine(msg))
	}
	return nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

var branchPattern = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

func validBranch(b string) bool {
	if !branchPattern.MatchString(b) {
		return false
	}
	for _, part := range strings.Split(b, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// CheckRules loads a rules file merged with its local settings and builds every
// rule's pipeline, so unknown stages and bad arguments fail here.
func CheckRules(path string) error {
	if strings.ToLower(filepath.Ext(path)) == ".json" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var head struct {
			Version int               `json:"version"`
			Pre     []json.RawMessage `json:"pre"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			return fmt.Errorf("parsing %s: %w", path, err)
		}
		if head.Version == 0 || len(head.Pre) == 0 {
			return fmt.Errorf("rules file needs a version and at least one pre rule")
		}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if cfg.UnsupportedVersion {
		return fmt.Errorf("rules config version %d is newer than this binary supports", cfg.Version)
	}
	if err := validateScopes(cfg.Pre); err != nil {
		return err
	}
	for _, set := range []struct {
		kind  string
		rules []config.Rule
	}{{"pre", cfg.Pre}, {"post", cfg.Post}} {
		for _, rule := range set.rules {
			if _, err := stages.BuildPipeline(rule.Pipeline); err != nil {
				return fmt.Errorf("building %s rule %q: %w", set.kind, rule.ID, err)
			}
		}
	}
	return nil
}

// syncRules brings the live rules file up to the repository's. The line says
// what happened; updated is true only when the live file was replaced. A
// non-json live file or a missing repo is not an error: there is nothing to do.
func syncRules(sc config.SelfUpdateConfig, rulesPath string) (line string, updated bool) {
	if rulesPath == "" || sc.Repo == "" {
		return "", false
	}
	live, err := config.ResolvePath(rulesPath)
	if err != nil || strings.ToLower(filepath.Ext(live)) != ".json" {
		return "", false
	}
	if st, err := os.Lstat(live); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return "rules kept: rules file is a symlink", false
	}
	if !validBranch(sc.RulesBranchOrDefault()) {
		return "rules kept: rules_branch is not a valid branch name", false
	}
	changed, err := applyRules(sc, live)
	switch {
	case err != nil:
		return "rules kept: " + firstLine(err.Error()), false
	case changed:
		return "rules updated from " + sc.Repo + ".", true
	}
	return "rules unchanged.", false
}

func applyRules(sc config.SelfUpdateConfig, live string) (bool, error) {
	binary := expandHome(sc.BinaryPath)
	if binary == "" {
		return false, fmt.Errorf("self_update binary_path does not resolve")
	}
	url := fmt.Sprintf("%s/%s/%s/rules.json", strings.TrimRight(rawGitHubBase, "/"), sc.Repo, sc.RulesBranchOrDefault())
	fetched, err := httpGet(url, apiTimeout, maxRulesBytes)
	if err != nil {
		return false, fmt.Errorf("fetching rules: %w", err)
	}
	current, err := os.ReadFile(live)
	if err != nil {
		return false, err
	}
	if bytes.Equal(fetched, current) {
		return false, nil
	}

	local := config.LocalPath(live)
	if err := checkFetched(binary, fetched, local); err != nil {
		return false, fmt.Errorf("the repository rules do not validate: %w", err)
	}
	if err := migrateMachineKeys(current, fetched, local); err != nil {
		return false, fmt.Errorf("moving machine settings to %s: %w", local, err)
	}

	mode := os.FileMode(0o644)
	if st, err := os.Stat(live); err == nil {
		mode = st.Mode().Perm()
	}
	if err := writeFileAtomic(live+".bak."+time.Now().UTC().Format("20060102T150405Z"), current, mode); err != nil {
		return false, fmt.Errorf("backing up: %w", err)
	}
	if err := writeFileAtomic(live, fetched, mode); err != nil {
		return false, fmt.Errorf("replacing: %w", err)
	}
	return true, nil
}

// checkFetched validates the fetched bytes next to a copy of the local
// settings, because the check merges them exactly as a live load would.
func checkFetched(binary string, fetched []byte, local string) error {
	dir, err := os.MkdirTemp("", "claude-hook-engine-rules-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(path, fetched, 0o600); err != nil {
		return err
	}
	if data, err := os.ReadFile(local); err == nil {
		if err := os.WriteFile(config.LocalPath(path), data, 0o600); err != nil {
			return err
		}
	}
	return rulesChecker(binary, path)
}

// migrateMachineKeys writes top-level keys the live file has and the fetched
// one lacks into the local file, so replacing the live file loses nothing. Keys
// the local file already sets win; rules never move.
func migrateMachineKeys(current, fetched []byte, local string) error {
	var cur, fet, loc map[string]json.RawMessage
	if err := json.Unmarshal(current, &cur); err != nil {
		return fmt.Errorf("parsing live rules: %w", err)
	}
	if err := json.Unmarshal(fetched, &fet); err != nil {
		return fmt.Errorf("parsing fetched rules: %w", err)
	}
	mode := os.FileMode(localFileMode)
	if data, err := os.ReadFile(local); err == nil {
		if err := json.Unmarshal(data, &loc); err != nil {
			return fmt.Errorf("parsing %s: %w", local, err)
		}
		if st, err := os.Stat(local); err == nil {
			mode = st.Mode().Perm()
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if loc == nil {
		loc = map[string]json.RawMessage{}
	}
	moved := false
	for k, v := range cur {
		_, inFetched := fet[k]
		_, inLocal := loc[k]
		if k == "pre" || k == "post" || inFetched || inLocal {
			continue
		}
		loc[k] = v
		moved = true
	}
	if !moved {
		return nil
	}
	out, err := json.MarshalIndent(loc, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(local, append(out, '\n'), mode)
}

// writeFileAtomic writes beside the target and renames over it, so a reader
// sees the old file or the new one, never a torn one.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".claude-hook-engine-rules-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	cerr := f.Close()
	if err := errOr(werr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
