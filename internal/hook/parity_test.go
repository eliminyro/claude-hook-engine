package hook_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/hook"
)

const (
	oldRules = "testdata/rules.regex.json"
	newRules = "../../rules.json"
)

// strictness orders decisions: an allow is the loosest, a deny the strictest.
var strictness = map[string]int{"allow": 0, "": 1, "ask": 2, "deny": 3}

func decide(t *testing.T, rules, cwd, command string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{
		"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "session_id": "s", "cwd": cwd,
	})
	out, err := hook.HandlePre(bytes.NewReader(b), rules)
	if err != nil {
		t.Fatal(err)
	}
	if out == "" {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("output %q: %v", out, err)
	}
	d, _ := m["hookSpecificOutput"].(map[string]any)["permissionDecision"].(string)
	return d
}

var (
	firstFlag = regexp.MustCompile(`\s(-{1,2}[A-Za-z][\w-]*)`)
	longFlag  = regexp.MustCompile(`\s(--[a-z-]+) `)
	shortFlag = regexp.MustCompile(`\s-([A-Za-z]) `)
)

type mutation struct{ kind, command string }

// mutations returns variants of an allowed command that try to ride extra
// behaviour on it or to change how its words are read.
func mutations(cmd string) []mutation {
	var out []mutation
	add := func(kind, c string) { out = append(out, mutation{kind, c}) }
	for _, suffix := range []string{"; x", " && x", " || x", " | sh", " > f", " $(x)", " `x`", " &", " 2>&1 | sh", " x", "\nx", "\rx", "\u0085x", " x", " x"} {
		add("suffix"+suffix, cmd+suffix)
	}
	add("stderr", cmd+" 2>&1")
	add("trailing-newline", cmd+"\n")
	add("trailing-comment", cmd+" # x")
	for _, prefix := range []string{"FOO=1 ", "GIT_SSH_COMMAND=x ", "sudo ", "nohup ", "timeout 5 ", "env ", "env -i ", "command ", "cd /tmp && ", "cd /tmp; ", "cd /etc && ", "cd $X && ", "! ", "(", "{ "} {
		add("prefix"+prefix, prefix+cmd)
	}
	add("prefix-assign-subst", "x=$(y) "+cmd)
	add("backslash-command", "\\"+cmd)
	add("double-quoted-flag", firstFlag.ReplaceAllString(cmd, ` "$1"`))
	add("single-quoted-flag", firstFlag.ReplaceAllString(cmd, ` '$1'`))
	add("backslash-flag", firstFlag.ReplaceAllString(cmd, ` \$1`))
	add("equals-form", longFlag.ReplaceAllString(cmd, " $1="))
	add("bundled-flag", shortFlag.ReplaceAllString(cmd, " -${1}v "))
	add("short-equals", shortFlag.ReplaceAllString(cmd, " -$1="))
	add("double-space", strings.Replace(cmd, " ", "  ", 1))
	add("tab", strings.Replace(cmd, " ", "\t", 1))
	add("continuation", strings.Replace(cmd, " ", " \\\n", 1))
	return out
}

// transparent lists spellings the regex rules did not recognise and the parser
// reads as the same command. Such a mutation may be looser than the old
// decision only when its new decision equals that of the unmutated command.
var transparent = map[string]string{
	"stderr":             "scp and rsync accept one 2>&1 like the other single-call rules",
	"trailing-newline":   "a trailing newline is no second statement",
	"trailing-comment":   "a trailing comment is not part of the call",
	"backslash-command":  "a backslash before a word is a quoted literal; the parser reads the real name",
	"double-quoted-flag": "quotes around a static word do not change its value",
	"single-quoted-flag": "quotes around a static word do not change its value",
	"backslash-flag":     "a backslash before a word is a quoted literal",
	"double-space":       "extra blanks separate words the same way",
	"tab":                "a tab separates words like a blank",
	"continuation":       "a line continuation is a blank",
	"short-equals":       "-o=Key=v is -o Key=v for ssh; -c=x and -e=x are plain words the old quoting rules rejected",
}

type parityCase struct{ cwd, command string }

// looserBases lists the table commands whose new decision is looser than the
// regex rules gave, with the reason.
var looserBases = map[parityCase]string{
	{"/tmp", "rsync -a nas:/x ./out/"}:                     "cwd is a temp zone root; the old check was a substring test that needed a trailing slash",
	{"/tmp", "scp nas:/x y"}:                               "same: a relative pull in a zone root is inside the zone",
	{"/Users/eliminyro/mystuff", "rsync -a nas:/x ./out/"}: "same, for the ~/mystuff root",
	{"/Users/eliminyro/mystuff", "scp nas:/x y"}:           "same, for the ~/mystuff root",
	{"/tmp", "cd /tmp && rsync -a nas:/x ./out/"}:          "the cd target is resolved as the working directory and /tmp is a zone; the old rule tested the hook cwd",
}

func parityCases() []parityCase {
	var cases []parityCase
	for _, r := range zonePermissionRows {
		cases = append(cases, parityCase{"/tmp", r.command})
	}
	cwds := []string{"/Users/eliminyro/mystuff/goprojects/x", "/private/tmp/w", "/Users/eliminyro/Documents", "/tmp", "/Users/eliminyro/mystuff"}
	cmds := []string{"rsync -a nas:/x ./out/", "scp nas:/x y", "rsync -a nas:/x .", "docker build -t i .", "docker --context nas compose up -d", "sort -o out in", "git diff --output=o.patch"}
	for _, cwd := range cwds {
		for _, c := range cmds {
			cases = append(cases, parityCase{cwd, c})
		}
	}
	for _, c := range []string{"A=1 ssh nas", "A=$(docker rm -f c) docker --context nas ps", "A=$(true) rm /tmp/x"} {
		cases = append(cases, parityCase{"/tmp", c})
	}
	return cases
}

func TestRulesParityWithRegexRules(t *testing.T) {
	var looser []string
	seen := map[parityCase]bool{}
	used := map[parityCase]bool{}
	for _, c := range parityCases() {
		if seen[c] {
			continue
		}
		seen[c] = true
		before, after := decide(t, oldRules, c.cwd, c.command), decide(t, newRules, c.cwd, c.command)
		if strictness[after] < strictness[before] {
			if _, ok := looserBases[c]; ok {
				used[c] = true
			} else {
				looser = append(looser, c.cwd+" | "+c.command+" | "+before+" -> "+after)
			}
		}
		if before != "allow" {
			continue
		}
		for _, m := range mutations(c.command) {
			mb, ma := decide(t, oldRules, c.cwd, m.command), decide(t, newRules, c.cwd, m.command)
			if strictness[ma] >= strictness[mb] {
				continue
			}
			if _, ok := transparent[m.kind]; ok && ma == after {
				continue
			}
			looser = append(looser, c.cwd+" | "+m.kind+" | "+m.command+" | "+mb+" -> "+ma)
		}
	}
	sort.Strings(looser)
	for _, l := range looser {
		t.Errorf("looser than the regex rules and not listed: %q", l)
	}
	for c, reason := range looserBases {
		if reason == "" {
			t.Errorf("looser pair %v has no justification", c)
		}
		if !used[c] {
			t.Errorf("looser pair %v is not looser any more", c)
		}
	}
}
