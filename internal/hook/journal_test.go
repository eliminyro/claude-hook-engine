package hook

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eliminyro/claude-hook-engine/internal/config"
)

func entry(typ, content string, summary bool) string {
	return fmt.Sprintf(`{"type":%q,"isCompactSummary":%v,"message":{"content":%s}}`, typ, summary, content)
}

func toolUse(name, input string) string {
	return entry("assistant", `[{"type":"tool_use","name":"`+name+`","input":`+input+`}]`, false)
}

func scan(kind journalKind, lines ...string) (string, string, bool) {
	text, skip, retry, err := scanTranscript(strings.NewReader(strings.Join(lines, "\n")), kind, time.Time{})
	if err != nil {
		panic(err)
	}
	return text, skip, retry
}

func TestHasWork(t *testing.T) {
	cases := []struct {
		name string
		line string
		want bool
	}{
		{"read only", toolUse("Read", `{"file_path":"a"}`), false},
		{"edit", toolUse("Edit", `{}`), true},
		{"multiedit", toolUse("MultiEdit", `{}`), true},
		{"write", toolUse("Write", `{}`), true},
		{"notebook", toolUse("NotebookEdit", `{}`), true},
		{"git commit", toolUse("Bash", `{"command":"git add . && git commit -m x"}`), true},
		{"backtick git commit", toolUse("Bash", "{\"command\":\"`git commit -m x`\"}"), true},
		{"git -C commit", toolUse("Bash", `{"command":"git -C /x commit -m x"}`), true},
		{"git -c commit", toolUse("Bash", `{"command":"git -c user.name=x commit -m x"}`), true},
		{"git --no-pager commit", toolUse("Bash", `{"command":"git --no-pager commit -m x"}`), true},
		{"git -C -c commit in chain", toolUse("Bash", `{"command":"cd x; git -C /x -c a=b commit -m x | cat"}`), true},
		{"abs path git", toolUse("Bash", `{"command":"/usr/bin/git commit -m x"}`), true},
		{"bash -c dq", toolUse("Bash", `{"command":"bash -c \"git commit -m x\""}`), true},
		{"bash -c sq", toolUse("Bash", `{"command":"bash -c 'git commit'"}`), true},
		{"subshell", toolUse("Bash", `{"command":"(git commit -m x)"}`), true},
		{"git -P commit", toolUse("Bash", `{"command":"git -P commit -m x"}`), true},
		{"git --git-dir x commit", toolUse("Bash", `{"command":"git --git-dir /x/.git commit -m x"}`), true},
		{"git --work-tree x commit", toolUse("Bash", `{"command":"git --work-tree /x commit -m x"}`), true},
		{"git --namespace x commit", toolUse("Bash", `{"command":"git --namespace ns commit -m x"}`), true},
		{"git -C quoted commit", toolUse("Bash", `{"command":"git -C \"a b\" commit -m x"}`), true},
		{"git -C single-quoted commit", toolUse("Bash", `{"command":"git -C 'a b' commit -m x"}`), true},
		{"git status", toolUse("Bash", `{"command":"git status"}`), false},
		{"git commit-tree", toolUse("Bash", `{"command":"git commit-tree x"}`), false},
		{"commit text only", entry("assistant", `"I will git commit later"`, false), false},
	}
	for _, c := range cases {
		_, skip, _ := scan(journalClear, c.line)
		if got := skip == ""; got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

const ts0 = "2026-12-02T10:00:00Z"

func TestScanCompact(t *testing.T) {
	_, skip, retry := scan(journalCompact,
		toolUse("Edit", `{}`), // before the previous summary: not covered
		summaryAt(ts0, "old summary"),
		entry("user", `"chat only"`, false),
		summaryAt(ts0, "new summary"))
	if skip != "no edit or commit in the compacted span" || retry {
		t.Fatalf("no edit in span: skip=%q retry=%v", skip, retry)
	}
	text, skip, _ := scan(journalCompact,
		summaryAt(ts0, "old summary"),
		toolUse("Write", `{}`),
		summaryAt(ts0, "new summary"))
	if skip != "" || text != "new summary" {
		t.Fatalf("got %q %q", text, skip)
	}
	_, skip, retry = scan(journalCompact, toolUse("Edit", `{}`))
	if skip != "no compaction summary" || !retry {
		t.Fatalf("no summary: skip=%q retry=%v", skip, retry)
	}
	text, skip, _ = scan(journalCompact, toolUse("Edit", `{}`), summaryAt(ts0, "sum"))
	if skip != "" || text != "sum" {
		t.Fatalf("first summary: got %q %q", text, skip)
	}
}

func TestScanCompactSkipsOldSummary(t *testing.T) {
	fired := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	notBefore := fired.Add(-journalSlack)
	stale := summaryAt(fired.Add(-time.Hour).Format(time.RFC3339), "old summary")
	fresh := summaryAt(fired.Add(-time.Second).Format(time.RFC3339), "new summary")
	run := func(lines ...string) (string, string, bool) {
		text, skip, retry, err := scanTranscript(strings.NewReader(strings.Join(lines, "\n")), journalCompact, notBefore)
		if err != nil {
			t.Fatal(err)
		}
		return text, skip, retry
	}

	_, skip, retry := run(toolUse("Edit", `{}`), stale)
	if skip != "newest compaction summary is undated or predates the compaction" || !retry {
		t.Fatalf("stale: skip=%q retry=%v", skip, retry)
	}
	// An undated summary is treated like a stale one.
	_, skip, retry = scan(journalCompact,
		toolUse("Edit", `{}`),
		entry("user", `"old summary"`, true))
	if skip != "newest compaction summary is undated or predates the compaction" || !retry {
		t.Fatalf("undated: skip=%q retry=%v", skip, retry)
	}
	// A fresh summary is accepted even when work resumes right after it.
	text, skip, retry := run(toolUse("Edit", `{}`), fresh, toolUse("Edit", `{}`))
	if skip != "" || retry || text != "new summary" {
		t.Fatalf("fresh then edit: text=%q skip=%q retry=%v", text, skip, retry)
	}
}

func TestScanClear(t *testing.T) {
	lines := []string{
		toolUse("Edit", `{}`),
		entry("user", `"summary"`, true),
		entry("user", `"fix the bug"`, false),
		entry("user", `[{"type":"tool_result","content":"secret output"}]`, false),
		toolUse("Bash", `{"command":"git commit -m x"}`),
		entry("assistant", `[{"type":"text","text":"done"}]`, false),
	}
	text, skip, _ := scan(journalClear, lines...)
	if skip != "" {
		t.Fatal("want input")
	}
	if strings.Contains(text, "summary") || strings.Contains(text, "secret output") {
		t.Errorf("leaked excluded content: %q", text)
	}
	for _, want := range []string{"User: fix the bug", "[tool: Bash]", "Assistant: done"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in %q", want, text)
		}
	}
	// Edit before the summary does not count.
	if _, skip, _ := scan(journalClear, lines[0], lines[1], entry("user", `"hi"`, false)); skip == "" {
		t.Fatal("no work after the summary; want skip")
	}
	// No summary: whole transcript is covered.
	if _, skip, _ := scan(journalClear, lines[0]); skip != "" {
		t.Fatal("want input without a summary")
	}
	// Malformed lines are ignored.
	if _, skip, _ := scan(journalClear, "not json", lines[0]); skip != "" {
		t.Fatal("want input despite a malformed line")
	}
}

func TestScanClearSkipsMetaAndSidechain(t *testing.T) {
	text, skip, _ := scan(journalClear,
		toolUse("Edit", `{}`),
		`{"type":"user","isMeta":true,"message":{"content":"caveat meta text"}}`,
		`{"type":"user","isSidechain":true,"message":{"content":"sidechain user text"}}`,
		`{"type":"assistant","isSidechain":true,"message":{"content":[{"type":"text","text":"sidechain assistant text"}]}}`,
		entry("user", `"real prompt"`, false))
	if skip != "" {
		t.Fatal("want input")
	}
	for _, bad := range []string{"caveat meta text", "sidechain user text", "sidechain assistant text"} {
		if strings.Contains(text, bad) {
			t.Errorf("leaked %q in %q", bad, text)
		}
	}
	if !strings.Contains(text, "User: real prompt") {
		t.Errorf("missing prompt in %q", text)
	}
}

func TestScanLongLine(t *testing.T) {
	big := strings.Repeat("x", 2<<20)
	text, skip, _ := scan(journalClear,
		entry("user", `"`+big+`"`, false),
		toolUse("Edit", `{}`),
		entry("assistant", `[{"type":"text","text":"after"}]`, false))
	if skip != "" || !strings.Contains(text, "Assistant: after") {
		t.Fatalf("skip=%q text len=%d", skip, len(text))
	}
}

func summaryAt(ts, text string) string {
	return fmt.Sprintf(`{"type":"user","isCompactSummary":true,"timestamp":%q,"message":{"content":%q}}`, ts, text)
}

func TestScanTranscriptFileCompactRace(t *testing.T) {
	fired := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	stale := summaryAt(fired.Add(-time.Hour).Format(time.RFC3339), "old summary")
	fresh := summaryAt(fired.Add(-time.Second).Format(time.RFC3339), "new summary")
	prior := toolUse("Write", `{}`)

	setup := func(t *testing.T, lines ...string) (journalPayload, string) {
		path := filepath.Join(t.TempDir(), "t.jsonl")
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return journalPayload{TranscriptPath: path, Trigger: journalCompact, FiredAt: fired}, path
	}
	sleeps := 0
	orig := journalSleep
	t.Cleanup(func() { journalSleep = orig })

	t.Run("stale only skips", func(t *testing.T) {
		p, _ := setup(t, prior, stale)
		sleeps = 0
		journalSleep = func(time.Duration) { sleeps++ }
		text, skip, err := scanTranscriptFile(p)
		if err != nil || text != "" || skip == "" {
			t.Fatalf("text=%q skip=%q err=%v", text, skip, err)
		}
		if sleeps != journalRetryMax {
			t.Errorf("sleeps=%d want %d", sleeps, journalRetryMax)
		}
	})
	t.Run("undated only skips", func(t *testing.T) {
		p, _ := setup(t, prior, entry("user", `"undated"`, true))
		sleeps = 0
		journalSleep = func(time.Duration) { sleeps++ }
		text, skip, err := scanTranscriptFile(p)
		if err != nil || text != "" || skip == "" || sleeps != journalRetryMax {
			t.Fatalf("text=%q skip=%q err=%v sleeps=%d", text, skip, err, sleeps)
		}
	})
	t.Run("summary on second read", func(t *testing.T) {
		p, path := setup(t, prior, stale)
		sleeps = 0
		journalSleep = func(time.Duration) {
			sleeps++
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString(prior + "\n" + fresh + "\n")
			_ = f.Close()
		}
		text, skip, err := scanTranscriptFile(p)
		if err != nil || skip != "" || text != "new summary" || sleeps != 1 {
			t.Fatalf("text=%q skip=%q err=%v sleeps=%d", text, skip, err, sleeps)
		}
	})
	t.Run("fresh first try", func(t *testing.T) {
		p, _ := setup(t, stale, prior, fresh)
		sleeps = 0
		journalSleep = func(time.Duration) { sleeps++ }
		text, skip, err := scanTranscriptFile(p)
		if err != nil || skip != "" || text != "new summary" || sleeps != 0 {
			t.Fatalf("text=%q skip=%q err=%v sleeps=%d", text, skip, err, sleeps)
		}
	})
}

func TestRunJournalWriteNoWork(t *testing.T) {
	dir := t.TempDir()
	tp := filepath.Join(dir, "t.jsonl")
	if err := os.WriteFile(tp, []byte(entry("user", `"hi"`, false)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(payload, []byte(`{"session_id":"s","transcript_path":"`+tp+`","trigger":"clear"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rules, []byte(`{"version":2,"memory_mcp":{"url":"http://x","api_key":"k"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	origLog := journalLog
	journalLog = &logs
	t.Cleanup(func() { journalLog = origLog })

	if err := RunJournalWrite(payload, rules); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(payload); !os.IsNotExist(err) {
		t.Errorf("payload file not removed: %v", err)
	}
	if !strings.Contains(logs.String(), "skipped") {
		t.Errorf("no skip logged: %q", logs.String())
	}
}

func TestRunJournalNoWorkNeverSummarises(t *testing.T) {
	tp := filepath.Join(t.TempDir(), "t.jsonl")
	if err := os.WriteFile(tp, []byte(entry("user", `"hi"`, false)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	called := false
	d := journalDeps{
		summarise: func(context.Context, string, string) (string, error) { called = true; return "x", nil },
		put:       func(map[string]any) error { called = true; return nil },
		repo:      func(string) string { return "r" },
	}
	var logs bytes.Buffer
	origLog := journalLog
	journalLog = &logs
	t.Cleanup(func() { journalLog = origLog })
	if err := runJournal(journalPayload{TranscriptPath: tp, Trigger: journalClear}, d); err != nil || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
	if !strings.Contains(logs.String(), "skipped") {
		t.Errorf("no skip logged: %q", logs.String())
	}
}

func TestRunJournalWriteMemoryUnset(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(payload, []byte(`{"session_id":"s","transcript_path":"/none","trigger":"clear"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rules, []byte(`{"version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	origLog := journalLog
	journalLog = &logs
	t.Cleanup(func() { journalLog = origLog })
	if err := RunJournalWrite(payload, rules); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "unset") {
		t.Errorf("no skip logged: %q", logs.String())
	}
}

func TestCapTail(t *testing.T) {
	if got := capTail("abcdef", 3); got != "def" {
		t.Errorf("got %q", got)
	}
	// "é" is 2 bytes; cutting mid-rune must drop the partial rune.
	if got := capTail("aéb", 2); got != "b" {
		t.Errorf("got %q", got)
	}
}

func TestRepoFromCommonDir(t *testing.T) {
	cases := []struct{ cwd, common, want string }{
		{"/w/foo.feat-1-x", "/w/foo/.git", "foo"},
		{"/w/foo", ".git", "foo"},
		{"/w/foo/sub", "/w/foo/.git", "foo"},
		{"/w/bare", "/w/bare.git", "bare"},
		{"/w/plain", "", "plain"},
	}
	for _, c := range cases {
		if got := repoFromCommonDir(c.cwd, c.common); got != c.want {
			t.Errorf("%v: got %q want %q", c, got, c.want)
		}
	}
}

func TestJournalHeading(t *testing.T) {
	now := time.Date(2026, 12, 2, 9, 5, 0, 0, time.UTC)
	if got, want := journalHeading(now, "foo", "abcdef1234567"), "09:05 — foo — abcdef12"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got := journalHeading(now, "foo", "abc"); got != "09:05 — foo — abc" {
		t.Errorf("got %q", got)
	}
}

func TestWriteJournal(t *testing.T) {
	fired := time.Date(2026, 12, 2, 9, 5, 0, 0, time.UTC)
	var got map[string]any
	var gotPrompt string
	d := journalDeps{
		summarise: func(_ context.Context, model, prompt string) (string, error) {
			gotPrompt = model + "|" + prompt
			return "\n- did a thing\n", nil
		},
		put:  func(a map[string]any) error { got = a; return nil },
		repo: func(string) string { return "foo" },
	}
	err := writeJournal(journalPayload{SessionID: "abcdef1234", CWD: "/x", Model: "haiku", FiredAt: fired}, "T", d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(gotPrompt, "haiku|") || !strings.HasSuffix(gotPrompt, "T") {
		t.Errorf("prompt %q", gotPrompt)
	}
	want := map[string]any{"category": "journal", "slug": "2026-12-02", "heading": "09:05 — foo — abcdef12", "content": "- did a thing"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %v want %v", k, got[k], v)
		}
	}
	d.summarise = func(context.Context, string, string) (string, error) { return "  ", nil }
	got = nil
	if err := writeJournal(journalPayload{}, "T", d); err == nil || got != nil {
		t.Error("empty summary must not be written")
	}
}

func TestJournalTriggerGuards(t *testing.T) {
	// The transcript does not exist: the hook must not touch it.
	tp := filepath.Join(t.TempDir(), "missing.jsonl")
	calls := 0
	var got journalPayload
	orig := spawnJournal
	spawnJournal = func(p journalPayload) error { calls++; got = p; return nil }
	t.Cleanup(func() { spawnJournal = orig })

	inp := sessionInput{SessionID: "s", TranscriptPath: tp}
	on := &config.Config{Journal: config.JournalConfig{Enabled: true}}

	journalTrigger(&config.Config{}, inp, journalClear)
	if calls != 0 {
		t.Fatal("disabled config must not spawn")
	}
	journalTrigger(on, inp, journalClear)
	if calls != 1 {
		t.Fatalf("want one spawn, got %d", calls)
	}
	if got.TranscriptPath != tp || got.Trigger != journalClear || got.FiredAt.IsZero() {
		t.Errorf("payload %+v", got)
	}
}

func TestJournalTriggerEmptyTranscript(t *testing.T) {
	calls := 0
	orig := spawnJournal
	spawnJournal = func(journalPayload) error { calls++; return nil }
	t.Cleanup(func() { spawnJournal = orig })

	on := &config.Config{Journal: config.JournalConfig{Enabled: true}}
	journalTrigger(on, sessionInput{SessionID: "s"}, journalClear)
	if calls != 0 {
		t.Fatalf("empty transcript path must not spawn, got %d", calls)
	}
}

func TestHandleSessionEndGuards(t *testing.T) {
	calls := 0
	orig := spawnJournal
	spawnJournal = func(journalPayload) error { calls++; return nil }
	t.Cleanup(func() { spawnJournal = orig })

	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rules, []byte(`{"version":2,"journal":{"enabled":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tp := filepath.Join(dir, "t.jsonl")
	if err := os.WriteFile(tp, []byte(`{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Write","input":{}}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	in := func(reason string) *strings.Reader {
		return strings.NewReader(`{"session_id":"s","transcript_path":"` + tp + `","reason":"` + reason + `"}`)
	}
	if err := HandleSessionEnd(in("logout"), rules); err != nil || calls != 0 {
		t.Fatalf("non-clear reason: err=%v calls=%d", err, calls)
	}
	t.Setenv(journalChildEnv, "1")
	if err := HandleSessionEnd(in("clear"), rules); err != nil || calls != 0 {
		t.Fatalf("child env: err=%v calls=%d", err, calls)
	}
	t.Setenv(journalChildEnv, "")
	if err := HandleSessionEnd(in("clear"), rules); err != nil || calls != 1 {
		t.Fatalf("clear: err=%v calls=%d", err, calls)
	}
}

func TestSessionStartCompactJournal(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	proj := `"projects":{"p":{"paths":["/w/p"],"description":"d"}}`
	on := write("on.json", `{"version":2,`+proj+`,"journal":{"enabled":true}}`)
	off := write("off.json", `{"version":2,`+proj+`}`)
	in := func() *strings.Reader {
		return strings.NewReader(`{"session_id":"s","cwd":"/w/p","transcript_path":"/none","source":"compact"}`)
	}

	var got []journalPayload
	orig := spawnJournal
	spawnJournal = func(p journalPayload) error { got = append(got, p); return nil }
	t.Cleanup(func() { spawnJournal = orig })

	outOn, err := HandleSessionStart(in(), on)
	if err != nil || len(got) != 1 || got[0].Trigger != journalCompact {
		t.Fatalf("enabled: err=%v spawns=%+v", err, got)
	}
	outOff, err := HandleSessionStart(in(), off)
	if err != nil || len(got) != 1 {
		t.Fatalf("disabled: err=%v spawns=%d", err, len(got))
	}
	if outOn == "" || outOn != outOff {
		t.Errorf("output differs with journal on/off:\n%q\n%q", outOn, outOff)
	}
	t.Setenv(journalChildEnv, "1")
	if _, err := HandleSessionStart(in(), on); err != nil || len(got) != 1 {
		t.Fatalf("child env: err=%v spawns=%d", err, len(got))
	}
	if out, err := HandleSessionStart(in(), on); err != nil || out != "" {
		t.Fatalf("child env must return no output: out=%q err=%v", out, err)
	}
}

func TestJournalHousekeeping(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	write := func(name string, size int, age time.Duration) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, bytes.Repeat([]byte("x"), size), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	oldP := write("journal-old.json", 1, 2*time.Hour)
	newP := write("journal-new.json", 1, time.Minute)
	other := write("other.json", 1, 2*time.Hour)
	logP := write("journal.log", journalLogMax+1, 0)

	journalHousekeeping(dir, now)

	if _, err := os.Stat(oldP); !os.IsNotExist(err) {
		t.Errorf("old payload not removed: %v", err)
	}
	for _, p := range []string{newP, other} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s must stay: %v", filepath.Base(p), err)
		}
	}
	if fi, err := os.Stat(logP); err != nil || fi.Size() != 0 {
		t.Errorf("log not truncated: %v %v", fi, err)
	}
	write("journal.log", 10, 0)
	journalHousekeeping(dir, now)
	if fi, _ := os.Stat(logP); fi.Size() != 10 {
		t.Errorf("small log must stay, size=%d", fi.Size())
	}
}
