package hook

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/eliminyro/claude-hook-engine/internal/config"
)

// journalChildEnv marks the summariser's own claude session so it never journals.
const journalChildEnv = "CHE_JOURNAL_CHILD"

const journalInputCap = 60000

const journalPrompt = `You write one entry of a developer's work journal. Below is a Claude Code session (a summary or a condensed transcript). Do not continue or answer it.
Reply with 2 to 6 terse markdown lines covering: what was done (repo, issue and PR numbers, commits), decisions made, the resulting state, and open threads.
No heading, no preamble, no code blocks, never quote the transcript.
Then add either list below only when the session gives it at least one item; omit an empty list.
**Facts:** reusable technical knowledge learned: how something works, a gotcha and its fix, a decision and its reason. One self-contained line each with exact names, paths and numbers. Never status, versions or what was done.
**Follow-ups:** work found but neither done nor filed as a task in the session. One line each naming the system and the change.
Never write a secret, token or credential; name where it lives instead.

Session:
`

type journalKind string

const (
	journalCompact journalKind = "compact"
	journalClear   journalKind = "clear"
)

// journalPayload is the hand-off from the hook to the detached journal-write
// child, which reads the transcript itself. FiredAt is the hook's fire time.
type journalPayload struct {
	SessionID      string      `json:"session_id"`
	CWD            string      `json:"cwd"`
	Model          string      `json:"model"`
	TranscriptPath string      `json:"transcript_path"`
	Trigger        journalKind `json:"trigger"`
	FiredAt        time.Time   `json:"fired_at"`
}

type transcriptHeader struct {
	Type             string `json:"type"`
	IsCompactSummary bool   `json:"isCompactSummary"`
	IsSidechain      bool   `json:"isSidechain"`
	IsMeta           bool   `json:"isMeta"`
	Timestamp        string `json:"timestamp"`
}

type contentBlock struct {
	Type  string          `json:"type"`
	Text  string          `json:"text"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

// journalLog receives the child's skip notes; tests replace it.
var journalLog io.Writer = os.Stderr

// spawnJournal is replaced in tests.
var spawnJournal = spawnJournalChild

// HandleSessionEnd journals a cleared session. Other end reasons do nothing.
func HandleSessionEnd(r io.Reader, rulesPath string) error {
	if os.Getenv(journalChildEnv) != "" {
		return nil
	}
	var inp sessionInput
	if err := json.NewDecoder(r).Decode(&inp); err != nil {
		return fmt.Errorf("decoding session-end input: %w", err)
	}
	if inp.Reason != "clear" {
		return nil
	}
	cfg, err := config.Load(rulesPath)
	if err != nil {
		return fmt.Errorf("session-end: %w", err)
	}
	journalTrigger(cfg, inp, journalClear)
	return nil
}

// journalTrigger does no transcript I/O and never fails the hook: problems go to stderr.
func journalTrigger(cfg *config.Config, inp sessionInput, kind journalKind) {
	if !cfg.Journal.Enabled || inp.TranscriptPath == "" {
		return
	}
	p := journalPayload{
		SessionID:      inp.SessionID,
		CWD:            inp.CWD,
		Model:          cfg.Journal.ModelOrDefault(),
		TranscriptPath: inp.TranscriptPath,
		Trigger:        kind,
		FiredAt:        time.Now(),
	}
	if err := spawnJournal(p); err != nil {
		fmt.Fprintln(os.Stderr, "journal:", err)
	}
}

func messageContent(line []byte) json.RawMessage {
	var m struct {
		Message struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	_ = json.Unmarshal(line, &m)
	return m.Message.Content
}

// scanTranscript returns the text to summarise or a skip reason (retry: the summary
// may still arrive). Compact covers the span between the last two summaries, the
// newest stamped at or after notBefore; clear covers the span after the last one.
func scanTranscript(r io.Reader, kind journalKind, notBefore time.Time) (text, skip string, retry bool, err error) {
	var (
		summary  string
		sumTime  time.Time
		haveSum  bool
		prevWork bool
		work     bool
		span     strings.Builder
	)
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		line, rerr := br.ReadBytes('\n')
		var h transcriptHeader
		if len(bytes.TrimSpace(line)) > 0 && json.Unmarshal(line, &h) == nil {
			switch {
			case h.IsCompactSummary:
				summary, haveSum = blocksText(messageContent(line)), true
				sumTime, _ = time.Parse(time.RFC3339, h.Timestamp)
				prevWork, work = work, false
				span.Reset()
			case h.Type == "assistant":
				blocks := parseBlocks(messageContent(line))
				work = work || blocksHaveWork(blocks)
				if kind == journalClear && !h.IsSidechain {
					renderBlocks(&span, "Assistant", blocks)
				}
			case h.Type == "user" && kind == journalClear && !h.IsSidechain && !h.IsMeta:
				renderBlocks(&span, "User", parseBlocks(messageContent(line)))
			}
			if span.Len() > 2*journalInputCap {
				tail := capTail(span.String(), journalInputCap)
				span.Reset()
				span.WriteString(tail)
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				return "", "", false, fmt.Errorf("reading transcript: %w", rerr)
			}
			break
		}
	}
	if kind == journalCompact {
		switch {
		case !haveSum:
			return "", "no compaction summary", true, nil
		case sumTime.IsZero() || sumTime.Before(notBefore):
			return "", "newest compaction summary is undated or predates the compaction", true, nil
		case !prevWork:
			return "", "no edit or commit in the compacted span", false, nil
		}
		return capTail(summary, journalInputCap), "", false, nil
	}
	if !work {
		return "", "no edit or commit since the last summary", false, nil
	}
	return capTail(span.String(), journalInputCap), "", false, nil
}

// Compaction retry: the summary may land on disk after the hook fires.
var journalSleep = time.Sleep

const (
	journalRetryEvery = 2 * time.Second
	journalRetryMax   = 15
	journalSlack      = 2 * time.Minute
	journalPutTimeout = 30 * time.Second
)

func scanTranscriptFile(p journalPayload) (string, string, error) {
	for attempt := 0; ; attempt++ {
		f, err := os.Open(p.TranscriptPath)
		if err != nil {
			return "", "", fmt.Errorf("opening transcript: %w", err)
		}
		text, skip, retry, err := scanTranscript(f, p.Trigger, p.FiredAt.Add(-journalSlack))
		_ = f.Close()
		if err != nil || !retry {
			return text, skip, err
		}
		if attempt >= journalRetryMax {
			return "", skip + " (gave up waiting)", nil
		}
		journalSleep(journalRetryEvery)
	}
}

func parseBlocks(raw json.RawMessage) []contentBlock {
	var blocks []contentBlock
	if json.Unmarshal(raw, &blocks) == nil {
		return blocks
	}
	var s string
	if json.Unmarshal(raw, &s) == nil && s != "" {
		return []contentBlock{{Type: "text", Text: s}}
	}
	return nil
}

func blocksText(raw json.RawMessage) string {
	var parts []string
	for _, b := range parseBlocks(raw) {
		if b.Type == "text" && b.Text != "" {
			parts = append(parts, b.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// gitCommitRe matches `git commit` after global options (-c k=v, -C path, --git-dir x, --no-pager, ...).
var gitCommitRe = regexp.MustCompile(`(^|[;&|("'` + "`" + `/\s])git(\s+(-P|(--git-dir|--work-tree|--namespace|-C|-c)\s+("[^"]*"|'[^']*'|\S+)|--[a-z-]+(=\S+)?))*\s+commit($|[\s;&|)"'])`)

func blocksHaveWork(blocks []contentBlock) bool {
	for _, b := range blocks {
		if b.Type != "tool_use" {
			continue
		}
		switch b.Name {
		case "Edit", "MultiEdit", "Write", "NotebookEdit":
			return true
		case "Bash":
			var in struct {
				Command string `json:"command"`
			}
			if json.Unmarshal(b.Input, &in) == nil && gitCommitRe.MatchString(in.Command) {
				return true
			}
		}
	}
	return false
}

// renderBlocks appends text blocks and tool-call names, nothing else.
func renderBlocks(b *strings.Builder, role string, blocks []contentBlock) {
	for _, blk := range blocks {
		switch blk.Type {
		case "text":
			if blk.Text != "" {
				fmt.Fprintf(b, "%s: %s\n", role, blk.Text)
			}
		case "tool_use":
			fmt.Fprintf(b, "[tool: %s]\n", blk.Name)
		}
	}
}

// capTail keeps the last limit bytes, starting on a rune boundary.
func capTail(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	s = s[len(s)-limit:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) {
		s = s[1:]
	}
	return s
}

// journalRepo names the main repository for cwd, so a worktree reports its repo.
func journalRepo(cwd string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", cwd, "rev-parse", "--path-format=absolute", "--git-common-dir").Output()
	if err != nil {
		return filepath.Base(cwd)
	}
	return repoFromCommonDir(cwd, strings.TrimSpace(string(out)))
}

func repoFromCommonDir(cwd, common string) string {
	if common == "" {
		return filepath.Base(cwd)
	}
	if !filepath.IsAbs(common) {
		common = filepath.Join(cwd, common)
	}
	common = filepath.Clean(common)
	if base := filepath.Base(common); base != ".git" {
		return strings.TrimSuffix(base, ".git")
	}
	return filepath.Base(filepath.Dir(common))
}

func journalHeading(now time.Time, repo, sessionID string) string {
	short := sessionID
	if r := []rune(short); len(r) > 8 {
		short = string(r[:8])
	}
	return fmt.Sprintf("%s — %s — %s", now.Format("15:04"), repo, short)
}

func journalDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".claude", "hooks"), nil
}

const journalLogMax = 1 << 20

// journalHousekeeping removes orphaned payload files older than an hour and
// truncates an oversized log. Errors are ignored.
func journalHousekeeping(dir string, now time.Time) {
	old, _ := filepath.Glob(filepath.Join(dir, "journal-*.json"))
	for _, f := range old {
		if fi, err := os.Stat(f); err == nil && now.Sub(fi.ModTime()) > time.Hour {
			_ = os.Remove(f)
		}
	}
	logPath := filepath.Join(dir, "journal.log")
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > journalLogMax {
		_ = os.Truncate(logPath, 0)
	}
}

// spawnJournalChild re-executes this binary as a detached journal-write child and
// returns without waiting for it.
func spawnJournalChild(p journalPayload) error {
	dir, err := journalDir()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "journal-*.json")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	journalHousekeeping(dir, time.Now())
	logf, err := os.OpenFile(filepath.Join(dir, "journal.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	defer func() { _ = logf.Close() }()
	cmd := exec.Command(exe, "journal-write", tmp.Name())
	cmd.Stdout = logf
	cmd.Stderr = logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return cmd.Process.Release()
}

type journalDeps struct {
	summarise func(ctx context.Context, model, prompt string) (string, error)
	put       func(args map[string]any) error
	repo      func(cwd string) string
}

// RunJournalWrite is the detached child: read the transcript, summarise the
// covered span, then add one section to the journal doc of the hook's fire day.
func RunJournalWrite(payloadPath, rulesPath string) error {
	data, err := os.ReadFile(payloadPath)
	_ = os.Remove(payloadPath)
	if err != nil {
		return fmt.Errorf("journal-write: %w", err)
	}
	var p journalPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return fmt.Errorf("journal-write: decoding payload: %w", err)
	}
	cfg, err := config.Load(rulesPath)
	if err != nil {
		return fmt.Errorf("journal-write: %w", err)
	}
	mc := cfg.MemoryMCP
	if mc.URL == "" || mc.APIKey == "" {
		_, _ = fmt.Fprintln(journalLog, "journal: skipped: memory_mcp url or api_key unset")
		return nil
	}
	return runJournal(p, journalDeps{
		summarise: runClaudeSummary,
		put: func(args map[string]any) error {
			out, err := callToolTimeout(mc.URL, mc.APIKey, "put_section", args, journalPutTimeout)
			if err != nil {
				return fmt.Errorf("put_section failed: %w", err)
			}
			var res struct {
				Status string `json:"status"`
			}
			if json.Unmarshal([]byte(out), &res) != nil || res.Status != "ok" {
				return fmt.Errorf("put_section failed: %.200s", out)
			}
			return nil
		},
		repo: journalRepo,
	})
}

func runJournal(p journalPayload, d journalDeps) error {
	text, skip, err := scanTranscriptFile(p)
	if err != nil {
		return fmt.Errorf("journal-write: %w", err)
	}
	if skip != "" {
		_, _ = fmt.Fprintln(journalLog, "journal: skipped:", skip)
		return nil
	}
	return writeJournal(p, text, d)
}

func writeJournal(p journalPayload, text string, d journalDeps) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := d.summarise(ctx, p.Model, journalPrompt+text)
	if err != nil {
		return err
	}
	content := strings.TrimSpace(out)
	if content == "" {
		return errors.New("journal-write: empty summary")
	}
	now := p.FiredAt
	return d.put(map[string]any{
		"category": "journal",
		"slug":     now.Format("2006-01-02"),
		"heading":  journalHeading(now, d.repo(p.CWD), p.SessionID),
		"content":  content,
	})
}

func runClaudeSummary(ctx context.Context, model, prompt string) (string, error) {
	bin, err := exec.LookPath("claude")
	if err != nil {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", err
		}
		bin = filepath.Join(home, ".local", "bin", "claude")
	}
	cmd := exec.CommandContext(ctx, bin, "-p", "--model", model, "--tools", "", "--strict-mcp-config", "--setting-sources", "", "--no-session-persistence")
	cmd.Dir = os.TempDir()
	cmd.Env = append(os.Environ(), journalChildEnv+"=1")
	cmd.Stdin = strings.NewReader(prompt)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("claude -p: %w: %.200s", err, stderr.String())
	}
	return string(out), nil
}
