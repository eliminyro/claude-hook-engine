package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// runMainEnv makes the test binary act as the hook binary; its value, when it
// parses as a duration, replaces the pre deadline.
const runMainEnv = "CHE_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if v, ok := os.LookupEnv(runMainEnv); ok {
		if d, err := time.ParseDuration(v); err == nil {
			preDeadline = d
		}
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runPreProcess runs `pre` as a process. A nil stdin is a pipe left open; a
// non-nil sink replaces the captured stdout.
func runPreProcess(t *testing.T, deadline string, stdin io.Reader, sink *os.File) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	body := `{"version": 1, "pre": [{"id": "no-ls", "tool": "Bash",
		"pipeline": [{"stage": "command-contains", "args": ["ls"]}, {"stage": "deny", "message": "no ls"}]}]}`
	if err := os.WriteFile(rules, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "pre")
	cmd.Env = append(os.Environ(), "HOME="+dir, "CLAUDE_HOOK_ENGINE_RULES="+rules, runMainEnv+"="+deadline)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.Stdin = &out, &errOut, stdin
	if sink != nil {
		cmd.Stdout = sink
	}
	if stdin == nil {
		if _, err := cmd.StdinPipe(); err != nil {
			t.Fatal(err)
		}
	}
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("running pre: %v", err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String()
}

// Claude Code blocks a tool call on exit 2 only; any other failure status lets it run.
func TestPreExitStatus(t *testing.T) {
	const call = `{"tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"t","cwd":"/tmp"}`
	readOnly, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = readOnly.Close() }()
	for _, tc := range []struct {
		name, deadline string
		stdin          io.Reader
		sink           *os.File
		code           int
		stdout, stderr string
	}{
		{name: "decision", stdin: strings.NewReader(call), code: 0,
			stdout: `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"no ls"}}`},
		{name: "answer cannot be written", stdin: strings.NewReader(call), sink: readOnly, code: 2,
			stderr: "writing the decision: write /dev/stdout: bad file descriptor, so the command did not run\n"},
		{name: "not json", stdin: strings.NewReader("not json"), code: 2,
			stderr: "decoding pre input: invalid character 'o' in literal null (expecting 'u'), so the command did not run\n"},
		{name: "empty input", stdin: strings.NewReader(""), code: 2,
			stderr: "decoding pre input: EOF, so the command did not run\n"},
		{name: "input never ends", deadline: "1s", code: 2,
			stderr: "the hook engine did not finish in 1 seconds, so the command did not run; try again or shorten the command\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runPreProcess(t, tc.deadline, tc.stdin, tc.sink)
			if code != tc.code || stdout != tc.stdout || stderr != tc.stderr {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit %d, stdout %q, stderr %q",
					code, stdout, stderr, tc.code, tc.stdout, tc.stderr)
			}
		})
	}
}
