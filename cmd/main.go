package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/eliminyro/claude-hook-engine/internal/hook"
)

// version is the release tag, stamped at link time with
// -ldflags "-X main.version=<tag>". The default marks a non-release build.
var version = "dev"

// preDeadline outlasts the slowest legitimate pre: a recovery update, whose
// request and smoke-test timeouts add up to 80s.
var preDeadline = 90 * time.Second

func main() {
	hook.Version = version

	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: claude-hook-engine <pre|post|session-start|session-end|update|check-rules|version> [args...]")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "pre":
		if err := runPre(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2) // Claude Code lets the call run on any other failure status
		}
	case "post":
		if err := runPost(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "update":
		if err := runUpdate(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "check-rules":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: claude-hook-engine check-rules <rules-file>")
			os.Exit(1)
		}
		if err := hook.CheckRules(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "session-start":
		if err := runSessionStart(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "session-end":
		// A journal failure must never fail the hook.
		if err := hook.HandleSessionEnd(os.Stdin, rulesPath()); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	case "journal-write":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: claude-hook-engine journal-write <payload-file>")
			os.Exit(1)
		}
		if err := hook.RunJournalWrite(os.Args[2], rulesPath()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", os.Args[1])
		os.Exit(1)
	}
}

// rulesPath returns the config base path (extensionless; Load tries .json/.yaml/.yml).
// CLAUDE_HOOK_ENGINE_RULES overrides it per-process for every subcommand, letting a
// subprocess use an alternate config without touching the installed ~/.claude/hooks/rules.
func rulesPath() string {
	if p := os.Getenv("CLAUDE_HOOK_ENGINE_RULES"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".claude", "hooks", "rules")
}

// runPre writes only from the calling goroutine, so a run ends with either the
// answer or the deadline error, never both.
func runPre() error {
	type answer struct {
		output string
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		output, err := hook.HandlePre(os.Stdin, rulesPath())
		done <- answer{output, err}
	}()
	select {
	case a := <-done:
		if a.err != nil {
			return fmt.Errorf("%w, so the command did not run", a.err)
		}
		if a.output == "" {
			return nil
		}
		if _, err := fmt.Print(a.output); err != nil {
			return fmt.Errorf("writing the decision: %w, so the command did not run", err)
		}
		return nil
	case <-time.After(preDeadline):
		return fmt.Errorf("the hook engine did not finish in %.0f seconds, so the command did not run; try again or shorten the command",
			preDeadline.Seconds())
	}
}

// runUpdate installs the latest release now, whatever the schedule says.
func runUpdate() error {
	line, err := hook.Update(rulesPath())
	if err != nil {
		return fmt.Errorf("update failed: %w", err)
	}
	fmt.Println(line)
	return nil
}

func runPost() error {
	output, err := hook.HandlePost(os.Stdin, rulesPath())
	if err != nil {
		return err
	}
	if output != "" {
		fmt.Print(output)
	}
	return nil
}

func runSessionStart() error {
	output, err := hook.HandleSessionStart(os.Stdin, rulesPath())
	if err != nil {
		return err
	}
	if output != "" {
		fmt.Print(output)
	}
	return nil
}
