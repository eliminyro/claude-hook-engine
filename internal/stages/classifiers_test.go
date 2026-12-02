package stages_test

import (
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
	"github.com/eliminyro/claude-hook-engine/internal/stages"
)

func newCtx(command string) *pipeline.PipelineContext {
	return &pipeline.PipelineContext{
		Event:     "pre",
		ToolName:  "Bash",
		ToolInput: map[string]any{"command": command},
		Bag:       make(map[string]any),
		Result:    &pipeline.HookResult{},
	}
}

func TestCommandPrefix(t *testing.T) {
	tests := []struct {
		command  string
		args     []string
		expected pipeline.StageResult
	}{
		{"cat /tmp/foo.txt", []string{"cat "}, pipeline.Continue},
		{"grep pattern file", []string{"cat ", "grep "}, pipeline.Continue},
		{"ls -la", []string{"cat "}, pipeline.Skip},
	}

	for _, tc := range tests {
		stage, _ := stages.Build(config.StageConfig{Stage: "command-prefix", Args: tc.args})
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		result, err := stage.Run(ctx)
		if err != nil {
			t.Errorf("command %q: unexpected error: %v", tc.command, err)
		}
		if result != tc.expected {
			t.Errorf("command %q with prefixes %v: expected %d, got %d", tc.command, tc.args, tc.expected, result)
		}
	}
}

func TestCommandPrefixNegate(t *testing.T) {
	stage, _ := stages.Build(config.StageConfig{Stage: "command-prefix", Args: []string{"cat "}, Negate: true})
	ctx := newCtx("cat /tmp/foo")
	ctx.Bag["command"] = "cat /tmp/foo"
	result, _ := stage.Run(ctx)
	if result != pipeline.Skip {
		t.Error("negated prefix match should Skip")
	}
}

func TestCommandContains(t *testing.T) {
	tests := []struct {
		command  string
		args     []string
		expected pipeline.StageResult
	}{
		{"rm -rf /", []string{"rm -rf", "rm -fr"}, pipeline.Continue},
		{"ls -la", []string{"rm -rf"}, pipeline.Skip},
		{"echo rm -rf", []string{"rm -rf"}, pipeline.Continue},
	}

	for _, tc := range tests {
		stage, _ := stages.Build(config.StageConfig{Stage: "command-contains", Args: tc.args})
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		result, err := stage.Run(ctx)
		if err != nil {
			t.Errorf("command %q: unexpected error: %v", tc.command, err)
		}
		if result != tc.expected {
			t.Errorf("command %q with args %v: expected %d, got %d", tc.command, tc.args, tc.expected, result)
		}
	}
}

func TestCommandRegex(t *testing.T) {
	tests := []struct {
		name     string
		command  string
		patterns []string
		expected pipeline.StageResult
	}{
		{
			"path-aware interpreter match",
			".venv/bin/python /tmp/list.py secret",
			[]string{`(^|/)python3?(\s|$)`},
			pipeline.Continue,
		},
		{
			"bare interpreter match",
			"python3 script.py",
			[]string{`(^|/)python3?(\s|$)`},
			pipeline.Continue,
		},
		{
			"inline -c pattern: script invocation does NOT match",
			"python script.py arg",
			[]string{`(^|/)python3?\s+(-\S+\s+)*-c(\s|$)`},
			pipeline.Skip,
		},
		{
			"inline -c pattern matches python -c",
			"python -c 'print(1)'",
			[]string{`(^|/)python3?\s+(-\S+\s+)*-c(\s|$)`},
			pipeline.Continue,
		},
		{
			"inline -c pattern matches with preceding flag",
			"python -O -c 'print(1)'",
			[]string{`(^|/)python3?\s+(-\S+\s+)*-c(\s|$)`},
			pipeline.Continue,
		},
		{
			"no pattern matches",
			"ls -la",
			[]string{`(^|/)python3?(\s|$)`, `(^|/)echo(\s|$)`},
			pipeline.Skip,
		},
		{
			"any-of matches",
			"echo hi",
			[]string{`(^|/)python3?(\s|$)`, `(^|/)echo(\s|$)`},
			pipeline.Continue,
		},
	}

	for _, tc := range tests {
		stage, err := stages.Build(config.StageConfig{Stage: "command-regex", Patterns: tc.patterns})
		if err != nil {
			t.Fatalf("%s: build error: %v", tc.name, err)
		}
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		result, err := stage.Run(ctx)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
		if result != tc.expected {
			t.Errorf("%s: command %q patterns %v: expected %d, got %d", tc.name, tc.command, tc.patterns, tc.expected, result)
		}
	}
}

func TestCommandRegexNegate(t *testing.T) {
	// negate=true: a command NOT matching any allow pattern should Continue
	// (used to express "deny templates for commands outside the allowlist").
	stage, _ := stages.Build(config.StageConfig{
		Stage:    "command-regex",
		Patterns: []string{`(^|/)curl(\s|$)`, `(^|/)python3?(\s|$)`},
		Negate:   true,
	})
	ctx := newCtx("rm -rf /tmp/x")
	ctx.Bag["command"] = "rm -rf /tmp/x"
	if result, _ := stage.Run(ctx); result != pipeline.Continue {
		t.Error("negated regex: non-allowlisted command should Continue (→ deny)")
	}

	ctx2 := newCtx("curl https://x")
	ctx2.Bag["command"] = "curl https://x"
	if result, _ := stage.Run(ctx2); result != pipeline.Skip {
		t.Error("negated regex: allowlisted command should Skip (→ no deny)")
	}
}

func TestCommandRegexBadPattern(t *testing.T) {
	_, err := stages.Build(config.StageConfig{Stage: "command-regex", Patterns: []string{`(unclosed`}})
	if err == nil {
		t.Error("expected build error for invalid regex, got nil")
	}
}

func TestHasCommand(t *testing.T) {
	tests := []struct {
		command  string
		args     []string
		expected pipeline.StageResult
	}{
		// Direct command match
		{"shutdown -h now", []string{"shutdown", "reboot"}, pipeline.Continue},
		{"reboot", []string{"shutdown", "reboot"}, pipeline.Continue},
		{"dd if=/dev/zero of=/dev/sda", []string{"dd"}, pipeline.Continue},
		// With sudo
		{"sudo shutdown -h now", []string{"shutdown"}, pipeline.Continue},
		{"sudo -u root reboot", []string{"reboot"}, pipeline.Continue},
		// With ssh
		{"ssh host shutdown -h now", []string{"shutdown"}, pipeline.Continue},
		{"ssh -i key user@host reboot", []string{"reboot"}, pipeline.Continue},
		// In pipeline
		{"echo test | shutdown", []string{"shutdown"}, pipeline.Continue},
		{"cmd1 && shutdown", []string{"shutdown"}, pipeline.Continue},
		{"cmd1 ; reboot", []string{"reboot"}, pipeline.Continue},
		// Should NOT match — word appears in arguments, not as command
		{"gh pr create --body 'graceful shutdown support'", []string{"shutdown"}, pipeline.Skip},
		{"git commit -m 'fix: reboot handling'", []string{"reboot"}, pipeline.Skip},
		{"echo shutdown", []string{"shutdown"}, pipeline.Skip},
		{"curl -d 'shutdown=true' https://api.com", []string{"shutdown"}, pipeline.Skip},
		// Unrelated commands
		{"ls -la", []string{"shutdown", "reboot"}, pipeline.Skip},
		{"docker ps", []string{"shutdown"}, pipeline.Skip},
	}

	for _, tc := range tests {
		stage, _ := stages.Build(config.StageConfig{Stage: "has-command", Args: tc.args})
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		result, err := stage.Run(ctx)
		if err != nil {
			t.Errorf("command %q: unexpected error: %v", tc.command, err)
		}
		if result != tc.expected {
			t.Errorf("command %q with args %v: expected %d, got %d", tc.command, tc.args, tc.expected, result)
		}
	}
}

func TestHasPipe(t *testing.T) {
	tests := []struct {
		command string
		hasPipe bool
	}{
		{"cat foo | grep bar", true},
		{"ls -la", false},
		{"echo 'hello | world'", false},
	}

	stage, _ := stages.Build(config.StageConfig{Stage: "has-pipe"})
	for _, tc := range tests {
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		stage.Run(ctx)
		got, _ := ctx.Bag["has_pipe"].(bool)
		if got != tc.hasPipe {
			t.Errorf("command %q: expected has_pipe=%v, got %v", tc.command, tc.hasPipe, got)
		}
	}
}

func TestHasPipeFilterBehavior(t *testing.T) {
	stage, _ := stages.Build(config.StageConfig{Stage: "has-pipe", Negate: true})

	ctx := newCtx("cat foo | grep bar")
	ctx.Bag["command"] = "cat foo | grep bar"
	result, _ := stage.Run(ctx)
	if result != pipeline.Skip {
		t.Error("has-pipe negate=true on piped command should Skip")
	}

	ctx2 := newCtx("cat foo")
	ctx2.Bag["command"] = "cat foo"
	result2, _ := stage.Run(ctx2)
	if result2 != pipeline.Continue {
		t.Error("has-pipe negate=true on non-piped command should Continue")
	}
}

func TestHasSubshell(t *testing.T) {
	tests := []struct {
		command     string
		hasSubshell bool
	}{
		{"echo $(date)", true},
		{"echo `date`", true},
		{"echo hello", false},
		{"echo '$(not a subshell)'", false},
	}

	stage, _ := stages.Build(config.StageConfig{Stage: "has-subshell"})
	for _, tc := range tests {
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		stage.Run(ctx)
		got, _ := ctx.Bag["has_subshell"].(bool)
		if got != tc.hasSubshell {
			t.Errorf("command %q: expected has_subshell=%v, got %v", tc.command, tc.hasSubshell, got)
		}
	}
}

func TestHasTemplate(t *testing.T) {
	tests := []struct {
		command     string
		hasTemplate bool
	}{
		{"curl -H '{{vault:ansible@common:key}}' https://api.com", true},
		{"curl -u '{{vault:ansible@common:user}}:{{vault:ansible@common:pass}}' https://api.com", true},
		{"echo hello", false},
		{"echo '{{gcp:project/secret}}'", true},
		{"curl -H 'X-Tok: {{secret:gh_token}}' https://api.com", true},      // {{secret:...}} = local-store ref
		{"curl '{{vault:x}}{{gcp:y/z}}{{secret:w}}' https://api.com", true}, // mixed types in one command
		{"no templates here", false},
	}

	stage, _ := stages.Build(config.StageConfig{Stage: "has-template"})
	for _, tc := range tests {
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		stage.Run(ctx)
		got, _ := ctx.Bag["has_template"].(bool)
		if got != tc.hasTemplate {
			t.Errorf("command %q: expected has_template=%v, got %v", tc.command, tc.hasTemplate, got)
		}
	}
}

func TestDetectFormat(t *testing.T) {
	tests := []struct {
		output   string
		expected string
	}{
		// JSON: must actually parse
		{`{"key": "value"}`, "json"},
		{`[{"id": 1}, {"id": 2}]`, "json"},
		{`{not json}`, "text"},

		// YAML: must unmarshal to map or slice
		{"---\nkey: value\nother: thing\n", "yaml"},
		{"key: value\nnested:\n  child: true\n", "yaml"},
		{"- item1\n- item2\n- item3\n", "yaml"},
		{"---\njust a scalar\n", "text"},
		{"error: something went wrong\nstatus: not great\n", "yaml"},

		// Table: 3+ lines with aligned column gaps
		{"NAME   READY   STATUS\npod1   1/1     Running\npod2   1/1     Running\n", "table"},
		// Tab-separated table
		{"NAME\tREADY\tSTATUS\npod1\t1/1\tRunning\npod2\t1/1\tRunning\n", "table"},
		// Indented code should not be a table
		{"func main() {\n    fmt.Println(\"hello\")\n    return\n}\n", "text"},

		// Stacktrace: needs 2+ structural patterns
		{"Traceback (most recent call last):\n  File \"test.py\", line 42\nValueError: bad", "stacktrace"},
		{"goroutine 1 [running]:\npanic: oh no\nmain.go:42\n", "stacktrace"},
		{"something FATAL in a log line\n", "text"},

		// CSV: 3+ lines, consistent comma count (handles quoted fields)
		{"name,age,city\nAlice,30,NYC\nBob,25,LA\n", "csv"},
		{"name,age,city\n\"Smith, Bob\",30,NYC\nAlice,25,LA\n", "csv"},

		// Text: fallback
		{"just some random text\n", "text"},
	}

	stage, _ := stages.Build(config.StageConfig{Stage: "detect-format"})
	for _, tc := range tests {
		ctx := &pipeline.PipelineContext{
			Event: "post", ToolName: "Bash",
			ToolInput: map[string]any{}, ToolOutput: tc.output,
			Bag: make(map[string]any), Result: &pipeline.HookResult{},
		}
		stage.Run(ctx)
		got := ctx.Bag["format"]
		if got != tc.expected {
			t.Errorf("output starting with %q: expected format %q, got %q", tc.output[:min(40, len(tc.output))], tc.expected, got)
		}
	}
}

func TestDetectIntent(t *testing.T) {
	tests := []struct {
		command  string
		expected string
	}{
		{"git log", "unbounded"},
		{"git log -5", "bounded"},
		{"git log --max-count=10", "bounded"},
		{"git log | head -20", "bounded"},
		{"git diff", "unbounded"},
		{"git diff --stat", "bounded"},
		{"kubectl get pods", "unbounded"},
	}

	stage, _ := stages.Build(config.StageConfig{Stage: "detect-intent"})
	for _, tc := range tests {
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		stage.Run(ctx)
		got := ctx.Bag["intent"]
		if got != tc.expected {
			t.Errorf("command %q: expected intent %q, got %q", tc.command, tc.expected, got)
		}
	}
}

func TestLineCount(t *testing.T) {
	stage, _ := stages.Build(config.StageConfig{Stage: "line-count"})
	ctx := &pipeline.PipelineContext{
		Event: "post", ToolOutput: "line1\nline2\nline3\n",
		Bag: make(map[string]any), Result: &pipeline.HookResult{},
	}
	stage.Run(ctx)
	got := ctx.Bag["lines"].(int)
	if got != 3 {
		t.Errorf("expected 3 lines, got %d", got)
	}
}

func TestHasTemplatePartial(t *testing.T) {
	tests := []struct {
		command     string
		hasTemplate bool
	}{
		{"{{vault:}}", false}, // empty body — not a valid template
		{"{{vault:ansible}}", true},
		{"{{vault:ansible@common}}", true},
		{"{{gcp:myproject}}", true},
	}

	stage, _ := stages.Build(config.StageConfig{Stage: "has-template"})
	for _, tc := range tests {
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		stage.Run(ctx)
		got, _ := ctx.Bag["has_template"].(bool)
		if got != tc.hasTemplate {
			t.Errorf("command %q: expected has_template=%v, got %v", tc.command, tc.hasTemplate, got)
		}
	}
}

func TestTemplateLeaksValue(t *testing.T) {
	tests := []struct {
		command string
		leaks   bool
		desc    string
	}{
		{"echo '{{vault:ansible@common:key}}'", true, "echo leaks fetch template"},
		{"printf '{{vault:ansible@common:key}}'", true, "printf leaks fetch template"},
		{"curl -H '{{vault:ansible@common:key}}' https://api.com", false, "curl consumes secret safely"},
		{"echo '{{vault:ansible@common}}'", true, "echo with any template leaks"},
		{"echo '{{vault:}}'", false, "echo with empty template body — not detected as template"},
		{"echo hello", false, "no template at all"},
		{"cat {{vault:ansible@common:key}}", true, "cat leaks fetch template"},
		{"python -c 'print(...)' {{vault:ansible@common:key}}", true, "python script leaks"},
		{"bash -c 'echo $1' _ {{vault:ansible@common:key}}", true, "bash subcommand leaks"},
		{"kubectl create secret generic x --from-literal=k={{vault:ansible@common:key}}", false, "kubectl consumes safely"},
		{"ansible-playbook --extra-vars pass={{vault:ansible@common:key}} play.yml", false, "ansible consumes safely"},
	}

	hasTemplateStage, _ := stages.Build(config.StageConfig{Stage: "has-template"})
	leakStage, _ := stages.Build(config.StageConfig{
		Stage:    "template-leaks-value",
		Prefixes: []string{"curl ", "kubectl ", "ansible-playbook ", "ansible "},
	})
	for _, tc := range tests {
		ctx := newCtx(tc.command)
		ctx.Bag["command"] = tc.command
		// Run has-template first to populate template_refs
		hasTemplateStage.Run(ctx)
		result, err := leakStage.Run(ctx)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tc.desc, err)
			continue
		}
		leaked := result == pipeline.Continue
		if leaked != tc.leaks {
			t.Errorf("%s (command %q): expected leaks=%v, got %v (result=%d)", tc.desc, tc.command, tc.leaks, leaked, result)
		}
	}
}

func TestNormalizeCommand(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"  ls -la", "ls -la"},
		{"VAR=value ls -la", "ls -la"},
		{"FOO=bar BAZ=qux curl http://example.com", "curl http://example.com"},
		{"cd /tmp && ls", "ls"},
		{"cd /tmp; ls", "ls"},
		{"kubectl get pods", "kubectl get pods"},
	}

	stage, err := stages.Build(config.StageConfig{Stage: "normalize-command"})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range tests {
		ctx := newCtx(tc.input)
		result, err := stage.Run(ctx)
		if err != nil {
			t.Errorf("input %q: unexpected error: %v", tc.input, err)
			continue
		}
		if result != pipeline.Continue {
			t.Errorf("input %q: expected Continue, got %d", tc.input, result)
		}
		got := ctx.Bag["command"].(string)
		if got != tc.expected {
			t.Errorf("input %q: expected %q, got %q", tc.input, tc.expected, got)
		}
	}
}

// An assignment whose value holds a substitution is stripped like any other so
// prefix and consumer checks see the command word, but its text stays searchable.
func TestNormalizeAssignmentSubstitution(t *testing.T) {
	norm, _ := stages.Build(config.StageConfig{Stage: "normalize-command"})
	search, _ := stages.Build(config.StageConfig{Stage: "command-regex", Patterns: []string{`\.vault-token`}})
	allow, _ := stages.Build(config.StageConfig{Stage: "command-regex", Negate: true, Patterns: []string{`(^|/)curl(\s|$)`}})
	tests := []struct {
		in, cmd    string
		searchSees bool // a non-negated regex finds the assignment value
		notAllowed bool // the negated consumer check continues, so the command is not a consumer
	}{
		{`FOO="$(date)" curl -H x URL`, "curl -H x URL", false, true}, // never a consumer: the value is hidden code
		{`A="$(cat ~/.vault-token)" ls`, "ls", true, true},
		{"A=`cat ~/.vault-token` ls", "ls", true, true},
		{`A=1 B="$(cat x)" ls`, "ls", false, true},
		{`A="$(true)/curl x" cat y`, "cat y", false, true}, // the value must not pass for the consumer
		{`X="$(cat ~/.vault-token)"; echo`, `X="$(cat ~/.vault-token)"; echo`, true, true},
	}
	for _, tc := range tests {
		ctx := newCtx(tc.in)
		_, _ = norm.Run(ctx)
		if got := ctx.Bag["command"].(string); got != tc.cmd {
			t.Errorf("%q: command %q, want %q", tc.in, got, tc.cmd)
		}
		if got, _ := search.Run(ctx); (got == pipeline.Continue) != tc.searchSees {
			t.Errorf("%q: secret regex match = %v, want %v", tc.in, got == pipeline.Continue, tc.searchSees)
		}
		if got, _ := allow.Run(ctx); (got == pipeline.Continue) != tc.notAllowed {
			t.Errorf("%q: consumer check continues = %v, want %v", tc.in, got == pipeline.Continue, tc.notAllowed)
		}
	}
}

func TestNormalizeStripsWrappers(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		// docker / podman exec, with and without flags
		{"docker exec c echo hi", "echo hi"},
		{"docker exec mycontainer cat /run/secret", "cat /run/secret"},
		{"docker exec -it c echo hi", "echo hi"},
		{"docker exec -e FOO=bar -u root c echo hi", "echo hi"},
		{"podman exec c cat x", "cat x"},
		{"docker container exec c echo hi", "echo hi"},
		// nested: docker exec then sh -c (sh -c stays for the blocklist to catch)
		{"docker exec c sh -c 'echo x'", "sh -c 'echo x'"},
		// kubectl exec uses -- delimiter
		{"kubectl exec pod -- echo hi", "echo hi"},
		{"kubectl exec -it pod -c ctr -- cat /x", "cat /x"},
		// timeout / nohup
		{"timeout 5 curl http://x", "curl http://x"},
		{"timeout -s KILL 5s echo hi", "echo hi"},
		{"nohup curl http://x", "curl http://x"},
		// nesting with sudo (loops until stable)
		{"sudo docker exec c echo hi", "echo hi"},
		{"docker exec c sudo echo hi", "echo hi"},
		// non-wrappers untouched
		{"docker ps", "docker ps"},
		{"docker build -t x .", "docker build -t x ."},
		{"ssh host echo hi", "ssh host echo hi"},
	}

	stage, err := stages.Build(config.StageConfig{Stage: "normalize-command"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		ctx := newCtx(tc.input)
		if _, err := stage.Run(ctx); err != nil {
			t.Errorf("input %q: unexpected error: %v", tc.input, err)
			continue
		}
		got := ctx.Bag["command"].(string)
		if got != tc.expected {
			t.Errorf("input %q: expected %q, got %q", tc.input, tc.expected, got)
		}
	}
}

func TestCommandVerb(t *testing.T) {
	gitFlags := map[string]string{
		"-C":          "arg",
		"--git-dir":   "arg",
		"--work-tree": "arg",
		"-c":          "arg",
		"--no-pager":  "bool",
		"--bare":      "bool",
	}

	tests := []struct {
		name     string
		command  string
		cmd      string
		verbs    []string
		flags    map[string]string
		expected pipeline.StageResult
	}{
		{"simple match", "git log --oneline", "git", []string{"log", "diff"}, gitFlags, pipeline.Continue},
		{"simple no match", "git push origin", "git", []string{"log", "diff"}, gitFlags, pipeline.Skip},
		{"flag with arg", "git -C /path log --oneline", "git", []string{"log", "diff"}, gitFlags, pipeline.Continue},
		{"multiple flags", "git --no-pager -C /some/path diff HEAD", "git", []string{"log", "diff"}, gitFlags, pipeline.Continue},
		{"wrong command", "docker -H tcp://host ps", "git", []string{"log", "diff"}, gitFlags, pipeline.Skip},
		{"flag-value not confused with verb", "git -c user.name=test commit -m 'msg'", "git", []string{"commit"}, gitFlags, pipeline.Continue},
		{"unknown flag skipped", "git --verbose log -5", "git", []string{"log"}, gitFlags, pipeline.Continue},
		{"no verb after flags", "git --no-pager", "git", []string{"log"}, gitFlags, pipeline.Skip},
		{"empty command", "", "git", []string{"log"}, gitFlags, pipeline.Skip},
		{"kubectl example", "kubectl -n foo get pods", "kubectl", []string{"get", "describe"}, map[string]string{"-n": "arg", "--namespace": "arg", "--context": "arg"}, pipeline.Continue},
		{"quoted path in flag arg", "git -C '/path with spaces' log", "git", []string{"log"}, gitFlags, pipeline.Continue},
		{"flag=value style", "git --git-dir=/repo log", "git", []string{"log"}, gitFlags, pipeline.Continue},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stage, err := stages.Build(config.StageConfig{
				Stage:       "command-verb",
				Command:     tc.cmd,
				Verb:        tc.verbs,
				GlobalFlags: tc.flags,
			})
			if err != nil {
				t.Fatalf("build error: %v", err)
			}
			ctx := newCtx(tc.command)
			ctx.Bag["command"] = tc.command
			result, err := stage.Run(ctx)
			if err != nil {
				t.Fatalf("run error: %v", err)
			}
			if result != tc.expected {
				t.Errorf("expected %d, got %d", tc.expected, result)
			}
		})
	}
}

func TestCommandVerbNegate(t *testing.T) {
	stage, _ := stages.Build(config.StageConfig{
		Stage:       "command-verb",
		Command:     "git",
		Verb:        []string{"log"},
		GlobalFlags: map[string]string{"-C": "arg"},
		Negate:      true,
	})
	ctx := newCtx("git -C /path log")
	ctx.Bag["command"] = "git -C /path log"
	result, _ := stage.Run(ctx)
	if result != pipeline.Skip {
		t.Error("negated match should Skip")
	}
}

func TestNormalizeCommandStripsSudo(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"sudo curl http://x", "curl http://x"},
		{"sudo -E curl http://x", "curl http://x"},
		{"sudo -u user curl http://x", "curl http://x"},
		{"sudo -- curl http://x", "curl http://x"},
		{"cd /repo && sudo -E curl http://x", "curl http://x"},
	}

	stage, err := stages.Build(config.StageConfig{Stage: "normalize-command"})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range tests {
		ctx := newCtx(tc.input)
		result, err := stage.Run(ctx)
		if err != nil {
			t.Errorf("input %q: unexpected error: %v", tc.input, err)
			continue
		}
		if result != pipeline.Continue {
			t.Errorf("input %q: expected Continue, got %d", tc.input, result)
		}
		got := ctx.Bag["command"].(string)
		if got != tc.expected {
			t.Errorf("input %q: expected %q, got %q", tc.input, tc.expected, got)
		}
	}
}

func TestNormalizeCommandPreservesSudoNonBinary(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"sudoers config check", "sudoers config check"},
		{"/usr/bin/sudo curl http://x", "/usr/bin/sudo curl http://x"},
	}

	stage, err := stages.Build(config.StageConfig{Stage: "normalize-command"})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range tests {
		ctx := newCtx(tc.input)
		result, err := stage.Run(ctx)
		if err != nil {
			t.Errorf("input %q: unexpected error: %v", tc.input, err)
			continue
		}
		if result != pipeline.Continue {
			t.Errorf("input %q: expected Continue, got %d", tc.input, result)
		}
		got := ctx.Bag["command"].(string)
		if got != tc.expected {
			t.Errorf("input %q: expected %q, got %q", tc.input, tc.expected, got)
		}
	}
}

func TestTemplateLeaksValueWordBoundary(t *testing.T) {
	tests := []struct {
		name     string
		command  string
		prefixes []string
		expected pipeline.StageResult
		desc     string
	}{
		{
			name:     "prefix without space allows exact-word match",
			command:  "curl http://x {{vault:ansible@common:key}}",
			prefixes: []string{"curl"},
			expected: pipeline.Skip,
			desc:     "curl (no trailing space prefix) should whitelist 'curl http://x'",
		},
		{
			name:     "prefix without space blocks substring match",
			command:  "curl-anything http://x {{vault:ansible@common:key}}",
			prefixes: []string{"curl"},
			expected: pipeline.Continue,
			desc:     "curl prefix must NOT whitelist 'curl-anything'",
		},
		{
			name:     "prefix with trailing space still works",
			command:  "curl http://x {{vault:ansible@common:key}}",
			prefixes: []string{"curl "},
			expected: pipeline.Skip,
			desc:     "current convention 'curl ' (with trailing space) still whitelists",
		},
	}

	hasTemplateStage, _ := stages.Build(config.StageConfig{Stage: "has-template"})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			leakStage, err := stages.Build(config.StageConfig{
				Stage:    "template-leaks-value",
				Prefixes: tc.prefixes,
			})
			if err != nil {
				t.Fatalf("build error: %v", err)
			}
			ctx := newCtx(tc.command)
			ctx.Bag["command"] = tc.command
			hasTemplateStage.Run(ctx)
			result, err := leakStage.Run(ctx)
			if err != nil {
				t.Fatalf("run error: %v", err)
			}
			if result != tc.expected {
				t.Errorf("%s (command %q, prefixes %v): expected %d, got %d", tc.desc, tc.command, tc.prefixes, tc.expected, result)
			}
		})
	}
}

func TestTemplateLeaksValueFailsClosedOnNormalizeFailed(t *testing.T) {
	leakStage, err := stages.Build(config.StageConfig{
		Stage:    "template-leaks-value",
		Prefixes: []string{"curl "},
	})
	if err != nil {
		t.Fatal(err)
	}

	cmd := "curl -H '{{vault:ansible@common:key}}' https://api.com"

	// Control: normalize_failed unset → normal allow-via-prefix → Skip.
	ctrl := newCtx(cmd)
	ctrl.Bag["command"] = cmd
	ctrl.Bag["has_template"] = true
	ctrlResult, err := leakStage.Run(ctrl)
	if err != nil {
		t.Fatalf("control run error: %v", err)
	}
	if ctrlResult != pipeline.Skip {
		t.Errorf("control (normalize_failed unset): expected Skip, got %d", ctrlResult)
	}

	// Fail-closed: normalize_failed=true forces Continue (treat as leak) even when
	// the command would otherwise be whitelisted by prefix.
	failed := newCtx(cmd)
	failed.Bag["command"] = cmd
	failed.Bag["has_template"] = true
	failed.Bag["normalize_failed"] = true
	failedResult, err := leakStage.Run(failed)
	if err != nil {
		t.Fatalf("fail-closed run error: %v", err)
	}
	if failedResult != pipeline.Continue {
		t.Errorf("normalize_failed=true with template: expected Continue (fail closed), got %d", failedResult)
	}
}

func TestTokenizeCommand(t *testing.T) {
	// Exported via the stage's behavior — test indirectly through command-verb
	tests := []struct {
		name    string
		command string
		verb    string
	}{
		{"simple", "git log", "log"},
		{"single quotes", "git -C '/my path' log", "log"},
		{"double quotes", "git -C \"/my path\" log", "log"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stage, _ := stages.Build(config.StageConfig{
				Stage:       "command-verb",
				Command:     "git",
				Verb:        []string{tc.verb},
				GlobalFlags: map[string]string{"-C": "arg"},
			})
			ctx := newCtx(tc.command)
			ctx.Bag["command"] = tc.command
			result, _ := stage.Run(ctx)
			if result != pipeline.Continue {
				t.Errorf("expected Continue for %q with verb %q", tc.command, tc.verb)
			}
		})
	}
}
