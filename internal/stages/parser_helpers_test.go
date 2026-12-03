package stages

import (
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

var readFilterNames = []string{"head", "tail", "wc", "column", "cut", "sort", "grep", "egrep", "jq"}

func readFilterSpecs() map[string]config.FilterSpec {
	grep := config.FilterSpec{
		Bundle:         "ivnclLhHoqsxwEFGPzaIUTZb",
		ValueFlags:     map[string]string{"-A": "int", "-B": "int", "-C": "int", "-m": "int", "-e": "text"},
		Long:           []string{"--line-buffered", "--ignore-case", "--invert-match", "--count", "--extended-regexp", "--only-matching", "--no-messages", "--color"},
		LongValues:     map[string]string{"--color": "lower"},
		Operands:       1,
		OperandsUnless: "-e",
	}
	return map[string]config.FilterSpec{
		"head":   {Bundle: "a-zA-Z0-9", IntAfterFlag: true},
		"tail":   {Bundle: "a-zA-Z0-9", IntAfterFlag: true},
		"wc":     {Bundle: "a-zA-Z"},
		"column": {Bundle: "a-zA-Z"},
		"cut":    {ValueFlags: map[string]string{"-d": "char", "-f": "list", "-c": "list", "-b": "list"}},
		"sort":   {Bundle: "a-np-zA-Z"},
		"grep":   grep,
		"egrep":  grep,
		"jq": {Bundle: "a-eg-kM-Zm-z", Operands: 1,
			DenyWords: []string{"env", "ENV", "input_filename", "import", "include", "getpath", "debug", "stderr", "__loc__", "__prog_args"}},
	}
}

// singleCallCfg is the stage the allow rules start with.
func singleCallCfg(extra map[string]any) config.StageConfig {
	w := map[string]any{"filters": readFilterNames, "stderr_to_stdout": true, "cd_prefix": true}
	for k, v := range extra {
		w[k] = v
	}
	return config.StageConfig{Stage: "single-call", With: w, Filters: readFilterSpecs()}
}

func withCfg(stage string, w map[string]any) config.StageConfig {
	return config.StageConfig{Stage: stage, With: w}
}

func newTestCtx(cmd, cwd string) *pipeline.PipelineContext {
	return &pipeline.PipelineContext{
		Event: "pre", ToolName: "Bash",
		ToolInput: map[string]any{"command": cmd},
		Bag:       map[string]any{"cwd": cwd},
		Result:    &pipeline.HookResult{},
	}
}

// runPipe builds the stages as one rule and reports whether every one continues.
func runPipe(t *testing.T, cfgs []config.StageConfig, cmd, cwd string) bool {
	t.Helper()
	built, err := BuildPipeline(cfgs)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	ctx := newTestCtx(cmd, cwd)
	for _, s := range built {
		res, err := s.Run(ctx)
		if err != nil {
			t.Fatalf("run %s: %v", s.Name(), err)
		}
		if res != pipeline.Continue {
			return false
		}
	}
	return true
}

func mustBuild(t *testing.T, cfg config.StageConfig) pipeline.Stage {
	t.Helper()
	s, err := Build(cfg)
	if err != nil {
		t.Fatalf("build %s: %v", cfg.Stage, err)
	}
	return s
}

func argvOf(c effCall) []string {
	out := make([]string, len(c.argv))
	for i, a := range c.argv {
		out[i] = a.val
	}
	return out
}
