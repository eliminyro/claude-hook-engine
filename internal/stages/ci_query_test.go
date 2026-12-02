package stages_test

import (
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
	"github.com/eliminyro/claude-hook-engine/internal/stages"
)

// Cases the hook-level rows do not cover: other fetchers, write methods, parse failure, negate.
func TestCIQueryEdges(t *testing.T) {
	tests := []struct {
		command string
		negate  bool
		want    pipeline.StageResult
	}{
		{"wget -qO- https://ci.example.com/api/repos/o/r/pipelines", false, pipeline.Continue},
		{"curl --url https://gitlab.example.com/api/v4/projects/7/pipelines", false, pipeline.Continue},
		{"curl -X POST https://api.github.com/repos/o/r/actions/runs/1/rerun", false, pipeline.Skip},
		{"gh api --method=PUT repos/o/r/actions/runs/1", false, pipeline.Skip},
		{"glab api -X DELETE projects/1/pipelines/2", false, pipeline.Skip},
		{"watch -g gh run list", false, pipeline.Continue},
		{"watch 'gh pr checks 5'", false, pipeline.Continue},
		{"stdbuf -o L gh run watch 5", false, pipeline.Continue},
		{"curl -f https://api.github.com/repos/o/r/actions/workflows/ci.yml/runs", false, pipeline.Continue},
		{"gh api repos/o/r/actions/workflows/ci.yml/runs", false, pipeline.Continue},
		{"gh pr view 1 --json title -q .statusCheckRollup", false, pipeline.Skip},
		{"bash -o pipefail -c 'gh run list'", false, pipeline.Continue},
		{"eval gh run list", false, pipeline.Continue},
		{"wget -T 5 -qO- https://ci.example.com/api/repos/o/r/pipelines", false, pipeline.Continue},
		{"gh run list '", false, pipeline.Skip},
		{"gh run list", true, pipeline.Skip},
		{"gh run rerun 5", true, pipeline.Continue},
	}
	for _, tc := range tests {
		stage, err := stages.Build(config.StageConfig{Stage: "ci-query", Negate: tc.negate})
		if err != nil {
			t.Fatal(err)
		}
		got, err := stage.Run(newCtx(tc.command))
		if err != nil || got != tc.want {
			t.Errorf("%q negate=%v: got %d err %v, want %d", tc.command, tc.negate, got, err, tc.want)
		}
	}
}
