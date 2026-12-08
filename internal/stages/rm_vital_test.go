package stages

import (
	"strings"
	"testing"
	"time"

	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func TestRmVitalTargets(t *testing.T) {
	tests := []struct {
		cwd, cmd string
		dirs     []string
		open     bool
		want     pipeline.StageResult
	}{
		// Credential paths, which the credential rules also deny first at hook level.
		{"/t", "rm -rf ~/.ssh/*", nil, false, pipeline.Continue},
		{"/t", "rm ~/.vault-token", nil, false, pipeline.Continue},
		{"/t", "unlink ~/.vault-token", nil, false, pipeline.Continue},
		{"/t", "shred -u ~/.vault-token", nil, false, pipeline.Continue},
		{"/t", "rm -f ~/.config/secretctl/token", nil, false, pipeline.Continue},
		{"/t", "rm -rf ~/.cache/secretctl", nil, false, pipeline.Continue},
		{"/t", "rm ~/.config/vault-approle.json", nil, false, pipeline.Continue},
		{"/t", "rm -rf /h", nil, false, pipeline.Continue},
		{"/t", "rm -rf /", nil, false, pipeline.Continue},
		{"/t", "rm -rf ~/.cache/x*", nil, false, pipeline.Skip},
		// Relative targets with an unknown working directory.
		{"", "rm -rf *", nil, false, pipeline.Continue},
		{"", "rm -rf .", nil, false, pipeline.Continue},
		{"", "rm -rf .ssh", nil, false, pipeline.Continue},
		{"", "rm -rf ../x", nil, false, pipeline.Continue},
		{"", "rm -rf build", nil, false, pipeline.Skip},
		{"", "rm -f *.log", nil, false, pipeline.Skip},
		{"/h/mystuff/r", "sudo -D /h rm -rf *", nil, false, pipeline.Continue},
		// Known working directory.
		{"/h", "rm -rf .", nil, false, pipeline.Continue},
		{"/h", "rm -rf .s*", nil, false, pipeline.Continue},
		{"/h", "rm -rf tmp-*", nil, false, pipeline.Skip},
		{"/h", "rm -f *.log", nil, false, pipeline.Skip},
		{"/h/mystuff/r", "rm -rf *", nil, false, pipeline.Skip},
		{"/h/mystuff/r", "rm -rf ../../*", nil, false, pipeline.Continue},
		{"/h", "find . -exec grep x {} +", nil, false, pipeline.Skip},
		// Literal cd targets before the call.
		{"", "rm -rf h", []string{"/", "/t"}, false, pipeline.Continue},
		{"", "rm -rf root", []string{"/", "/t"}, false, pipeline.Continue},
		{"", "rm -rf x", []string{"/home", "/t"}, false, pipeline.Skip},
		{"", "rm -rf build", []string{"/h", "/t"}, false, pipeline.Skip},
		{"", "rm -rf build", []string{"/h"}, true, pipeline.Skip},
		{"", "rm -rf .ssh", []string{"/t"}, true, pipeline.Continue},
		// Brace lists expand.
		{"/h", "rm -rf {a,b}/x", nil, false, pipeline.Skip},
		{"/h", "rm -rf {x,.ssh}", nil, false, pipeline.Continue},
	}
	for _, tc := range tests {
		ctx := &pipeline.PipelineContext{
			ToolInput: map[string]any{"command": tc.cmd},
			Bag:       map[string]any{"cwd": tc.cwd, "cwd_dirs": tc.dirs, "cwd_dirs_open": tc.open},
			Result:    &pipeline.HookResult{},
		}
		got, _ := (&rmVitalStage{home: "/h"}).Run(ctx)
		if got != tc.want {
			t.Errorf("cwd %q dirs %v %q: got %v, want %v", tc.cwd, tc.dirs, tc.cmd, got, tc.want)
		}
	}
}

func TestRmVitalOversizedWordIsFast(t *testing.T) {
	ctx := &pipeline.PipelineContext{
		ToolInput: map[string]any{"command": "rm -rf " + strings.Repeat("{", 200000)},
		Bag:       map[string]any{"cwd": "/t"},
		Result:    &pipeline.HookResult{},
	}
	start := time.Now()
	got, _ := (&rmVitalStage{home: "/h"}).Run(ctx)
	if got != pipeline.Continue || time.Since(start) > 100*time.Millisecond {
		t.Errorf("got %v in %v, want Continue in under 100ms", got, time.Since(start))
	}
}
