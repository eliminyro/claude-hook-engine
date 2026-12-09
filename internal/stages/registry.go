package stages

import (
	"fmt"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

type Builder func(cfg config.StageConfig) (pipeline.Stage, error)

var registry = map[string]Builder{}

func register(name string, b Builder) {
	registry[name] = b
}

func Build(cfg config.StageConfig) (pipeline.Stage, error) {
	b, ok := registry[cfg.Stage]
	if !ok {
		return nil, fmt.Errorf("unknown stage: %q", cfg.Stage)
	}
	return b(cfg)
}

func BuildPipeline(cfgs []config.StageConfig) ([]pipeline.Stage, error) {
	out := make([]pipeline.Stage, 0, len(cfgs))
	seenSingle := false
	for _, cfg := range cfgs {
		s, err := Build(cfg)
		if err != nil {
			return nil, fmt.Errorf("building stage %q: %w", cfg.Stage, err)
		}
		if ns, ok := s.(interface{ needsSingleCall() bool }); ok && ns.needsSingleCall() && !seenSingle {
			return nil, fmt.Errorf("building stage %q: main scope needs a single-call stage before it", cfg.Stage)
		}
		if _, ok := s.(*singleCallStage); ok {
			seenSingle = true
		}
		out = append(out, s)
	}
	markAllowRegex(out)
	return out, nil
}

// markAllowRegex keeps script payloads out of the positive command-regex stages of a
// rule that allows: a payload must not satisfy a match that was written for the outer command.
func markAllowRegex(stages []pipeline.Stage) {
	allows := false
	for _, s := range stages {
		if n := s.Name(); n == "allow" || n == "rewrite-exec" {
			allows = true
		}
	}
	if !allows {
		return
	}
	for _, s := range stages {
		if r, ok := s.(*commandRegexStage); ok && !r.negate {
			r.outerOnly = true
		}
	}
}
