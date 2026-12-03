package stages

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/eliminyro/claude-hook-engine/internal/config"
)

// decodeWith decodes a stage's with block into dst. An unknown key is an error,
// so a misspelled setting fails check-rules instead of silently doing nothing.
func decodeWith(cfg config.StageConfig, dst any) error {
	b, err := json.Marshal(cfg.With)
	if err != nil {
		return fmt.Errorf("%s: with: %w", cfg.Stage, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%s: with: %w", cfg.Stage, err)
	}
	return nil
}

// globMatch matches s against a pattern whose * and ? match any characters, '/' included.
func globMatch(pattern, s string) bool {
	var sb strings.Builder
	sb.WriteString("(?s)^")
	for _, r := range pattern {
		switch r {
		case '*':
			sb.WriteString(".*")
		case '?':
			sb.WriteString(".")
		default:
			sb.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	return err == nil && re.MatchString(s)
}

func globAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if globMatch(p, s) {
			return true
		}
	}
	return false
}
