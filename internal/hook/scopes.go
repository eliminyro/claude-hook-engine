package hook

import (
	"fmt"
	"slices"

	"github.com/eliminyro/claude-hook-engine/internal/config"
)

func hasStage(p []config.StageConfig, name string) bool {
	return slices.ContainsFunc(p, func(s config.StageConfig) bool { return s.Stage == name })
}

func lastStage(p []config.StageConfig) string {
	if len(p) == 0 {
		return ""
	}
	return p[len(p)-1].Stage
}

// validateScopes rejects per: call rules that rewrite or allow without checking their
// own shape, and a command-scope Bash deny or ask after the first call-scope allow
// (the two passes ignore file order between scopes).
func validateScopes(rules []config.Rule) error {
	firstAllow := ""
	for _, r := range rules {
		last := lastStage(r.Pipeline)
		if r.Per == config.PerCall {
			if r.Tool != "Bash" {
				return fmt.Errorf("rule %q: per: call rules need tool Bash", r.ID)
			}
			for _, banned := range []string{"strip-token", "rewrite-exec"} {
				if hasStage(r.Pipeline, banned) {
					return fmt.Errorf("rule %q: per: call rules cannot rewrite the command (%s)", r.ID, banned)
				}
			}
			if last == "allow" {
				if !hasStage(r.Pipeline, "single-call") && !hasStage(r.Pipeline, "rm-scope-safe") {
					return fmt.Errorf("rule %q: a per: call allow must contain single-call or rm-scope-safe", r.ID)
				}
				if firstAllow == "" {
					firstAllow = r.ID
				}
			}
			continue
		}
		if firstAllow != "" && r.Tool == "Bash" && slices.Contains([]string{"deny", "ask", "redirect", "redirect-if"}, last) {
			return fmt.Errorf("rule %q: a command-scope deny or ask after the per: call allow %q; move it above or make it per: call", r.ID, firstAllow)
		}
	}
	return nil
}
