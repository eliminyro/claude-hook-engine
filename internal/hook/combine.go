package hook

import (
	"fmt"
	"slices"
	"strings"

	"github.com/eliminyro/claude-hook-engine/internal/stages"
)

// outcome is what one pass of the rules decided.
type outcome struct {
	decision string // "", "allow", "ask" or "deny"
	message  string
	context  string
	ruleID   string
}

// wholeOutcome is the whole-command pass.
type wholeOutcome struct {
	outcome
	matched  bool // a rule ended the pass, with or without a decision
	template bool // the allow is a secret template rewrite of the whole command
}

// unitOutcome is the call-scope pass over one unit.
type unitOutcome struct {
	outcome
	unit     stages.Unit
	template bool // the unit holds a secret template
	consumer bool // the unit's command is an allowed secret consumer
}

const (
	maxReasonLines = 5
	unitTextLimit  = 60
)

// combine merges the whole-command pass and the per-unit passes: deny beats ask,
// ask beats allow, and a command is allowed only when every non-neutral unit is.
func combine(w wholeOutcome, split stages.UnitSplit, units []unitOutcome) outcome {
	if w.decision == "deny" {
		return w.outcome
	}
	if split.Whole {
		for i := range units {
			if units[i].decision == "allow" {
				units[i].decision = ""
			}
		}
	}
	ctx := joinContexts(w, units)
	for _, sev := range []string{"deny", "ask"} {
		var hits []reason
		if w.decision == sev {
			hits = append(hits, reason{w.ruleID, "", w.message})
		}
		for _, u := range units {
			if u.decision == sev {
				hits = append(hits, reason{u.ruleID, u.unit.Text, u.message})
			}
		}
		if len(hits) > 0 {
			return outcome{decision: sev, message: joinReasons(hits), context: ctx}
		}
	}
	switch {
	case w.decision == "allow" && w.template:
		return templateAllow(w, split, units, ctx)
	case w.decision == "allow":
		return outcome{decision: "allow", message: w.message, context: ctx, ruleID: w.ruleID}
	}
	return unitAllow(split, units, ctx)
}

// templateAllow keeps the whole-command rewrite, allowing it only when every call
// that holds no template has an allow of its own.
func templateAllow(w wholeOutcome, split stages.UnitSplit, units []unitOutcome, ctx string) outcome {
	if split.Whole || split.NoAllow {
		return outcome{decision: "ask", context: ctx, message: "This command mixes secret templates with something the hook cannot check call by call."}
	}
	for _, u := range units {
		if u.unit.Neutral || u.decision == "allow" || (u.template && u.consumer) {
			continue
		}
		return outcome{decision: "ask", context: ctx, message: fmt.Sprintf("`%s` has no allow rule, and the command holds secret templates.", clip(u.unit.Text))}
	}
	return outcome{decision: "allow", message: w.message, context: ctx, ruleID: w.ruleID}
}

func unitAllow(split stages.UnitSplit, units []unitOutcome, ctx string) outcome {
	if split.Whole || split.NoAllow {
		return outcome{context: ctx}
	}
	var voters []unitOutcome
	for _, u := range units {
		if !u.unit.Neutral {
			voters = append(voters, u)
		}
	}
	if len(voters) == 0 {
		return outcome{context: ctx}
	}
	var ids []string
	for _, u := range voters {
		if u.decision != "allow" {
			return outcome{context: ctx}
		}
		if !slices.Contains(ids, u.ruleID) {
			ids = append(ids, u.ruleID)
		}
	}
	if len(voters) == 1 {
		return outcome{decision: "allow", message: voters[0].message, context: ctx, ruleID: voters[0].ruleID}
	}
	return outcome{decision: "allow", context: ctx, ruleID: strings.Join(ids, ", "),
		message: fmt.Sprintf("Allowed by hook (%d calls: %s)", len(voters), strings.Join(ids, ", "))}
}

type reason struct{ ruleID, unit, message string }

// joinReasons gives one message verbatim, or the whole-command reason followed by
// a line per unit and rule, the rule id naming what fired.
func joinReasons(hits []reason) string {
	var uniq []reason
	seen := map[string]bool{}
	for _, h := range hits {
		k := h.ruleID + "\x00" + h.message
		if !seen[k] {
			seen[k] = true
			uniq = append(uniq, h)
		}
	}
	if len(uniq) == 1 {
		return uniq[0].message
	}
	var lines []string
	for i, h := range uniq {
		if i == maxReasonLines {
			lines = append(lines, fmt.Sprintf("and %d more", len(uniq)-maxReasonLines))
			break
		}
		if h.unit == "" {
			lines = append(lines, h.message)
			continue
		}
		lines = append(lines, fmt.Sprintf("`%s` (%s): %s", clip(h.unit), h.ruleID, h.message))
	}
	return strings.Join(lines, "\n")
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > unitTextLimit {
		return s[:unitTextLimit] + "..."
	}
	return s
}

func joinContexts(w wholeOutcome, units []unitOutcome) string {
	var parts []string
	add := func(c string) {
		if c != "" && !slices.Contains(parts, c) {
			parts = append(parts, c)
		}
	}
	add(w.context)
	for _, u := range units {
		add(u.context)
	}
	return strings.Join(parts, "\n")
}
