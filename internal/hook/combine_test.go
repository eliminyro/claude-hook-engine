package hook

import (
	"regexp"
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/stages"
)

func u(text, decision string) unitOutcome {
	return unitOutcome{unit: stages.Unit{Text: text}, outcome: outcome{decision: decision, ruleID: "r-" + decision, message: decision + " " + text}}
}

func neutral(text string) unitOutcome {
	o := u(text, "")
	o.unit.Neutral = true
	return o
}

func TestCombine(t *testing.T) {
	var none stages.UnitSplit
	cases := []struct {
		name  string
		w     wholeOutcome
		split stages.UnitSplit
		units []unitOutcome
		want  string
	}{
		{"nothing decides", wholeOutcome{}, none, []unitOutcome{u("a", "")}, ""},
		{"every unit allowed", wholeOutcome{}, none, []unitOutcome{u("a", "allow"), u("b", "allow")}, "allow"},
		{"one unit undecided", wholeOutcome{}, none, []unitOutcome{u("a", "allow"), u("b", "")}, ""},
		{"neutral units do not block", wholeOutcome{}, none, []unitOutcome{neutral("cd x"), u("a", "allow"), neutral("true")}, "allow"},
		{"only neutral units", wholeOutcome{}, none, []unitOutcome{neutral("true")}, ""},
		{"no units", wholeOutcome{}, none, nil, ""},
		{"a flagged command is never allowed", wholeOutcome{}, stages.UnitSplit{NoAllow: true}, []unitOutcome{u("a", "allow")}, ""},
		{"a whole fallback discards allows", wholeOutcome{}, stages.UnitSplit{Whole: true}, []unitOutcome{u("a", "allow")}, ""},
		{"a whole fallback keeps asks", wholeOutcome{}, stages.UnitSplit{Whole: true}, []unitOutcome{u("a", "ask")}, "ask"},
		{"ask beats allow", wholeOutcome{}, none, []unitOutcome{u("a", "allow"), u("b", "ask")}, "ask"},
		{"deny beats ask", wholeOutcome{}, none, []unitOutcome{u("a", "ask"), u("b", "deny")}, "deny"},
		{"whole ask loses to a unit deny", wholeOutcome{outcome: outcome{decision: "ask"}}, none, []unitOutcome{u("a", "deny")}, "deny"},
		{"unit allow does not lift a whole ask", wholeOutcome{outcome: outcome{decision: "ask"}}, none, []unitOutcome{u("a", "allow")}, "ask"},
		{"whole deny stands", wholeOutcome{outcome: outcome{decision: "deny", message: "no"}}, none, []unitOutcome{u("a", "allow")}, "deny"},
		{"legacy whole allow", wholeOutcome{outcome: outcome{decision: "allow"}}, none, []unitOutcome{u("a", "")}, "allow"},
		{"legacy whole allow still loses to a unit ask", wholeOutcome{outcome: outcome{decision: "allow"}}, none, []unitOutcome{u("a", "ask")}, "ask"},
		{"a warning does not cancel a unit allow", wholeOutcome{matched: true, outcome: outcome{context: "careful"}}, none, []unitOutcome{u("a", "allow")}, "allow"},
		{"template: covered units", wholeOutcome{template: true, outcome: outcome{decision: "allow"}}, none,
			[]unitOutcome{neutral("cd x"), withTemplate(u("curl {{x}}", ""))}, "allow"},
		{"template: an undecided plain unit asks", wholeOutcome{template: true, outcome: outcome{decision: "allow"}}, none,
			[]unitOutcome{withTemplate(u("curl {{x}}", "")), u("make", "")}, "ask"},
		{"template: an allowed plain unit is fine", wholeOutcome{template: true, outcome: outcome{decision: "allow"}}, none,
			[]unitOutcome{withTemplate(u("curl {{x}}", "")), u("docker ps", "allow")}, "allow"},
		{"template: a flagged command asks", wholeOutcome{template: true, outcome: outcome{decision: "allow"}}, stages.UnitSplit{NoAllow: true},
			[]unitOutcome{withTemplate(u("curl {{x}}", ""))}, "ask"},
		{"template: an unsplit command asks", wholeOutcome{template: true, outcome: outcome{decision: "allow"}}, stages.UnitSplit{Whole: true},
			[]unitOutcome{withTemplate(u("curl {{x}}", ""))}, "ask"},
		{"template: a unit deny wins", wholeOutcome{template: true, outcome: outcome{decision: "allow"}}, none,
			[]unitOutcome{withTemplate(u("echo {{x}}", "deny"))}, "deny"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := combine(c.w, c.split, c.units).decision; got != c.want {
				t.Errorf("decision %q, want %q", got, c.want)
			}
		})
	}
}

func withTemplate(o unitOutcome) unitOutcome { o.template, o.consumer = true, true; return o }

func TestCombineTemplateNeedsConsumer(t *testing.T) {
	w := wholeOutcome{template: true, outcome: outcome{decision: "allow"}}
	bad := u("rm -rf ~ {{x}}", "")
	bad.template = true
	if got := combine(w, stages.UnitSplit{}, []unitOutcome{bad}).decision; got != "ask" {
		t.Errorf("a templated non-consumer unit must not ride the rewrite allow, got %q", got)
	}
}

// The Go consumer list must accept every command the rule's patterns name.
func TestTemplateConsumerMatchesRule(t *testing.T) {
	cfg, err := config.Load("../../rules.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range cfg.Pre {
		if r.ID != "template-require-allowed-consumer" {
			continue
		}
		for _, p := range r.Pipeline[1].Patterns {
			m := regexp.MustCompile(`^\(\^\|/\)\(([^)]*)\)`).FindStringSubmatch(p)
			if m == nil {
				continue
			}
			for _, n := range strings.Split(m[1], "|") {
				n = strings.TrimSuffix(n, "3?")
				if !stages.TemplateConsumer(n + " x") {
					t.Errorf("consumer %q from the rule is missing in the Go list", n)
				}
			}
		}
	}
}

func TestCombineMessages(t *testing.T) {
	one := combine(wholeOutcome{}, stages.UnitSplit{}, []unitOutcome{u("a", "allow"), u("b", "ask")})
	if one.message != "ask b" {
		t.Errorf("one reason must stay verbatim, got %q", one.message)
	}

	w := wholeOutcome{outcome: outcome{decision: "ask", message: "whole reason", ruleID: "w"}}
	two := combine(w, stages.UnitSplit{}, []unitOutcome{u("a", "allow"), u("b", "ask")})
	if lines := strings.Split(two.message, "\n"); len(lines) != 2 || lines[0] != "whole reason" || !strings.Contains(lines[1], "`b` (r-ask): ask b") {
		t.Errorf("whole reason first, then one line per unit, got %q", two.message)
	}

	deny := combine(w, stages.UnitSplit{}, []unitOutcome{u("a", "deny")})
	if deny.message != "deny a" {
		t.Errorf("only the winning severity is listed, got %q", deny.message)
	}

	same := u("a", "ask")
	same2 := u("b", "ask")
	same2.message = same.message
	if got := combine(wholeOutcome{}, stages.UnitSplit{}, []unitOutcome{same, same2}); got.message != same.message {
		t.Errorf("same rule and message collapse to one reason, got %q", got.message)
	}

	var many []unitOutcome
	for _, n := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		many = append(many, u("cmd"+n, "ask"))
	}
	for i := range many {
		many[i].ruleID = "rule" + many[i].unit.Text
	}
	lines := strings.Split(combine(wholeOutcome{}, stages.UnitSplit{}, many).message, "\n")
	if len(lines) != maxReasonLines+1 || lines[maxReasonLines] != "and 2 more" {
		t.Errorf("at most %d lines plus a count, got %q", maxReasonLines, lines)
	}

	wide := u(strings.Repeat("x", 100), "ask")
	wide.message = "m"
	long := combine(wholeOutcome{}, stages.UnitSplit{}, []unitOutcome{wide, u("b", "ask")})
	if strings.Contains(long.message, strings.Repeat("x", 70)) {
		t.Errorf("unit text is clipped, got %q", long.message)
	}

	ids := combine(wholeOutcome{}, stages.UnitSplit{}, []unitOutcome{u("a", "allow"), u("b", "allow")})
	if ids.message != "Allowed by hook (2 calls: r-allow)" {
		t.Errorf("allow names the calls and rules, got %q", ids.message)
	}
}

func TestCombineKeepsContext(t *testing.T) {
	w := wholeOutcome{matched: true, outcome: outcome{context: "from whole"}}
	o := u("a", "ask")
	o.context = "from unit"
	got := combine(w, stages.UnitSplit{}, []unitOutcome{o})
	if got.decision != "ask" || got.context != "from whole\nfrom unit" {
		t.Errorf("got %+v", got)
	}
}

func TestValidateScopes(t *testing.T) {
	allow := []config.StageConfig{{Stage: "single-call"}, {Stage: "allow"}}
	cases := []struct {
		name  string
		rules []config.Rule
		bad   string
	}{
		{"fine", []config.Rule{{ID: "a", Tool: "Bash", Per: "call", Pipeline: allow}}, ""},
		{"call rule on another tool", []config.Rule{{ID: "a", Tool: "Edit", Per: "call", Pipeline: allow}}, "tool Bash"},
		{"call rule that rewrites", []config.Rule{{ID: "a", Tool: "Bash", Per: "call", Pipeline: []config.StageConfig{{Stage: "strip-token"}}}}, "rewrite"},
		{"call rule with a template rewrite", []config.Rule{{ID: "a", Tool: "Bash", Per: "call", Pipeline: []config.StageConfig{{Stage: "rewrite-exec"}}}}, "rewrite"},
		{"call allow without a shape check", []config.Rule{{ID: "a", Tool: "Bash", Per: "call", Pipeline: []config.StageConfig{{Stage: "command-regex"}, {Stage: "allow"}}}}, "single-call"},
		{"rm-scope-safe is a shape check", []config.Rule{{ID: "a", Tool: "Bash", Per: "call", Pipeline: []config.StageConfig{{Stage: "rm-scope-safe"}, {Stage: "allow"}}}}, ""},
		{"command deny after a call allow", []config.Rule{
			{ID: "a", Tool: "Bash", Per: "call", Pipeline: allow},
			{ID: "b", Tool: "Bash", Pipeline: []config.StageConfig{{Stage: "command-regex"}, {Stage: "deny"}}}}, "after the per: call allow"},
		{"command deny before a call allow", []config.Rule{
			{ID: "b", Tool: "Bash", Pipeline: []config.StageConfig{{Stage: "deny"}}},
			{ID: "a", Tool: "Bash", Per: "call", Pipeline: allow}}, ""},
		{"command deny on another tool after a call allow", []config.Rule{
			{ID: "a", Tool: "Bash", Per: "call", Pipeline: allow},
			{ID: "b", Tool: "Edit", Pipeline: []config.StageConfig{{Stage: "deny"}}}}, ""},
		{"command allow after a call allow", []config.Rule{
			{ID: "a", Tool: "Bash", Per: "call", Pipeline: allow},
			{ID: "b", Tool: "Bash", Pipeline: []config.StageConfig{{Stage: "rewrite-exec"}}}}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateScopes(c.rules)
			switch {
			case c.bad == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case c.bad != "" && (err == nil || !strings.Contains(err.Error(), c.bad)):
				t.Errorf("want an error containing %q, got %v", c.bad, err)
			}
		})
	}
}
