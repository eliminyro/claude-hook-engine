package stages

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("cli-args", func(cfg config.StageConfig) (pipeline.Stage, error) {
		var w cliArgsWith
		if err := decodeWith(cfg, &w); err != nil {
			return nil, err
		}
		return newCLIArgs(w, cfg.Negate)
	})
}

type cliArgsWith struct {
	Command         any                  `json:"command"`
	PreFlags        map[string]preFlag   `json:"pre_flags"`
	Subcommands     []string             `json:"subcommands"`
	DenySubcommands []string             `json:"deny_subcommands"`
	Max             map[string]int       `json:"max"`
	ValueFlags      []string             `json:"value_flags"`
	DenyFlags       []string             `json:"deny_flags"`
	FlagValues      map[string]flagValue `json:"flag_values"`
	DenyArgPatterns []string             `json:"deny_arg_patterns"`
	FlagDashes      string               `json:"flag_dashes"`
	Scope           string               `json:"scope"`
}

type preFlag struct {
	Alias    []string `json:"alias"`
	Values   []string `json:"values"`
	Required bool     `json:"required"`
}

type flagValue struct {
	Alias  []string `json:"alias"`
	Values []string `json:"values"`
	Deny   []string `json:"deny"`
}

var subcommandRe = regexp.MustCompile(`^[a-z][a-z-]*$`)

// cliArgsStage checks one CLI call: the flags before the subcommand, the
// subcommand, and the flags after it.
type cliArgsStage struct {
	with      cliArgsWith
	commands  []string
	negate    bool
	main      bool
	anyDash   bool
	preSpell  map[string]string // spelling -> pre_flags key
	valueSpel map[string]string // spelling -> flag_values key
	valued    map[byte]bool     // short flags that take a value
	denyShort map[byte]bool
	denyLong  map[string]bool
	patterns  []*regexp.Regexp
}

func newCLIArgs(w cliArgsWith, negate bool) (*cliArgsStage, error) {
	s := &cliArgsStage{with: w, negate: negate, main: w.Scope != "any", anyDash: w.FlagDashes == "any",
		preSpell: map[string]string{}, valueSpel: map[string]string{}, valued: map[byte]bool{},
		denyShort: map[byte]bool{}, denyLong: map[string]bool{}}
	if err := checkScope("cli-args", w.Scope); err != nil {
		return nil, err
	}
	if w.FlagDashes != "" && w.FlagDashes != "exact" && w.FlagDashes != "any" {
		return nil, fmt.Errorf("cli-args: flag_dashes must be exact or any")
	}
	switch c := w.Command.(type) {
	case string:
		s.commands = []string{c}
	case []any:
		for _, x := range c {
			name, ok := x.(string)
			if !ok {
				return nil, fmt.Errorf("cli-args: command must be a string or a list of strings")
			}
			s.commands = append(s.commands, name)
		}
	}
	if len(s.commands) == 0 {
		return nil, fmt.Errorf("cli-args: command is required")
	}
	for key, pf := range w.PreFlags {
		for _, sp := range append([]string{key}, pf.Alias...) {
			s.preSpell[s.norm(sp)] = key
		}
	}
	for key, fv := range w.FlagValues {
		for _, sp := range append([]string{key}, fv.Alias...) {
			s.valueSpel[s.norm(sp)] = key
			if isShort(sp) {
				s.valued[sp[1]] = true
			}
		}
	}
	for _, f := range w.ValueFlags {
		if isShort(f) {
			s.valued[f[1]] = true
		}
	}
	for _, f := range w.DenyFlags {
		if isShort(f) {
			s.denyShort[f[1]] = true
		}
		if !isShort(f) || s.anyDash {
			s.denyLong[s.norm(f)] = true
		}
	}
	for _, p := range w.DenyArgPatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("cli-args: bad pattern %q: %w", p, err)
		}
		s.patterns = append(s.patterns, re)
	}
	return s, nil
}

func isShort(f string) bool { return len(f) == 2 && f[0] == '-' && f[1] != '-' }

// norm makes -address and --address the same flag when flag_dashes is any.
func (s *cliArgsStage) norm(f string) string {
	if s.anyDash && len(strings.TrimLeft(f, "-")) > 1 {
		return "--" + strings.TrimLeft(f, "-")
	}
	return f
}

func (s *cliArgsStage) Name() string             { return "cli-args" }
func (s *cliArgsStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *cliArgsStage) needsSingleCall() bool    { return s.main }

func (s *cliArgsStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	p := parsedShell(ctx)
	if p.err != nil {
		return pipeline.Skip, nil
	}
	var calls []effCall
	if s.main {
		mc := mainOf(ctx, p)
		if mc == nil {
			return pipeline.Skip, nil
		}
		calls = []effCall{mc.call}
	} else {
		calls = effectiveCalls(p, true)
	}
	matched := false
	for _, c := range calls {
		if s.check(c) {
			matched = true
			break
		}
	}
	if matched != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// matchValued reports whether word w is the flag sp with its value: `--f v`
// (value in the next word), `--f=v`, `-c v`, `-c=v` or `-cv`.
func (s *cliArgsStage) matchValued(w, sp string) (val string, inNext, ok bool) {
	w, sp = s.norm(w), s.norm(sp)
	switch {
	case w == sp:
		return "", true, true
	case strings.HasPrefix(w, sp+"="):
		return w[len(sp)+1:], false, true
	case isShort(sp) && strings.HasPrefix(w, sp):
		return strings.TrimPrefix(w[2:], "="), false, true
	}
	return "", false, false
}

func (s *cliArgsStage) check(c effCall) bool {
	if len(c.argv) == 0 {
		return false
	}
	if s.main {
		if !c.argv[0].ok || !contains(s.commands, c.argv[0].val) {
			return false
		}
	} else if !contains(s.commands, c.name) {
		return false
	}
	if !allStatic(c.argv) {
		return false
	}
	args := make([]string, len(c.argv)-1)
	for i, a := range c.argv[1:] {
		args[i] = a.val
		for _, re := range s.patterns {
			if re.MatchString(a.val) {
				return false
			}
		}
	}
	i, seen, ok := s.preFlags(args)
	if !ok {
		return false
	}
	for key, pf := range s.with.PreFlags {
		if pf.Required && seen[key] == 0 {
			return false
		}
	}
	consumed, ok := s.subcommand(args[i:])
	if !ok {
		return false
	}
	return s.countsOK(args, i) && s.restOK(args[i+consumed:])
}

// preFlags consumes the flags before the subcommand; only pre_flags are allowed.
func (s *cliArgsStage) preFlags(args []string) (int, map[string]int, bool) {
	seen := map[string]int{}
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		found := false
		for sp, key := range s.preSpell {
			val, inNext, ok := s.matchValued(args[i], sp)
			if !ok {
				continue
			}
			if inNext {
				if i+1 >= len(args) {
					return 0, nil, false
				}
				i++
				val = args[i]
			}
			if pf := s.with.PreFlags[key]; len(pf.Values) > 0 && !globAny(pf.Values, val) {
				return 0, nil, false
			}
			seen[key]++
			found = true
			break
		}
		if !found {
			return 0, nil, false
		}
		i++
	}
	return i, seen, true
}

// subcommand validates the one or two words at the subcommand position and
// returns how many it used.
func (s *cliArgsStage) subcommand(args []string) (int, bool) {
	if len(args) == 0 || !subcommandRe.MatchString(args[0]) {
		return 0, false
	}
	first, phrase := args[0], args[0]
	if len(args) > 1 && subcommandRe.MatchString(args[1]) {
		phrase = first + " " + args[1]
	}
	if contains(s.with.DenySubcommands, first) || contains(s.with.DenySubcommands, phrase) {
		return 0, false
	}
	if len(s.with.Subcommands) == 0 {
		return 1, true
	}
	switch {
	case phrase != first && contains(s.with.Subcommands, phrase):
		return 2, true
	case contains(s.with.Subcommands, first):
		return 1, true
	}
	return 0, false
}

// countsOK applies max. After the subcommand only the long spelling counts: a
// short alias there belongs to the inner command (docker exec app sh -c ...).
func (s *cliArgsStage) countsOK(args []string, preEnd int) bool {
	for key, limit := range s.with.Max {
		spellings := []string{key}
		if pf, ok := s.with.PreFlags[key]; ok {
			spellings = append(spellings, pf.Alias...)
		}
		if fv, ok := s.with.FlagValues[key]; ok {
			spellings = append(spellings, fv.Alias...)
		}
		n := 0
		for idx, a := range args {
			for _, sp := range spellings {
				if idx >= preEnd && isShort(sp) {
					continue
				}
				if _, _, ok := s.matchValued(a, sp); ok {
					n++
					break
				}
			}
		}
		if n > limit {
			return false
		}
	}
	return true
}

// restOK checks the words after the subcommand against deny_flags and flag_values.
func (s *cliArgsStage) restOK(rest []string) bool {
	for j := 0; j < len(rest); j++ {
		v := rest[j]
		if v == "--" {
			// After a long flag without = it may be that flag's value: fail closed.
			return j == 0 || !strings.HasPrefix(rest[j-1], "--") || strings.Contains(rest[j-1], "=") || len(rest[j-1]) == 2
		}
		if !strings.HasPrefix(v, "-") || v == "-" {
			continue
		}
		if !strings.HasPrefix(v, "--") && s.anyDash {
			for k := 1; k < len(v) && !s.valued[v[k]]; k++ {
				if s.denyShort[v[k]] {
					return false
				}
			}
		}
		if strings.HasPrefix(v, "--") || s.anyDash {
			name, _, _ := strings.Cut(v, "=")
			if s.denyLong[s.norm(name)] {
				return false
			}
			next, ok := s.flagValueOK(v, rest, j)
			if !ok {
				return false
			}
			j = next
			continue
		}
		for k := 1; k < len(v); k++ {
			ch := v[k]
			if s.denyShort[ch] {
				return false
			}
			if !s.valued[ch] {
				continue
			}
			attached := strings.TrimPrefix(v[k+1:], "=")
			if key, ok := s.valueSpel["-"+string(ch)]; ok {
				if attached == "" && j+1 < len(rest) {
					attached = rest[j+1]
				}
				if !s.valueAllowed(key, attached) {
					return false
				}
			}
			if v[k+1:] == "" {
				j++
			}
			break
		}
	}
	return true
}

// flagValueOK validates a long flag word that has flag_values constraints and
// returns the index of the last word it used.
func (s *cliArgsStage) flagValueOK(v string, rest []string, j int) (int, bool) {
	name, val, hasEq := strings.Cut(v, "=")
	key, ok := s.valueSpel[s.norm(name)]
	if !ok {
		return j, true
	}
	if !hasEq {
		if j+1 >= len(rest) {
			return j, false
		}
		j++
		val = rest[j]
	}
	return j, s.valueAllowed(key, val)
}

func (s *cliArgsStage) valueAllowed(key, val string) bool {
	fv := s.with.FlagValues[key]
	if len(fv.Values) > 0 && !globAny(fv.Values, val) {
		return false
	}
	return !globAny(fv.Deny, val)
}
