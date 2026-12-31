package stages

import (
	"fmt"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("call-flags", func(cfg config.StageConfig) (pipeline.Stage, error) {
		var w callFlagsWith
		if err := decodeWith(cfg, &w); err != nil {
			return nil, err
		}
		return newCallFlags(w, cfg.Negate)
	})
}

type callFlagsWith struct {
	Any []callMatch `json:"any"`
	// Unparsed is matched against the text of a command that does not parse.
	Unparsed struct {
		Patterns []string `json:"patterns"`
		Unless   []string `json:"unless"`
	} `json:"unparsed"`
}

// callMatch is one call shape; every condition given must hold.
type callMatch struct {
	Command    string   `json:"command"`     // phrase, global options skipped
	Flags      []string `json:"flags"`       // one of these is given
	Without    []string `json:"without"`     // none of these is given
	Refs       []string `json:"refs"`        // a refspec writes to one of these
	PlusRef    bool     `json:"plus_ref"`    // that refspec starts with +
	ValueFlags []string `json:"value_flags"` // flags whose value is not a flag or ref
}

// callFlagsStage continues when a parsed call has a matcher's command, flags and refs.
type callFlagsStage struct {
	any              []callMatch
	unparsed, unless []*regexp.Regexp
	negate           bool
}

func newCallFlags(w callFlagsWith, negate bool) (*callFlagsStage, error) {
	if len(w.Any) == 0 {
		return nil, fmt.Errorf("call-flags: any is required")
	}
	for _, m := range w.Any {
		if len(strings.Fields(m.Command)) == 0 {
			return nil, fmt.Errorf("call-flags: command is required")
		}
	}
	s := &callFlagsStage{any: w.Any, negate: negate}
	compile := func(patterns []string) (out []*regexp.Regexp, err error) {
		for _, p := range patterns {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("call-flags: bad pattern %q: %w", p, err)
			}
			out = append(out, re)
		}
		return out, nil
	}
	var err error
	if s.unparsed, err = compile(w.Unparsed.Patterns); err != nil {
		return nil, err
	}
	if s.unless, err = compile(w.Unparsed.Unless); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *callFlagsStage) Name() string             { return "call-flags" }
func (s *callFlagsStage) Type() pipeline.StageType { return pipeline.ClassifierType }

func (s *callFlagsStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	p := parsedShell(ctx)
	found := false
	if p.err != nil {
		found = s.textMatch(rawCommand(ctx)) || s.textMatch(ctx.Command())
	} else {
		for _, v := range p.variants() {
			for _, c := range effectiveCalls(v, true) {
				for _, m := range s.any {
					found = found || m.matches(c)
				}
			}
		}
	}
	if found != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

func (s *callFlagsStage) textMatch(text string) bool {
	matches := func(res []*regexp.Regexp) bool {
		for _, re := range res {
			if re.MatchString(text) {
				return true
			}
		}
		return false
	}
	return matches(s.unparsed) && !matches(s.unless)
}

func (m callMatch) matches(c effCall) bool {
	next, _, ok := matchPhrase(c, strings.Fields(m.Command))
	if !ok {
		return false
	}
	flagged, ref, end := false, false, false
	for i := next; i < len(c.argv); i++ {
		t := partialText(c.argv[i])
		switch {
		case !end && t == "--":
			end = true
		case !end && len(t) > 1 && t[0] == '-':
			if hasFlag(t, m.Without, m.ValueFlags) {
				return false
			}
			flagged = flagged || hasFlag(t, m.Flags, m.ValueFlags)
			if takesNext(t, m.ValueFlags) {
				i++
			}
		default:
			ref = ref || m.refMatch(t)
		}
	}
	return (len(m.Flags) == 0 || flagged) && ((len(m.Refs) == 0 && !m.PlusRef) || ref)
}

func (m callMatch) refMatch(spec string) bool {
	dst, plus := strings.CutPrefix(spec, "+")
	if m.PlusRef && (!plus || dst == "") {
		return false
	}
	if len(m.Refs) == 0 {
		return m.PlusRef
	}
	if i := strings.LastIndexByte(dst, ':'); i >= 0 {
		dst = dst[i+1:]
	}
	dst = strings.TrimPrefix(strings.TrimPrefix(dst, "refs/"), "heads/")
	return contains(m.Refs, dst)
}

// hasFlag reports whether the option word gives one of the flags, as --long,
// --long=value or a letter of a short cluster that precedes any valued letter.
func hasFlag(word string, flags, valued []string) bool {
	if strings.HasPrefix(word, "--") {
		name, _, _ := strings.Cut(word, "=")
		return contains(flags, name)
	}
	for _, ch := range word[1:] {
		f := "-" + string(ch)
		if contains(flags, f) {
			return true
		}
		if contains(valued, f) {
			break
		}
	}
	return false
}

// takesNext reports whether the option word's value is the next word.
func takesNext(word string, valued []string) bool {
	if strings.HasPrefix(word, "--") {
		return contains(valued, word)
	}
	for i := 1; i < len(word); i++ {
		if contains(valued, "-"+word[i:i+1]) {
			return i == len(word)-1
		}
	}
	return false
}

// partialText is a word's literal text with each expansion replaced by NUL, so
// --flag="$v" and "$src:main" keep their readable part.
func partialText(w word) string {
	if w.lit {
		return w.val
	}
	var b strings.Builder
	var walk func([]syntax.WordPart)
	walk = func(parts []syntax.WordPart) {
		for _, part := range parts {
			switch x := part.(type) {
			case *syntax.Lit:
				b.WriteString(strings.ReplaceAll(x.Value, `\`, ""))
			case *syntax.SglQuoted:
				if x.Dollar {
					b.WriteByte(0)
				} else {
					b.WriteString(x.Value)
				}
			case *syntax.DblQuoted:
				walk(x.Parts)
			default:
				b.WriteByte(0)
			}
		}
	}
	walk(w.parts)
	return b.String()
}
