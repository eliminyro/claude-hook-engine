package stages

import (
	"fmt"
	"os"
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("path-zone", func(cfg config.StageConfig) (pipeline.Stage, error) {
		var w pathZoneWith
		if err := decodeWith(cfg, &w); err != nil {
			return nil, err
		}
		if len(w.Zones) == 0 || len(w.Select) == 0 {
			return nil, fmt.Errorf("path-zone: zones and select are required")
		}
		s := &pathZoneStage{with: w, negate: cfg.Negate, env: newZoneEnv()}
		if err := checkScope("path-zone", w.Scope); err != nil {
			return nil, err
		}
		for i, sel := range w.Select {
			if len(sel.Call) == 0 {
				return nil, fmt.Errorf("path-zone: select %d has no call", i)
			}
			if err := checkScope("path-zone", sel.Scope); err != nil {
				return nil, err
			}
			s.phrases = append(s.phrases, phrasesOf(sel.Call))
			if sel.Scope == "main" || (sel.Scope == "" && w.Scope == "main") {
				s.main = true
			}
		}
		return s, nil
	})
}

func checkScope(stage, scope string) error {
	if scope != "" && scope != "any" && scope != "main" {
		return fmt.Errorf("%s: scope must be any or main, got %q", stage, scope)
	}
	return nil
}

func phrasesOf(calls []string) [][]string {
	out := make([][]string, 0, len(calls))
	for _, c := range calls {
		if f := strings.Fields(c); len(f) > 0 {
			out = append(out, f)
		}
	}
	return out
}

type pathZoneWith struct {
	Zones  []string       `json:"zones"`
	Scope  string         `json:"scope"`
	Select []pathSelector `json:"select"`
}

type pathSelector struct {
	Call        []string `json:"call"`
	Flags       []string `json:"flags"`
	RootedWords bool     `json:"rooted_words"`
	WhenFlags   []string `json:"when_flags"`
	ChdirFlags  []string `json:"chdir_flags"`
	Scope       string   `json:"scope"`
}

// pathZoneStage continues when a selected path operand lies outside the zones
// (or cannot be resolved); negated, when none does.
type pathZoneStage struct {
	with    pathZoneWith
	negate  bool
	env     zoneEnv
	phrases [][][]string
	main    bool
}

func (s *pathZoneStage) Name() string             { return "path-zone" }
func (s *pathZoneStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *pathZoneStage) needsSingleCall() bool    { return s.main }

func (s *pathZoneStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	p := parsedShell(ctx)
	if p.err != nil {
		return pipeline.Skip, nil
	}
	mc := mainOf(ctx, p)
	hookCwd, _ := ctx.Bag["cwd"].(string)
	roots := s.env.roots(s.with.Zones)
	outside := false
	for i, sel := range s.with.Select {
		scope := sel.Scope
		if scope == "" {
			scope = s.with.Scope
		}
		var calls []effCall
		cwd := hookCwd
		if scope == "main" {
			if mc == nil {
				return pipeline.Skip, nil
			}
			calls, cwd = []effCall{mc.call}, mc.cwd
		} else {
			for _, v := range p.variants() {
				calls = append(calls, effectiveCalls(v, true)...)
			}
			if hasCd(calls) || strings.Contains(p.src, "CDPATH") {
				cwd = ""
			}
		}
		for _, c := range calls {
			if s.env.selectedOutside(roots, c, sel, s.phrases[i], cwd) {
				outside = true
			}
		}
	}
	if outside != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// mainOf returns the call single-call accepted for this exact command text.
func mainOf(ctx *pipeline.PipelineContext, p *shellParse) *mainCall {
	if mc, ok := ctx.Bag[singleCallKey].(*mainCall); ok && mc.src == p.src {
		return mc
	}
	return nil
}

// hasCd reports a directory change, after which relative paths mean something else.
func hasCd(calls []effCall) bool {
	for _, c := range calls {
		switch c.name {
		case "", "cd", "pushd", "popd", "eval", "source", ".":
			return true
		case "sh", "bash", "zsh", "dash", "ksh":
			if !allStatic(c.argv) {
				return true
			}
		}
		if c.chdir || contains(c.assigned, "CDPATH") {
			return true
		}
	}
	return false
}

// zoneEnv resolves paths against the zone roots; home and tmp are injectable for tests.
type zoneEnv struct{ home, tmp string }

func newZoneEnv() zoneEnv {
	home, _ := os.UserHomeDir()
	tmp := os.Getenv("TMPDIR")
	if tmp == "" {
		tmp = os.TempDir()
	}
	return zoneEnv{home: home, tmp: strings.TrimSuffix(tmp, "/")}
}

// roots expands ~, $HOME and $TMPDIR in the zone entries, drops what is not
// absolute and resolves symlinks.
func (e zoneEnv) roots(zones []string) []string {
	var out []string
	for _, z := range zones {
		for _, r := range [][2]string{{"~", e.home}, {"${HOME}", e.home}, {"$HOME", e.home}, {"${TMPDIR}", e.tmp}, {"$TMPDIR", e.tmp}} {
			if rest, ok := strings.CutPrefix(z, r[0]); ok && (rest == "" || rest[0] == '/') {
				if r[1] == "" {
					z = ""
				} else {
					z = r[1] + rest
				}
				break
			}
		}
		if !path.IsAbs(z) {
			continue
		}
		if real, ok := realPath(path.Clean(z)); ok {
			out = append(out, real)
		}
	}
	return out
}

func hasDotDot(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if c == ".." {
			return true
		}
	}
	return false
}

// envPrefixed resolves a word that starts with $HOME or $TMPDIR (braced or not)
// followed by static text, when the call does not assign that variable.
func (e zoneEnv) envPrefixed(w word, assigned []string) (string, bool) {
	if len(w.parts) == 0 {
		return "", false
	}
	first, rest := w.parts[0], w.parts[1:]
	var tail []syntax.WordPart
	if dq, ok := first.(*syntax.DblQuoted); ok && len(dq.Parts) > 0 {
		first, tail = dq.Parts[0], dq.Parts[1:]
	}
	pe, ok := first.(*syntax.ParamExp)
	if !ok || pe.Param == nil || pe.Exp != nil || pe.Index != nil || pe.Slice != nil || pe.Repl != nil || pe.Length || pe.Width || pe.Excl {
		return "", false
	}
	var base string
	switch pe.Param.Value {
	case "HOME":
		base = e.home
	case "TMPDIR":
		base = e.tmp
	default:
		return "", false
	}
	if base == "" || contains(assigned, pe.Param.Value) {
		return "", false
	}
	t1, ok1 := rmLitParts(tail)
	t2, ok2 := rmLitParts(rest)
	if !ok1 || !ok2 {
		return "", false
	}
	return base + t1 + t2, true
}

// candidates returns the absolute paths a word can name, or false when unknown.
func (e zoneEnv) candidates(w word, cwd string, assigned []string) ([]string, bool) {
	var v string
	var readings []string
	switch {
	case !w.lit:
		var ok bool
		if v, ok = e.envPrefixed(w, assigned); !ok {
			return nil, false
		}
		readings = []string{v}
	case !w.ok || w.val == "":
		return nil, false
	case w.tilde:
		v = w.val
		readings = []string{e.home + v[1:]}
	case w.val == "~" || strings.HasPrefix(w.val, "~/"):
		v = w.val
		readings = []string{e.home + v[1:], joinCwd(cwd, v)}
	default:
		v = w.val
		readings = []string{joinCwd(cwd, v)}
	}
	if hasDotDot(v) {
		return nil, false
	}
	out := make([]string, 0, len(readings))
	for _, r := range readings {
		if !path.IsAbs(r) || (strings.HasPrefix(v, "~") && e.home == "") {
			return nil, false
		}
		real, ok := realPath(path.Clean(r))
		if !ok {
			return nil, false
		}
		out = append(out, real)
	}
	return out, true
}

// inside reports a word that lies strictly below a root under every reading.
func (e zoneEnv) inside(roots []string, w word, cwd string, assigned []string) bool {
	paths, ok := e.candidates(w, cwd, assigned)
	if !ok {
		return false
	}
	for _, p := range paths {
		found := false
		for _, r := range roots {
			if hasUnder(p, r) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// selectedOutside reports whether a call matched by the selector names a path
// outside the roots.
func (e zoneEnv) selectedOutside(roots []string, c effCall, sel pathSelector, phrases [][]string, cwd string) bool {
	var next int
	var globals []word
	matched := false
	for _, ph := range phrases {
		if n, g, ok := matchPhrase(c, ph); ok {
			next, globals, matched = n, g, true
			break
		}
	}
	if !matched {
		return false
	}
	args := c.argv[next:]
	if len(sel.WhenFlags) > 0 && !hasAnyFlag(args, sel.WhenFlags) {
		return false
	}
	dir := cwd
	for i := 0; i < len(globals); i++ {
		for _, f := range sel.ChdirFlags {
			var val word
			switch {
			case globals[i].lit && globals[i].val == f && i+1 < len(globals):
				val = globals[i+1]
			case globals[i].lit && strings.HasPrefix(globals[i].val, f+"=") && strings.HasPrefix(f, "--"):
				val = word{val: strings.TrimPrefix(globals[i].val, f+"="), lit: true, ok: true}
			default:
				continue
			}
			if !val.ok || val.val == "" {
				dir = ""
			} else {
				dir = joinCwd(dir, val.val)
			}
		}
	}
	var paths []word
	if len(sel.Flags) > 0 {
		paths = append(paths, flagValues(args, sel.Flags)...)
	}
	if sel.RootedWords {
		paths = append(paths, rootedWords(args)...)
	}
	for _, w := range paths {
		if !e.inside(roots, w, dir, c.assigned) {
			return true
		}
	}
	return false
}

// hasAnyFlag reports a flag given alone or inside a short-flag cluster.
func hasAnyFlag(args []word, flags []string) bool {
	for _, a := range args {
		if !a.lit {
			continue
		}
		for _, f := range flags {
			if flagIn(a.val, f) {
				return true
			}
		}
	}
	return false
}

func flagIn(v, f string) bool {
	if strings.HasPrefix(f, "--") {
		return v == f || strings.HasPrefix(v, f+"=")
	}
	return len(f) == 2 && strings.HasPrefix(v, "-") && !strings.HasPrefix(v, "--") && strings.IndexByte(v[1:], f[1]) >= 0
}

// flagValues returns the value words of the given flags: `--f v`, `--f=v`, `-o v`, `-ov`.
func flagValues(args []word, flags []string) []word {
	var out []word
	for i, a := range args {
		prefix := wordPrefix(a)
		for _, f := range flags {
			if !a.lit && len(f) == 2 && !strings.HasPrefix(f, "--") && strings.HasPrefix(prefix, "-") &&
				!strings.HasPrefix(prefix, "--") && strings.IndexByte(prefix[1:], f[1]) >= 0 {
				out = append(out, word{}) // -o"$X": the value cannot be resolved
				continue
			}
			switch {
			case strings.HasPrefix(f, "--"):
				if a.lit && a.val == f {
					if i+1 < len(args) {
						out = append(out, args[i+1])
					}
				} else if rest, ok := strings.CutPrefix(prefix, f+"="); ok {
					out = append(out, valueAfter(a, f+"=", rest))
				}
			case len(f) == 2:
				if a.lit && a.val == f {
					if i+1 < len(args) {
						out = append(out, args[i+1])
					}
				} else if a.lit && flagIn(a.val, f) {
					rest := a.val[strings.IndexByte(a.val[1:], f[1])+2:]
					if rest != "" {
						out = append(out, synthetic(rest))
						if r := strings.TrimPrefix(rest, "="); r != rest && r != "" {
							out = append(out, synthetic(r))
						}
					} else if i+1 < len(args) {
						out = append(out, args[i+1])
					}
				}
			}
		}
	}
	return out
}

func synthetic(v string) word { return word{val: v, lit: true, ok: true} }

// wordPrefix is the leading unquoted literal text of a word.
func wordPrefix(w word) string {
	if w.lit {
		return w.val
	}
	if len(w.parts) > 0 {
		if l, ok := w.parts[0].(*syntax.Lit); ok {
			return l.Value
		}
	}
	return ""
}

// valueAfter is the value part of a --flag=value word. For a dynamic word it
// keeps the parts after the flag, so a leading $HOME still resolves.
func valueAfter(w word, flagEq, rest string) word {
	if w.lit {
		return synthetic(rest)
	}
	if l, ok := w.parts[0].(*syntax.Lit); ok && l.Value == flagEq && len(w.parts) > 1 {
		return word{parts: w.parts[1:]}
	}
	return word{}
}

// rootedWords returns every word that is not a flag, and every part after an =,
// as a path: relative ones resolve against the working directory.
func rootedWords(args []word) []word {
	var out []word
	for _, a := range args {
		if !a.lit {
			if p := wordPrefix(a); !strings.HasPrefix(p, "-") {
				out = append(out, a)
			}
			continue
		}
		if a.val != "" && !strings.HasPrefix(a.val, "-") {
			out = append(out, a)
		}
		if _, after, ok := strings.Cut(a.val, "="); ok {
			for _, p := range strings.Split(after, "=") {
				if p != "" {
					out = append(out, synthetic(p))
				}
			}
		}
	}
	return out
}
