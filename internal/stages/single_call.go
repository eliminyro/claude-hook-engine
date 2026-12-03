package stages

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("single-call", func(cfg config.StageConfig) (pipeline.Stage, error) {
		if cfg.Negate {
			return nil, fmt.Errorf("single-call: negate is not supported")
		}
		var w singleCallWith
		if err := decodeWith(cfg, &w); err != nil {
			return nil, err
		}
		s := &singleCallStage{with: w, filters: map[string]*compiledFilter{}}
		for _, name := range w.Wrappers {
			if _, ok := wrapperTable[name]; !ok {
				return nil, fmt.Errorf("single-call: unknown wrapper %q", name)
			}
		}
		for _, name := range w.Filters {
			spec, ok := cfg.Filters[name]
			if !ok {
				return nil, fmt.Errorf("single-call: filter %q has no spec", name)
			}
			f, err := compileFilter(spec)
			if err != nil {
				return nil, fmt.Errorf("single-call: filter %q: %w", name, err)
			}
			s.filters[name] = f
		}
		s.home, _ = os.UserHomeDir()
		return s, nil
	})
}

type singleCallWith struct {
	Filters        []string `json:"filters"`
	StderrToStdout bool     `json:"stderr_to_stdout"`
	CdPrefix       bool     `json:"cd_prefix"`
	Wrappers       []string `json:"wrappers"`
	Env            []string `json:"env"`
}

// mainCall is what single-call hands to the stages after it in the same rule.
type mainCall struct {
	src  string
	call effCall
	cwd  string // working directory after the cd prefix, "" when unknown
}

const singleCallKey = "single_call"

// singleCallStage continues when the whole command is one simple call, piped
// at most into the configured read-only filters.
type singleCallStage struct {
	with    singleCallWith
	filters map[string]*compiledFilter
	home    string
}

func (s *singleCallStage) Name() string             { return "single-call" }
func (s *singleCallStage) Type() pipeline.StageType { return pipeline.ClassifierType }

func (s *singleCallStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	delete(ctx.Bag, singleCallKey)
	p := parsedShell(ctx)
	if p.err != nil || p.odd || p.file == nil || len(p.file.Stmts) != 1 {
		return pipeline.Skip, nil
	}
	cwd, _ := ctx.Bag["cwd"].(string)
	items := andChain(p.file.Stmts[0])
	if len(items) > 1 && !s.with.CdPrefix {
		return pipeline.Skip, nil
	}
	for _, st := range items[:len(items)-1] {
		dir, ok := s.cdTarget(st)
		if !ok {
			return pipeline.Skip, nil
		}
		cwd = joinCwd(cwd, dir)
	}
	pipe, ok := pipeChain(items[len(items)-1])
	if !ok {
		return pipeline.Skip, nil
	}
	main, ok := s.mainCall(pipe[0])
	if !ok {
		return pipeline.Skip, nil
	}
	for _, st := range pipe[1:] {
		if !s.filterOK(st) {
			return pipeline.Skip, nil
		}
	}
	ctx.Bag[singleCallKey] = &mainCall{src: p.src, call: main, cwd: cwd}
	return pipeline.Continue, nil
}

func plainStmt(st *syntax.Stmt) bool {
	return !st.Negated && !st.Background && !st.Coprocess && !st.Disown
}

// andChain flattens a && b && c into its statements.
func andChain(st *syntax.Stmt) []*syntax.Stmt {
	if b, ok := st.Cmd.(*syntax.BinaryCmd); ok && b.Op == syntax.AndStmt && len(st.Redirs) == 0 && plainStmt(st) {
		return append(andChain(b.X), andChain(b.Y)...)
	}
	return []*syntax.Stmt{st}
}

// pipeChain flattens a | b | c; |& and any other operator is refused.
func pipeChain(st *syntax.Stmt) ([]*syntax.Stmt, bool) {
	b, ok := st.Cmd.(*syntax.BinaryCmd)
	if !ok {
		return []*syntax.Stmt{st}, true
	}
	if b.Op != syntax.Pipe || len(st.Redirs) != 0 || !plainStmt(st) {
		return nil, false
	}
	left, ok := pipeChain(b.X)
	if !ok {
		return nil, false
	}
	return append(left, b.Y), true
}

func simpleCall(st *syntax.Stmt) (*syntax.CallExpr, bool) {
	c, ok := st.Cmd.(*syntax.CallExpr)
	return c, ok && plainStmt(st) && len(c.Args) > 0
}

func allStatic(ws []word) bool {
	for _, w := range ws {
		if !w.ok {
			return false
		}
	}
	return true
}

func (s *singleCallStage) cdTarget(st *syntax.Stmt) (string, bool) {
	c, ok := simpleCall(st)
	if !ok || len(st.Redirs) != 0 || len(c.Assigns) != 0 || len(c.Args) != 2 {
		return "", false
	}
	argv := newWords(c.Args)
	if argv[0].val != "cd" || !allStatic(argv) || argv[1].glob || strings.HasPrefix(argv[1].val, "-") || argv[1].val == "" {
		return "", false
	}
	dir := argv[1].val
	if argv[1].tilde {
		if s.home == "" {
			return "", false
		}
		dir = s.home + dir[1:]
	}
	return dir, true
}

func joinCwd(cwd, dir string) string {
	if path.IsAbs(dir) {
		return path.Clean(dir)
	}
	if cwd == "" {
		return ""
	}
	return path.Join(cwd, dir)
}

func (s *singleCallStage) mainCall(st *syntax.Stmt) (effCall, bool) {
	c, ok := simpleCall(st)
	if !ok {
		return effCall{}, false
	}
	switch len(st.Redirs) {
	case 0:
	case 1:
		if !s.with.StderrToStdout || !isStderrToStdout(st.Redirs[0]) {
			return effCall{}, false
		}
	default:
		return effCall{}, false
	}
	assigned := assignNames(c.Assigns)
	for _, a := range c.Assigns {
		if a.Name == nil || !contains(s.with.Env, a.Name.Value) || a.Append || a.Index != nil || a.Array != nil {
			return effCall{}, false
		}
		if a.Value != nil && !newWord(a.Value).ok {
			return effCall{}, false
		}
	}
	argv := newWords(c.Args)
	if !allStatic(argv) {
		return effCall{}, false
	}
	inner, wrapAssigned, ok := stripWrappers(argv, s.with.Wrappers)
	if !ok || inner[0].glob {
		return effCall{}, false
	}
	var rsh []word
	var rshVars []string
	for _, a := range c.Assigns {
		if isRshVar(a.Name.Value) {
			rshVars = append(rshVars, a.Name.Value)
			v := ""
			if a.Value != nil {
				v = newWord(a.Value).val
			}
			rsh = append(rsh, synthetic(v))
		}
	}
	return effCall{name: inner[0].name, argv: inner, assigned: append(assigned, wrapAssigned...), rsh: rsh, rshVars: rshVars, node: c}, true
}

func isStderrToStdout(r *syntax.Redirect) bool {
	return r.Op == syntax.DplOut && r.N != nil && r.N.Value == "2" && r.Hdoc == nil && r.Word != nil && r.Word.Lit() == "1"
}

func (s *singleCallStage) filterOK(st *syntax.Stmt) bool {
	c, ok := simpleCall(st)
	if !ok || len(st.Redirs) != 0 || len(c.Assigns) != 0 {
		return false
	}
	argv := newWords(c.Args)
	if !allStatic(argv) || argv[0].glob {
		return false
	}
	f, ok := s.filters[argv[0].val]
	return ok && f.accepts(argv[1:])
}

type compiledFilter struct {
	spec   config.FilterSpec
	bundle *regexp.Regexp
	deny   *regexp.Regexp
	long   map[string]bool
}

func compileFilter(spec config.FilterSpec) (*compiledFilter, error) {
	f := &compiledFilter{spec: spec, long: set(spec.Long...)}
	if spec.Bundle != "" {
		re, err := regexp.Compile("^[" + spec.Bundle + "]+$")
		if err != nil {
			return nil, fmt.Errorf("bundle: %w", err)
		}
		f.bundle = re
	}
	if len(spec.DenyWords) > 0 {
		quoted := make([]string, len(spec.DenyWords))
		for i, w := range spec.DenyWords {
			quoted[i] = regexp.QuoteMeta(w)
		}
		f.deny = regexp.MustCompile(`(^|[^A-Za-z0-9_])(` + strings.Join(quoted, "|") + `)($|[^A-Za-z0-9_])`)
	}
	for _, v := range spec.ValueFlags {
		if _, ok := validators[v]; !ok {
			return nil, fmt.Errorf("unknown validator %q", v)
		}
	}
	for _, v := range spec.LongValues {
		if _, ok := validators[v]; !ok {
			return nil, fmt.Errorf("unknown validator %q", v)
		}
	}
	return f, nil
}

var (
	intRe  = regexp.MustCompile(`^[0-9]+$`)
	listRe = regexp.MustCompile(`^[0-9,-]+$`)
	lowRe  = regexp.MustCompile(`^[a-z]+$`)

	validators = map[string]func(string) bool{
		"int":   intRe.MatchString,
		"list":  listRe.MatchString,
		"lower": lowRe.MatchString,
		"text":  func(string) bool { return true },
		"char":  func(s string) bool { n := utf8.RuneCountInString(s); return n == 1 || n == 2 },
	}
)

// accepts reports whether args (the words after the command name) satisfy the spec.
func (f *compiledFilter) accepts(args []word) bool {
	operands, unless := 0, false
	for i := 0; i < len(args); i++ {
		v := args[i].val
		if args[i].glob {
			return false
		}
		switch {
		case v == "--" || v == "-":
			return false
		case strings.HasPrefix(v, "--"):
			name, val, hasVal := strings.Cut(v, "=")
			if !f.long[name] {
				return false
			}
			vt, valued := f.spec.LongValues[name]
			if hasVal && (!valued || !validators[vt](val)) {
				return false
			}
			if name == f.spec.OperandsUnless {
				unless = true
			}
		case strings.HasPrefix(v, "-"):
			if vt, ok := f.spec.ValueFlags[v[:2]]; ok {
				val := v[2:]
				if val == "" {
					i++
					if i >= len(args) {
						return false
					}
					val = args[i].val
				}
				if !validators[vt](val) {
					return false
				}
				if v[:2] == f.spec.OperandsUnless {
					unless = true
				}
				continue
			}
			if f.bundle == nil || !f.bundle.MatchString(v[1:]) {
				return false
			}
			if f.spec.IntAfterFlag && i+1 < len(args) && intRe.MatchString(args[i+1].val) {
				i++
			}
		default:
			if f.deny != nil && f.deny.MatchString(v) {
				return false
			}
			operands++
		}
	}
	want := f.spec.Operands
	if unless {
		want = 0
	}
	return operands == want
}
