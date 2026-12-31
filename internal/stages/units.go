package stages

import (
	"bytes"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Unit is one call of a Bash command: a simple call, or a pipeline.
type Unit struct {
	Text    string // what call-scope rules read
	Cwd     string // working directory the unit runs in, "" when unknown
	Neutral bool   // casts no vote on an allow: cd, true, tests, echo of static text
	// Dirs are the literal directories the unit may run in after a cd or pushd, when Cwd is unknown;
	// DirsOpen: some earlier cd target is not literal.
	Dirs     []string
	DirsOpen bool
}

// UnitSplit is a command cut into units.
type UnitSplit struct {
	Units []Unit
	// NoAllow: a construct the splitter cannot model (state change, function,
	// redirect on a compound), so the command can never be allowed.
	NoAllow bool
	// Whole: the command was not split (unparsable, odd separators, over the caps).
	Whole bool
}

const (
	maxUnits     = 64
	maxUnitDepth = 8
)

var (
	// statefulCmds change shell state later units depend on.
	statefulCmds = set("export", "declare", "local", "readonly", "typeset", "alias", "unalias", "unset", "set", "shopt",
		"source", ".", "eval", "trap", "hash", "enable", "exec", "pushd", "popd", "cd", "read", "mapfile", "readarray",
		"getopts", "umask", "let")
	neutralCmds = set("true", ":", "echo", "printf", "[")
)

type splitter struct {
	units   []Unit
	noAllow bool
	over    bool
	printer *syntax.Printer
	home    string
}

type walkEnv struct {
	cwd      string
	sawCd    bool
	depth    int
	dirs     []string
	dirsOpen bool
}

const maxDirs = 16

// cdTo records a literal cd or pushd target; the directory before the first cd stays a candidate, since cd can
// fail. Past maxDirs candidates it stops tracking and the working directory counts as unknown.
func (e *walkEnv) cdTo(dir string) {
	if e.dirsOpen {
		return
	}
	bases := e.dirs
	if len(bases) == 0 && path.IsAbs(e.cwd) {
		bases = []string{e.cwd}
	}
	out := slices.Clone(bases)
	add := func(d string) {
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	switch {
	case path.IsAbs(dir):
		add(path.Clean(dir))
	case len(bases) == 0:
		e.dirsOpen = true
	default:
		for _, b := range bases {
			add(path.Join(b, dir))
		}
	}
	if len(out) > maxDirs {
		e.dirsOpen = true
	}
	e.dirs = out
	if e.dirsOpen {
		e.dirs = nil
	}
}

// noteCd records the target of a cd, pushd or popd call.
func (s *splitter) noteCd(name string, argv []word, env *walkEnv) {
	if name == "popd" || len(argv) > 2 || (len(argv) == 1 && name == "pushd") {
		env.dirsOpen = true
		return
	}
	if len(argv) == 1 {
		if s.home == "" {
			env.dirsOpen = true
			return
		}
		env.cdTo(s.home)
		return
	}
	d, ok := wordText(argv[1], s.home, currentUserHome(s.home))
	if !ok || d == "" || argv[1].glob || strings.HasPrefix(d, "-") {
		env.dirsOpen = true
		return
	}
	env.cdTo(d)
}

// SplitUnits cuts cmd into units, tracking cd in an && chain. The cwd is the literal
// path: no symlink resolution, CDPATH ignored; path-zone resolves only the final path.
func SplitUnits(cmd, cwd string) UnitSplit {
	p := parseShell(cmd)
	if p.err != nil || p.file == nil || p.odd {
		return UnitSplit{Whole: true}
	}
	s := &splitter{printer: syntax.NewPrinter()}
	s.home, _ = os.UserHomeDir()
	s.list(p.file.Stmts, &walkEnv{cwd: cwd})
	if s.over || len(s.units) > maxUnits {
		return UnitSplit{Whole: true}
	}
	if len(s.units) == 1 {
		s.units[0].Text = cmd
	}
	return UnitSplit{Units: s.units, NoAllow: s.noAllow}
}

func (s *splitter) list(l []*syntax.Stmt, env *walkEnv) {
	for _, st := range l {
		s.one(st, env)
	}
}

// one handles a statement of a list: after a cd the following statements run in an unknown directory.
func (s *splitter) one(st *syntax.Stmt, env *walkEnv) {
	prev := env.sawCd
	env.sawCd = false
	s.stmt(st, env)
	if env.sawCd {
		env.cwd = ""
	}
	env.sawCd = env.sawCd || prev
}

func (s *splitter) text(st *syntax.Stmt) string {
	var b bytes.Buffer
	if err := s.printer.Print(&b, st); err != nil {
		s.over = true
		return ""
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *splitter) emit(st *syntax.Stmt, env *walkEnv, neutral bool) {
	if len(s.units) >= maxUnits {
		s.over = true
		return
	}
	s.units = append(s.units, Unit{Text: s.text(st), Cwd: env.cwd, Neutral: neutral, Dirs: env.dirs, DirsOpen: env.dirsOpen})
}

func (s *splitter) stmt(st *syntax.Stmt, env *walkEnv) {
	if s.over {
		return
	}
	if env.depth > maxUnitDepth {
		s.over = true
		return
	}
	switch c := st.Cmd.(type) {
	case nil:
		// Only redirections: they create or truncate files.
		s.noAllow = true
		s.emit(st, env, false)
		s.redirs(st, env)
	case *syntax.CallExpr:
		s.call(st, c, env)
	case *syntax.BinaryCmd:
		if c.Op == syntax.AndStmt || c.Op == syntax.OrStmt {
			s.andOr(st, c, env)
		} else {
			s.pipe(st, env)
		}
	case *syntax.Subshell:
		s.decorated(st)
		cp := *env
		cp.depth++
		s.inner(c, &cp)
	case *syntax.Block, *syntax.IfClause, *syntax.WhileClause, *syntax.CaseClause, *syntax.TimeClause:
		s.decorated(st)
		env.depth++
		s.inner(c, env)
		env.depth--
	case *syntax.TestClause:
		s.emit(st, env, len(st.Redirs) == 0)
		s.inner(c, env)
		s.redirs(st, env)
	case *syntax.ForClause, *syntax.FuncDecl, *syntax.CoprocClause:
		s.noAllow = true
		env.depth++
		s.inner(c, env)
		env.depth--
	default:
		// Declarations, arithmetic and anything else change state or are unknown.
		s.noAllow = true
		s.emit(st, env, false)
		s.inner(c, env)
		s.redirs(st, env)
	}
}

// decorated marks a compound whose redirect, negation or background the inner units cannot see.
func (s *splitter) decorated(st *syntax.Stmt) {
	if len(st.Redirs) > 0 || !plainStmt(st) {
		s.noAllow = true
	}
}

func (s *splitter) andOr(st *syntax.Stmt, b *syntax.BinaryCmd, env *walkEnv) {
	s.decorated(st)
	prev := env.sawCd
	env.sawCd = false
	s.stmt(b.X, env)
	if b.Op == syntax.OrStmt && env.sawCd {
		env.cwd = ""
	}
	s.stmt(b.Y, env)
	if b.Op == syntax.OrStmt && env.sawCd {
		env.cwd = ""
	}
	env.sawCd = env.sawCd || prev
}

func flattenPipe(st *syntax.Stmt) []*syntax.Stmt {
	if b, ok := st.Cmd.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) {
		return append(flattenPipe(b.X), flattenPipe(b.Y)...)
	}
	return []*syntax.Stmt{st}
}

// pipe makes the whole pipeline one unit; what its segments hold is judged as units too.
func (s *splitter) pipe(st *syntax.Stmt, env *walkEnv) {
	s.emit(st, env, false)
	for _, seg := range flattenPipe(st) {
		cp := *env
		if call, ok := seg.Cmd.(*syntax.CallExpr); ok {
			s.inner(call, &cp)
			s.redirs(seg, &cp)
			continue
		}
		s.stmt(seg, &cp)
	}
}

func (s *splitter) redirs(st *syntax.Stmt, env *walkEnv) {
	for _, r := range st.Redirs {
		s.inner(r, env)
	}
}

// inner finds the statements and substitutions under n and makes units of them.
func (s *splitter) inner(n syntax.Node, env *walkEnv) {
	syntax.Walk(n, func(x syntax.Node) bool {
		if s.over {
			return false
		}
		switch x := x.(type) {
		case *syntax.Stmt:
			s.one(x, env)
			return false
		case *syntax.CmdSubst:
			s.sub(x.Stmts, env)
			return false
		case *syntax.ProcSubst:
			s.sub(x.Stmts, env)
			return false
		}
		return true
	})
}

func (s *splitter) sub(l []*syntax.Stmt, env *walkEnv) {
	cp := *env
	cp.depth++
	s.list(l, &cp)
}

func (s *splitter) call(st *syntax.Stmt, c *syntax.CallExpr, env *walkEnv) {
	defer func() {
		s.inner(c, env)
		s.redirs(st, env)
	}()
	if len(c.Args) == 0 {
		s.noAllow = true
		s.emit(st, env, false)
		return
	}
	if dir, ok := staticCd(st, s.home); ok {
		s.emit(st, env, true)
		env.cdTo(dir)
		env.cwd = joinCwd(env.cwd, dir)
		env.sawCd = true
		return
	}
	argv := newWords(c.Args)
	name := argv[0].name
	if (name == "builtin" || name == "command") && len(argv) > 1 {
		name = argv[1].name
	}
	stateful := statefulCmds[name]
	s.emit(st, env, !stateful && neutralCall(st, c, argv))
	if stateful {
		s.noAllow = true
		if name == "cd" || name == "pushd" || name == "popd" {
			s.noteCd(name, argv, env)
			env.cwd = ""
			env.sawCd = true
		}
	}
}

// neutralCall reports a call that changes nothing and prints only static text.
func neutralCall(st *syntax.Stmt, c *syntax.CallExpr, argv []word) bool {
	if len(st.Redirs) > 0 || len(c.Assigns) > 0 || !plainStmt(st) || !argv[0].lit || !neutralCmds[argv[0].val] {
		return false
	}
	for i, a := range argv {
		if !a.ok || (a.glob && (i != 0 || a.val != "[")) {
			return false
		}
	}
	switch argv[0].val {
	case "[":
		return argv[len(argv)-1].val == "]"
	case "printf", "echo":
		// Any option word may assign (printf -vX) or change meaning; only echo's -n/-e/-E pass.
		for _, a := range argv[1:] {
			if strings.HasPrefix(a.val, "-") && (argv[0].val != "echo" || (a.val != "-n" && a.val != "-e" && a.val != "-E")) {
				return false
			}
		}
	}
	return true
}

// staticCd returns the directory of a plain "cd <static dir>" statement.
func staticCd(st *syntax.Stmt, home string) (string, bool) {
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
		if home == "" {
			return "", false
		}
		dir = home + dir[1:]
	}
	return dir, true
}

// BlankHeredocs removes heredoc bodies from a command, keeping the delimiters.
func BlankHeredocs(text string) string {
	p := parseShell(text)
	if p.err != nil || p.file == nil {
		return text
	}
	var spans [][2]int
	syntax.Walk(p.file, func(n syntax.Node) bool {
		if r, ok := n.(*syntax.Redirect); ok && r.Hdoc != nil && r.Hdoc.Pos().IsValid() {
			a, b := int(r.Hdoc.Pos().Offset()), int(r.Hdoc.End().Offset())
			if a < b && b <= len(text) {
				spans = append(spans, [2]int{a, b})
			}
		}
		return true
	})
	if len(spans) == 0 {
		return text
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var out strings.Builder
	last := 0
	for _, sp := range spans {
		if sp[0] < last {
			continue
		}
		out.WriteString(text[last:sp[0]])
		last = sp[1]
	}
	out.WriteString(text[last:])
	return out.String()
}

// Normalize is the command text rules see: cd, assignments and wrappers stripped.
func Normalize(text string) string { return normalizeCommand(text) }

// Mirrors the allowed consumers of rule template-require-allowed-consumer (a test keeps them in step).
var templateConsumerRe = regexp.MustCompile(`^(\S*/)?(curl|wget|kubectl|helm|ansible|ansible-playbook|ansible-vault|docker|podman|sshpass|scp|rsync|psql|mysql|mongosh|redis-cli|openssl|htpasswd|aws|gcloud|az|terraform|tofu|vault|consul|gh|glab|git|npm|pip|go|cargo|python3?|node|deno|bun|ruby|perl|php)(\s|$)|^secretctl\s+exec(\s|$)`)

// TemplateConsumer reports a unit whose command is an allowed secret consumer.
func TemplateConsumer(text string) bool { return templateConsumerRe.MatchString(Normalize(text)) }

// HasTemplate reports a secret template in text.
func HasTemplate(text string) bool { return templateRe.MatchString(text) }

// HiddenTemplate reports a template that sits only in the prefix normalization strips,
// out of sight of the command rules. Such a call is filled but never earns an allow.
func HiddenTemplate(text string) bool { return HasTemplate(text) && !HasTemplate(Normalize(text)) }
