package stages

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("rm-scope", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return newRmScope(cfg, false), nil
	})
	register("rm-scope-safe", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return newRmScope(cfg, true), nil
	})
}

var (
	defaultRmRepos = []string{"~/mystuff"}
	defaultRmDirs  = []string{"/tmp", "/private/tmp", "$TMPDIR", "~/Downloads"}

	// The raw command may hold only these characters; & is checked separately.
	rmCharsRe    = regexp.MustCompile(`^[A-Za-z0-9._/~ &-]+$`)
	rmPathRe     = regexp.MustCompile(`^(~/)?[A-Za-z0-9._/-]+$`)
	rmOptRe      = regexp.MustCompile(`^-[A-Za-z]+$`)
	rmClusterCRe = regexp.MustCompile(`^-[A-Za-z]*c[A-Za-z]*$`)
	rmNumRe      = regexp.MustCompile(`^[0-9]+$`)
	rmNameRe     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

	rmDeleteVerbs = map[string]bool{"rm": true, "unlink": true, "rmdir": true, "shred": true}
	rmFindActions = map[string]bool{"-delete": true, "-exec": true, "-execdir": true, "-ok": true, "-okdir": true}
	rmWrappers    = map[string]bool{"xargs": true, "sudo": true, "doas": true, "eval": true, "sh": true, "bash": true, "zsh": true,
		"dash": true, "ksh": true, "env": true, "command": true, "builtin": true, "nohup": true, "nice": true, "exec": true,
		"time": true, "timeout": true, "noglob": true, "alias": true, "nocorrect": true, "-": true, "trap": true,
		"caffeinate": true, "arch": true, "stdbuf": true, "watch": true, "parallel": true, "script": true,
		"unbuffer": true, "ionice": true}
	rmExecTools = map[string]bool{"docker": true, "podman": true, "kubectl": true}
	rmShells    = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true}
	rmWrappedRe = regexp.MustCompile(`(^|[^A-Za-z0-9_-])(rm|unlink|rmdir|shred|find)($|[^A-Za-z0-9_-])|-(delete|exec|execdir|ok|okdir)\b`)
	// A command that will not parse can still delete once the shell fixes it up.
	rmUnparsableRe = regexp.MustCompile(`\b(rm|unlink|rmdir|shred)\b|-(delete|exec|execdir|ok|okdir)\b`)
)

// rmScopeStage is a strict allowlist. rm-scope-safe matches only a plain command of
// rm and find ... -delete statements joined by &&, every target strictly inside a
// safe place. rm-scope matches any other command that may delete. It never runs the command.
type rmScopeStage struct {
	repos, dirs []string
	safeOnly    bool
	home, tmp   string // injectable for tests
}

func newRmScope(cfg config.StageConfig, safeOnly bool) *rmScopeStage {
	s := &rmScopeStage{repos: cfg.ReposUnder, dirs: cfg.Dirs, safeOnly: safeOnly}
	if s.repos == nil {
		s.repos = defaultRmRepos
	}
	if s.dirs == nil {
		s.dirs = defaultRmDirs
	}
	s.home, _ = os.UserHomeDir()
	s.tmp = os.TempDir()
	return s
}

func (s *rmScopeStage) Name() string {
	if s.safeOnly {
		return "rm-scope-safe"
	}
	return "rm-scope"
}
func (s *rmScopeStage) Type() pipeline.StageType { return pipeline.ClassifierType }

func (s *rmScopeStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	// The raw command, not the normalized one: normalizing strips sudo and cd.
	raw, _ := ctx.ToolInput["command"].(string)
	if raw == "" {
		raw = ctx.Command()
	}
	cwd, _ := ctx.Bag["cwd"].(string)
	paths, plain := parseRmSafe(raw)
	var bad []string
	if plain {
		bad = s.outside(paths, cwd)
	}
	safe := plain && len(bad) == 0
	if s.safeOnly {
		if safe {
			return pipeline.Continue, nil
		}
		return pipeline.Skip, nil
	}
	if safe || (!plain && !hasDeletion(raw)) {
		return pipeline.Skip, nil
	}
	ctx.Bag["rm_unsafe"] = "command is not a plain deletion"
	if plain {
		ctx.Bag["rm_unsafe"] = strings.Join(bad, ", ")
	}
	return pipeline.Continue, nil
}

// parseRmSafe returns the target paths when raw is only rm and find -delete
// statements joined by &&, in the narrow shape the allow rule accepts.
func parseRmSafe(raw string) ([]string, bool) {
	raw = strings.TrimSpace(raw)
	if !rmCharsRe.MatchString(raw) {
		return nil, false
	}
	var paths []string
	for _, seg := range strings.Split(raw, "&&") {
		w := strings.Fields(seg)
		if strings.Contains(seg, "&") || len(w) == 0 {
			return nil, false
		}
		var p []string
		var ok bool
		switch w[0] {
		case "rm":
			p, ok = parseRm(w[1:])
		case "find":
			p, ok = parseFind(w[1:])
		}
		if !ok {
			return nil, false
		}
		paths = append(paths, p...)
	}
	return paths, true
}

func rmPathOK(w string) bool {
	if !rmPathRe.MatchString(w) {
		return false
	}
	comps := strings.Split(strings.TrimRight(w, "/"), "/")
	return !slices.Contains(comps, "..") && comps[len(comps)-1] != "."
}

func parseRm(args []string) ([]string, bool) {
	var paths []string
	opts := true
	for _, a := range args {
		switch {
		case opts && a == "--" && len(paths) == 0:
			opts = false
		case opts && a != "--" && strings.HasPrefix(a, "-"):
			// BSD rm reads an option, or a later "--", after a path as a file name.
			if !rmOptRe.MatchString(a) || len(paths) > 0 {
				return nil, false
			}
		case rmPathOK(a):
			paths = append(paths, a)
		default:
			return nil, false
		}
	}
	return paths, len(paths) > 0
}

// parseFind accepts find <path>... <-name lit|-type f|d|-mindepth N|-maxdepth N|-empty>... -delete.
func parseFind(args []string) ([]string, bool) {
	var paths []string
	i := 0
	for ; i < len(args) && !strings.HasPrefix(args[i], "-"); i++ {
		if !rmPathOK(args[i]) {
			return nil, false
		}
		paths = append(paths, args[i])
	}
	e := args[i:]
	if len(paths) == 0 || len(e) == 0 || e[len(e)-1] != "-delete" {
		return nil, false
	}
	e = e[:len(e)-1]
	for len(e) > 0 {
		switch {
		case e[0] == "-empty":
			e = e[1:]
			continue
		case len(e) < 2:
			return nil, false
		}
		switch {
		case e[0] == "-name" && rmNameRe.MatchString(e[1]) && !strings.EqualFold(e[1], ".git"):
		case e[0] == "-type" && (e[1] == "f" || e[1] == "d"):
		case (e[0] == "-mindepth" || e[0] == "-maxdepth") && rmNumRe.MatchString(e[1]):
		default:
			return nil, false
		}
		e = e[2:]
	}
	return paths, true
}

func (s *rmScopeStage) outside(paths []string, cwd string) []string {
	dirs, repos := s.roots(s.dirs), s.roots(s.repos)
	var bad []string
	for _, p := range paths {
		if !s.inside(p, cwd, dirs, repos) {
			bad = append(bad, p)
		}
	}
	return bad
}

// roots expands ~, $HOME and $TMPDIR in the configured entries and resolves symlinks.
func (s *rmScopeStage) roots(entries []string) []string {
	var out []string
	for _, e := range entries {
		for _, v := range []string{"$HOME", "${HOME}", "~"} {
			if e == v || strings.HasPrefix(e, v+"/") {
				e = s.home + e[len(v):]
				break
			}
		}
		for _, v := range []string{"$TMPDIR", "${TMPDIR}"} {
			if e == v || strings.HasPrefix(e, v+"/") {
				e = s.tmp + e[len(v):]
				break
			}
		}
		if !path.IsAbs(e) {
			continue
		}
		if r, ok := realPath(path.Clean(e)); ok && r != "/" {
			out = append(out, r)
		}
	}
	return out
}

// inside reports whether the target lies strictly inside a safe place, judged on physical paths.
func (s *rmScopeStage) inside(word, cwd string, dirs, repos []string) bool {
	p := word
	if strings.HasPrefix(p, "~/") {
		if s.home == "" {
			return false
		}
		p = s.home + p[1:]
	}
	if !path.IsAbs(p) {
		if !path.IsAbs(cwd) {
			return false
		}
		p = cwd + "/" + p
	}
	p = path.Clean(p)
	// A trailing slash makes the kernel follow a final symlink; otherwise the link itself is the target.
	real, ok := "", false
	if strings.HasSuffix(word, "/") {
		real, ok = realPath(p)
	} else if dir, dok := realPath(path.Dir(p)); dok {
		real, ok = path.Join(dir, path.Base(p)), true
	}
	if !ok {
		return false
	}
	for _, d := range dirs {
		if hasUnder(real, d) {
			return true
		}
	}
	// An existing target that is itself a work tree root (the repo or a nested one) is not a file inside it.
	if fi, err := os.Stat(real); err == nil && fi.IsDir() && strings.EqualFold(gitTop(real), real) {
		return false
	}
	top := gitTop(path.Dir(real))
	if top == "" || !hasUnder(real, top) || !slices.ContainsFunc(repos, func(r string) bool { return hasUnder(top, r) }) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(real[len(top)+1:], "/"), func(c string) bool { return strings.EqualFold(c, ".git") })
}

// hasUnder compares case-insensitively on darwin only, where the disk is.
func hasUnder(p, root string) bool {
	if len(p) <= len(root) || p[len(root)] != '/' {
		return false
	}
	if runtime.GOOS == "darwin" {
		return strings.EqualFold(p[:len(root)], root)
	}
	return p[:len(root)] == root
}

// realPath resolves symlinks in the nearest existing ancestor and appends the part that does not exist.
func realPath(p string) (string, bool) {
	rest := ""
	for {
		if _, err := os.Lstat(p); err == nil {
			break
		}
		parent := path.Dir(p)
		if parent == p {
			return "", false
		}
		rest = "/" + path.Base(p) + rest
		p = parent
	}
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", false
	}
	return path.Join(r, rest), true
}

// gitTop returns the work tree toplevel of the nearest existing directory at or
// above dir, or "" when there is none.
func gitTop(dir string) string {
	for {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			break
		}
		parent := path.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel")
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GIT_DIR=") && !strings.HasPrefix(e, "GIT_WORK_TREE=") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	top := strings.TrimSpace(string(out))
	if r, err := filepath.EvalSymlinks(top); err == nil {
		top = r
	}
	return top
}

// hasDeletion reports whether any command in raw, however nested, may delete. Unsure counts as yes.
func hasDeletion(raw string) bool {
	f, err := syntax.NewParser().Parse(strings.NewReader(raw), "")
	if err != nil {
		return rmUnparsableRe.MatchString(raw)
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if c, ok := n.(*syntax.CallExpr); ok && callDeletes(c, raw) {
			found = true
		}
		return !found
	})
	return found
}

func callDeletes(c *syntax.CallExpr, raw string) bool {
	if len(c.Args) == 0 {
		return false
	}
	name, ok := rmCmdName(c.Args[0])
	if !ok {
		return true
	}
	// An unquoted glob or brace may expand to a deleter; `[` and `[[` are the test builtin.
	if rmUnquotedGlob(c.Args[0]) && name != "[" && name != "[[" {
		return true
	}
	name = strings.ToLower(path.Base(strings.TrimPrefix(name, "=")))
	src := func(w *syntax.Word) string { return raw[w.Pos().Offset():w.End().Offset()] }
	if name == "command" && len(c.Args) > 1 {
		if f, ok := rmLit(c.Args[1]); ok && (f == "-v" || f == "-V") {
			return false
		}
	}
	switch {
	case rmDeleteVerbs[name]:
		return true
	case name == "find":
		for _, a := range c.Args[1:] {
			if l, ok := rmLit(a); (ok && rmFindActions[l]) || (!ok && dynamicStart(src(a))) {
				return true
			}
		}
	case rmExecTools[name] && slices.ContainsFunc(c.Args[1:], func(a *syntax.Word) bool { l, ok := rmLit(a); return ok && l == "exec" }):
		// Anything deleted inside a container counts as unsafe.
		return slices.ContainsFunc(c.Args[1:], func(a *syntax.Word) bool {
			return rmWrappedRe.MatchString(src(a)) || rmWrappedRe.MatchString(unquote(src(a))) || !isLit(a)
		})
	case rmWrappers[name]:
		if rmShells[name] && readsStdin(c, src) {
			return rmWrappedRe.MatchString(unquote(raw))
		}
		for i, a := range c.Args[1:] {
			if rmWrappedRe.MatchString(src(a)) || rmWrappedRe.MatchString(unquote(src(a))) || (i == 0 && dynamicStart(src(a))) {
				return true
			}
		}
	}
	return false
}

// readsStdin reports a shell given neither a script file nor -c.
func readsStdin(c *syntax.CallExpr, src func(*syntax.Word) string) bool {
	for _, a := range c.Args[1:] {
		if t := src(a); !strings.HasPrefix(t, "-") || rmClusterCRe.MatchString(t) {
			return false
		}
	}
	return true
}

// unquote drops quotes and backslashes, so r"m" reads as rm.
func unquote(s string) string { return strings.NewReplacer(`"`, "", `'`, "", `\`, "").Replace(s) }

// dynamicStart reports a word whose first part is an expansion, so its value is unknown.
func dynamicStart(s string) bool {
	return strings.HasPrefix(strings.TrimPrefix(s, `"`), "$") || strings.HasPrefix(strings.TrimPrefix(s, `"`), "`")
}

// rmUnquotedGlob reports glob or brace characters in the unquoted literal parts of a word.
func rmUnquotedGlob(w *syntax.Word) bool {
	for _, p := range w.Parts {
		if l, ok := p.(*syntax.Lit); ok && strings.ContainsAny(strings.ReplaceAll(l.Value, `\`, ""), "*?[{") {
			return true
		}
	}
	return false
}

// rmLit returns the value of a word made only of literals and quotes.
func rmLit(w *syntax.Word) (string, bool) { return rmLitParts(w.Parts) }

func rmLitParts(parts []syntax.WordPart) (string, bool) {
	var b strings.Builder
	for _, p := range parts {
		switch p := p.(type) {
		case *syntax.Lit:
			b.WriteString(strings.ReplaceAll(p.Value, `\`, ""))
		case *syntax.SglQuoted:
			if p.Dollar { // $'...' escapes decode to unknown text
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			v, ok := rmLitParts(p.Parts)
			if !ok {
				return "", false
			}
			b.WriteString(v)
		default:
			return "", false
		}
	}
	return b.String(), true
}

// rmCmdName returns the command word's name. A dynamic word with a literal final path
// component (`$DIR/tool`) yields that component; a fully unknown name reports false.
func rmCmdName(w *syntax.Word) (string, bool) {
	if v, ok := rmLit(w); ok {
		return v, true
	}
	var tail strings.Builder
	var walk func(parts []syntax.WordPart)
	walk = func(parts []syntax.WordPart) {
		for _, p := range parts {
			switch p := p.(type) {
			case *syntax.Lit:
				tail.WriteString(strings.ReplaceAll(p.Value, `\`, ""))
			case *syntax.SglQuoted:
				if p.Dollar {
					tail.Reset()
				} else {
					tail.WriteString(p.Value)
				}
			case *syntax.DblQuoted:
				walk(p.Parts)
			default:
				tail.Reset()
			}
		}
	}
	walk(w.Parts)
	t := tail.String()
	i := strings.LastIndex(t, "/")
	if i < 0 || i == len(t)-1 {
		return "", false
	}
	return t[i+1:], true
}

func isLit(w *syntax.Word) bool { _, ok := rmLit(w); return ok }
