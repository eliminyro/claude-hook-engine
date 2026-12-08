package stages

import (
	"os"
	"os/user"
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("rm-vital", func(cfg config.StageConfig) (pipeline.Stage, error) {
		s := &rmVitalStage{}
		s.home, _ = os.UserHomeDir()
		return s, nil
	})
}

// Home-relative paths whose loss cannot be undone. Deleting one, a parent or anything inside counts.
var (
	rmVitalSubs   = []string{".ssh", ".gnupg", ".vault-token", ".config/secretctl", ".cache/secretctl"}
	rmVitalTop    = []string{".ssh", ".gnupg", ".vault-token", ".config", ".cache"}
	rmVitalNameRe = regexp.MustCompile(`^(\.vault-token|vault-approle(-token)?\.json)$`)
	rmGlobChars   = "*?["
	rmMaxBraces   = 64
	rmMaxWord     = 4096
	rmMaxOpen     = 64
)

// rmVitalStage continues when a call deletes the filesystem root, a home directory
// or a credential path, or a parent of one. Paths are judged lexically.
type rmVitalStage struct {
	home string // injectable for tests
}

func (s *rmVitalStage) Name() string             { return "rm-vital" }
func (s *rmVitalStage) Type() pipeline.StageType { return pipeline.ClassifierType }

func (s *rmVitalStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	cwd, _ := ctx.Bag["cwd"].(string)
	dirs, _ := ctx.Bag["cwd_dirs"].([]string)
	open, _ := ctx.Bag["cwd_dirs_open"].(bool)
	var hits []string
	for _, v := range parsedShell(ctx).variants() {
		for _, c := range effectiveCalls(v, true) {
			for len(c.argv) > 1 && (c.name == "busybox" || c.name == "toybox") {
				c.argv, c.name = c.argv[1:], c.argv[1].name
			}
			for _, w := range rmTargets(c) {
				if p, bad := s.vital(w, cwd, c.chdir, dirs, open); bad {
					hits = append(hits, p)
				}
			}
		}
	}
	if len(hits) == 0 {
		return pipeline.Skip, nil
	}
	ctx.Bag["rm_unsafe"] = strings.Join(hits, ", ")
	return pipeline.Continue, nil
}

// rmTargets returns the path words of a delete call, or of a find that deletes.
func rmTargets(c effCall) []word {
	var out []word
	switch {
	case rmDeleteVerbs[c.name]:
		opts := true
		for _, a := range c.argv[1:] {
			switch {
			case opts && a.lit && a.val == "--":
				opts = false
			case opts && a.lit && len(a.val) > 1 && a.val[0] == '-':
			default:
				out = append(out, a)
			}
		}
	case c.name == "find":
		if !findDeletes(c.argv[1:]) {
			return nil
		}
		for _, a := range c.argv[1:] {
			if a.lit && (a.val == "-H" || a.val == "-L" || a.val == "-P") {
				continue
			}
			if a.lit && a.val != "" && strings.ContainsRune("-(!", rune(a.val[0])) {
				break
			}
			out = append(out, a)
		}
	}
	return out
}

// findDeletes reports -delete, or an -exec style action that runs a delete verb or a wrapper around one.
func findDeletes(args []word) bool {
	for i, a := range args {
		if !a.lit {
			continue
		}
		if a.val == "-delete" {
			return true
		}
		if a.val != "-exec" && a.val != "-execdir" && a.val != "-ok" && a.val != "-okdir" {
			continue
		}
		cmd := args[i+1:]
		for j, w := range cmd {
			if w.lit && (w.val == ";" || w.val == "+") {
				cmd = cmd[:j]
				break
			}
		}
		if execDeletes(cmd) {
			return true
		}
	}
	return false
}

func execDeletes(cmd []word) bool {
	if len(cmd) == 0 {
		return false
	}
	switch n := cmd[0].name; {
	case !cmd[0].lit && n == "":
		return true // the command name is unknown
	case rmDeleteVerbs[n]:
		return true
	case rmWrappers[n]:
		for _, w := range cmd[1:] {
			if w.lit && (rmDeleteVerbs[w.name] || rmWrappedRe.MatchString(w.val)) {
				return true
			}
		}
	}
	return false
}

// vital judges one target word. A relative one is resolved against the working directory, or against
// the literal directories of the cd and pushd calls before it.
func (s *rmVitalStage) vital(w word, cwd string, chdir bool, dirs []string, open bool) (string, bool) {
	txt, ok := wordText(w, s.home, s.userHome)
	if !ok || txt == "" {
		return "", false
	}
	if len(txt) > rmMaxWord || strings.Count(txt, "{") > rmMaxOpen {
		return "an oversized path", true // not worth expanding: assume the worst
	}
	exp, complete := expandBraces(txt)
	if !complete {
		return txt, true // too many or unreadable alternatives: assume the worst
	}
	for _, e := range exp {
		glob := w.glob && strings.ContainsAny(e, rmGlobChars)
		var bases []string
		rel := false // the target may also be relative to the home directory or another unknown place
		switch {
		case path.IsAbs(e):
			bases = []string{""}
		case chdir:
			rel = true
		case path.IsAbs(cwd):
			bases, rel = []string{cwd}, open
		default:
			bases, rel = dirs, open || len(dirs) == 0
		}
		if rel {
			if p, bad := s.vitalRelative(e); bad {
				return p, true
			}
		}
		for _, b := range bases {
			if p, bad := s.vitalAt(e, glob, b); bad {
				return p, true
			}
		}
	}
	return "", false
}

func (s *rmVitalStage) vitalAt(txt string, glob bool, base string) (string, bool) {
	dir, comp, last := txt, "", false
	if glob {
		dir, comp, last = splitGlob(txt)
	}
	if !path.IsAbs(dir) {
		dir = base + "/" + dir
	}
	dir = path.Clean(dir)
	if comp == "" {
		return dir, s.isVital(dir)
	}
	return path.Join(dir, comp), s.globVital(dir, comp, last)
}

// expandBraces expands comma lists such as {a,b}; other brace forms stay as they are. It reports false
// when the cap is hit or a comma group is left over.
func expandBraces(s string) ([]string, bool) {
	out := []string{s}
	for {
		var next []string
		again := false
		for _, t := range out {
			open, closing := bracePair(t)
			if open < 0 {
				next = append(next, t)
				continue
			}
			again = true
			for _, alt := range splitTop(t[open+1 : closing]) {
				next = append(next, t[:open]+alt+t[closing+1:])
			}
		}
		out = next
		if len(out) > rmMaxBraces {
			return out, false
		}
		if !again {
			return out, true
		}
	}
}

// bracePair finds the first {...} group that holds a top-level comma.
func bracePair(t string) (int, int) {
	for i := 0; i < len(t); i++ {
		if t[i] != '{' {
			continue
		}
		depth := 0
		for j := i; j < len(t); j++ {
			switch t[j] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					if len(splitTop(t[i+1:j])) > 1 {
						return i, j
					}
					j = len(t)
				}
			}
		}
	}
	return -1, -1
}

func splitTop(s string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// splitGlob cuts a pattern into the directory before its first glob component, that component, and
// whether it is the last one.
func splitGlob(txt string) (dir, comp string, last bool) {
	i := strings.IndexAny(txt, rmGlobChars)
	if i < 0 {
		return txt, "", false
	}
	j := strings.LastIndex(txt[:i], "/")
	dir = txt[:j+1]
	if dir == "" {
		dir = "."
	}
	comp = txt[j+1:]
	if k := strings.Index(comp, "/"); k >= 0 {
		comp, last = comp[:k], false
	} else {
		last = true
	}
	return dir, comp, last
}

// vitalRelative judges a relative target when the working directory is unknown: it may be the home directory.
func (s *rmVitalStage) vitalRelative(txt string) (string, bool) {
	p := path.Clean(txt)
	first := strings.Split(p, "/")[0]
	bad := p == "." || first == ".." || first == "*"
	for _, h := range s.homes() {
		bad = bad || first == strings.Split(h, "/")[1]
	}
	for _, n := range rmVitalTop {
		bad = bad || rmNameMatch(first, n)
	}
	if !bad {
		return "", false
	}
	if p == "." || first == "*" {
		return "the working directory, which is unknown", true
	}
	return txt + " (the working directory is unknown)", true
}

func rmNameMatch(pattern, name string) bool {
	ok, err := path.Match(pattern, name)
	return ok || err != nil
}

func (s *rmVitalStage) homes() []string {
	out := []string{"/root"}
	if path.IsAbs(s.home) && s.home != "/" {
		out = append(out, s.home)
	}
	return out
}

func (s *rmVitalStage) isVital(p string) bool {
	if p == "/" || rmVitalNameRe.MatchString(path.Base(p)) {
		return true
	}
	for _, h := range s.homes() {
		if p == h || strings.HasPrefix(h, p+"/") {
			return true
		}
		for _, sub := range rmVitalSubs {
			v := h + "/" + sub
			if p == v || strings.HasPrefix(p, v+"/") || strings.HasPrefix(v, p+"/") {
				return true
			}
		}
	}
	return false
}

// globVital reports a glob component under dir that can match a vital path, or everything in a home directory.
func (s *rmVitalStage) globVital(dir, comp string, last bool) bool {
	below := func(v string) (string, bool) {
		pre := strings.TrimSuffix(dir, "/") + "/"
		if !strings.HasPrefix(v, pre) {
			return "", false
		}
		return strings.Split(v[len(pre):], "/")[0], true
	}
	for _, h := range s.homes() {
		if dir == h && comp == "*" {
			return true
		}
		if c, ok := below(h); ok && last && rmNameMatch(comp, c) {
			return true // the glob can select the home directory or a parent of it
		}
		for _, sub := range rmVitalSubs {
			v := h + "/" + sub
			if dir == v || strings.HasPrefix(dir, v+"/") {
				return true
			}
			if c, ok := below(v); ok && rmNameMatch(comp, c) && (last || path.Join(dir, c) == v) {
				return true
			}
		}
	}
	return false
}

// wordText renders a word with ~, ~user and $HOME expanded; any other expansion makes it unknown.
func wordText(w word, home string, userHome func(string) (string, bool)) (string, bool) {
	var b strings.Builder
	var walk func(parts []syntax.WordPart, top bool) bool
	walk = func(parts []syntax.WordPart, top bool) bool {
		for i, p := range parts {
			switch p := p.(type) {
			case *syntax.Lit:
				v := strings.ReplaceAll(p.Value, `\`, "")
				if top && i == 0 && strings.HasPrefix(v, "~") {
					name, tail, hasTail := strings.Cut(v[1:], "/")
					h, ok := userHome(name)
					if !ok {
						return false
					}
					v = h
					if hasTail {
						v += "/" + tail
					}
				}
				b.WriteString(v)
			case *syntax.SglQuoted:
				if p.Dollar {
					return false
				}
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				if !walk(p.Parts, false) {
					return false
				}
			case *syntax.ParamExp:
				if p.Param == nil || p.Param.Value != "HOME" || home == "" || p.Exp != nil || p.Slice != nil ||
					p.Repl != nil || p.Index != nil || p.Length || p.Excl || p.Width {
					return false
				}
				b.WriteString(home)
			default:
				return false
			}
		}
		return true
	}
	if !walk(w.parts, true) {
		return "", false
	}
	return b.String(), true
}

func (s *rmVitalStage) userHome(name string) (string, bool) { return currentUserHome(s.home)(name) }

// currentUserHome resolves the name after a ~: empty or the current user's own name give home; no other user is known.
func currentUserHome(home string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		if home == "" {
			return "", false
		}
		if name == "" {
			return home, true
		}
		if u, err := user.Current(); err == nil && u.Username == name {
			return home, true
		}
		return "", false
	}
}
