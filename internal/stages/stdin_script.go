package stages

import (
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// stdinText is the literal here-string or heredoc of a statement, else what is
// piped into it. A later stdin redirect of any other kind yields "".
func stdinText(st *syntax.Stmt, piped string) string {
	text := piped
	for _, r := range st.Redirs {
		if r.N != nil && r.N.Value != "0" {
			continue
		}
		switch r.Op {
		case syntax.WordHdoc:
			text, _ = rmLit(r.Word)
		case syntax.Hdoc, syntax.DashHdoc:
			text = heredocText(r.Hdoc)
		case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn:
			text = ""
		}
	}
	return text
}

// heredocText keeps backslashes, which the script's own shell reads.
func heredocText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		l, ok := part.(*syntax.Lit)
		if !ok {
			return ""
		}
		b.WriteString(l.Value)
	}
	return b.String()
}

// printedText is the output of a lone echo or printf with literal arguments.
func printedText(st *syntax.Stmt) (string, bool) {
	c, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(st.Redirs) > 0 || len(c.Args) < 2 {
		return "", false
	}
	var args []string
	for _, a := range c.Args {
		v, ok := rmLit(a)
		if !ok {
			return "", false
		}
		args = append(args, v)
	}
	name, args := args[0], args[1:]
	switch name {
	case "echo":
		escapes := false
		for len(args) > 0 && (args[0] == "-n" || args[0] == "-e" || args[0] == "-E") {
			escapes = escapes || args[0] == "-e"
			args = args[1:]
		}
		text := strings.Join(args, " ")
		if escapes {
			text = strings.ReplaceAll(text, `\n`, "\n")
		}
		return text, true
	case "printf":
		if args[0] == "--" {
			args = args[1:]
		} else if strings.HasPrefix(args[0], "-") {
			return "", false
		}
		if len(args) == 0 {
			return "", false
		}
		// The format repeats until the arguments are used up.
		format, rest := args[0], args[1:]
		var b strings.Builder
		for {
			s, used, err := expand.Format(nil, format, rest)
			if err != nil {
				return "", false
			}
			b.WriteString(s)
			if used == 0 || used >= len(rest) {
				return b.String(), true
			}
			rest = rest[used:]
		}
	}
	return "", false
}

// runsStdin reports whether a shell with these arguments runs its stdin: no -c,
// no syntax check, and no script file unless -s is given.
func runsStdin(args []word) bool {
	fromStdin := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch v := a.val; {
		case !a.lit:
			return fromStdin
		case v == "-" || v == "--":
			return fromStdin || i == len(args)-1
		case shellOptValued[v]:
			i++
		case v == "--version" || v == "--help":
			return false
		case strings.HasPrefix(v, "--") || strings.HasPrefix(v, "+"):
		case strings.HasPrefix(v, "-"):
			if strings.ContainsAny(v, "cn") {
				return false
			}
			fromStdin = fromStdin || strings.Contains(v, "s")
			if strings.HasSuffix(v, "o") || strings.HasSuffix(v, "O") {
				i++ // -euo pipefail
			}
		default:
			return fromStdin
		}
	}
	return true
}
