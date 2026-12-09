package stages

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("dumps-env", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &dumpsEnvStage{negate: cfg.Negate}, nil
	})
}

// plainToken is quoted text that holds no separator, blank or metacharacter, so
// 'delete' or "kubectl" stays readable to a pattern.
var plainToken = regexp.MustCompile(`^[A-Za-z0-9_./=:@%+,~-]*$`)

// opaqueRunners run their arguments as a command line the parser cannot read.
var opaqueRunners = set("source", ".", "su", "runuser", "flock", "parallel", "tmux", "screen", "setsid",
	"script", "chroot", "nsenter", "unshare", "strace", "ltrace", "ionice", "taskset", "systemd-run", "at", "batch",
	"ssh", "fish", "busybox", "trap")

// maskedTexts returns the texts a command-regex stage matches: the command with
// quoted and heredoc text blanked to underscores (quote marks stay), plus each
// sh -c, eval or wrapper script blanked the same way. A command that does not
// parse, or that runs text the parser cannot follow, is returned as written.
func maskedTexts(cmd string) []string {
	p := parseShell(cmd)
	if p.err != nil || p.file == nil || p.odd {
		return []string{cmd}
	}
	calls, payloads := callsAndPayloads(p, true)
	if runsOpaqueCode(calls) {
		return []string{cmd}
	}
	out := []string{maskQuoted(p)}
	for _, s := range payloads {
		if sp := parseShell(s); sp.err == nil && sp.file != nil && !sp.odd {
			out = append(out, maskQuoted(sp))
		} else {
			out = append(out, s)
		}
	}
	return out
}

func runsOpaqueCode(calls []effCall) bool {
	for _, c := range calls {
		switch {
		case c.name == "":
			return true
		case opaqueRunners[c.name]:
			return true
		case c.name == "eval":
			for _, a := range c.argv[1:] {
				if !a.lit {
					return true
				}
			}
		case c.name == "sh" || c.name == "bash" || c.name == "zsh" || c.name == "dash" || c.name == "ksh":
			if _, ok := shellPayload(c.argv[1:]); !ok {
				return true
			}
		case runsIndirectly(c):
			return true
		case c.name == "find":
			for _, a := range c.argv[1:] {
				if !a.lit || strings.HasPrefix(a.val, "-exec") || strings.HasPrefix(a.val, "-ok") {
					return true
				}
			}
		}
	}
	return false
}

// maskQuoted blanks single-quoted text, the literal parts of double quotes and
// heredoc bodies. Substitutions inside them are code and stay readable.
func maskQuoted(p *shellParse) string {
	b := []byte(p.src)
	blank := func(from, to uint) {
		if int(to) > len(b) || from >= to || plainToken.Match(b[from:to]) {
			return
		}
		for i := from; i < to; i++ {
			b[i] = '_'
		}
	}
	lits := func(parts []syntax.WordPart) {
		for _, part := range parts {
			if l, ok := part.(*syntax.Lit); ok {
				blank(l.ValuePos.Offset(), l.ValueEnd.Offset())
			}
		}
	}
	syntax.Walk(p.file, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.SglQuoted:
			from := x.Left.Offset() + 1
			if x.Dollar {
				from++
			}
			blank(from, x.Right.Offset())
		case *syntax.DblQuoted:
			lits(x.Parts)
		case *syntax.Redirect:
			if x.Hdoc != nil {
				lits(x.Hdoc.Parts)
			}
		}
		return true
	})
	return string(b)
}

// dumpsEnvStage continues when a call prints the whole environment: env with no
// command, however its options and wrappers are written, or printenv with no name.
type dumpsEnvStage struct{ negate bool }

func (s *dumpsEnvStage) Name() string             { return "dumps-env" }
func (s *dumpsEnvStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *dumpsEnvStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	found := false
	for _, v := range parsedShell(ctx).variants() {
		for _, c := range effectiveCalls(v, true) {
			if c.name == "env" || (c.name == "printenv" && onlyFlags(c.argv[1:])) {
				found = true
			}
		}
	}
	if found != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

func onlyFlags(args []word) bool {
	for _, a := range args {
		if !a.lit || !strings.HasPrefix(a.val, "-") {
			return false
		}
	}
	return true
}

// runsIndirectly spots calls that hand a quoted string to another program to run:
// remote and container exec, git hooks and aliases, npx -c, make --eval.
func runsIndirectly(c effCall) bool {
	has := func(pred func(string) bool) bool {
		for _, a := range c.argv[1:] {
			if a.lit && pred(a.val) {
				return true
			}
		}
		return false
	}
	is := func(want string) func(string) bool { return func(v string) bool { return v == want } }
	switch c.name {
	case "kubectl", "docker", "podman", "nerdctl":
		return has(is("exec"))
	case "git":
		return has(is("foreach")) ||
			(has(is("rebase")) && has(func(v string) bool {
				return v == "--exec" || strings.HasPrefix(v, "--exec=") || strings.HasPrefix(v, "-x")
			})) ||
			has(func(v string) bool { return strings.HasPrefix(v, "alias.") })
	case "npx":
		return has(func(v string) bool { return v == "-c" || v == "--call" })
	case "make", "gmake":
		return has(func(v string) bool { return strings.HasPrefix(v, "--eval") })
	}
	return false
}
