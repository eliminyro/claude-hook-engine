package stages

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("dumps-env", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &dumpsEnvStage{negate: cfg.Negate}, nil
	})
}

// dumpsEnvStage continues when a command prints the whole environment: env with
// no command, printenv with no name, or a shell builtin that lists variables.
type dumpsEnvStage struct{ negate bool }

func (s *dumpsEnvStage) Name() string             { return "dumps-env" }
func (s *dumpsEnvStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *dumpsEnvStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	found := false
	for _, v := range parsedShell(ctx).variants() {
		calls, payloads := callsAndPayloads(v, true)
		for _, c := range calls {
			found = found || callDumpsEnv(c)
		}
		for _, src := range append(payloads, v.src) {
			if p := parseShell(src); p.err == nil {
				found = found || declDumpsEnv(p.file)
			}
		}
	}
	if found != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

func callDumpsEnv(c effCall) bool {
	switch c.name {
	case "env":
		return true
	case "printenv":
		return onlyFlags(c.argv[1:])
	case "set":
		return len(c.argv) == 1
	case "export", "declare", "typeset": // behind builtin or command
		return listsVariables(c.name, c.argv[1:])
	case "find":
		return findExecDumpsEnv(c.argv[1:])
	case "":
		return ansiDumpsEnv(c.argv)
	}
	return false
}

func onlyFlags(args []word) bool {
	for _, a := range args {
		if !a.lit || !strings.HasPrefix(a.val, "-") {
			return false
		}
	}
	return true
}

// listsVariables reports export, declare or typeset with no names: bare, -p, or
// for declare any cluster with x or p that does not ask for functions.
func listsVariables(name string, args []word) bool {
	listing := len(args) == 0
	for _, a := range args {
		if !a.lit || !strings.HasPrefix(a.val, "-") {
			return false
		}
		switch flags := a.val[1:]; {
		case name == "export" && flags != "p" && flags != "-":
			return false
		case strings.ContainsAny(flags, "fF"):
			return false
		case flags == "-" || strings.ContainsAny(flags, "xp"):
			listing = true
		}
	}
	return listing
}

// declDumpsEnv finds the builtins the parser reads as declarations, not calls.
func declDumpsEnv(f *syntax.File) bool {
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		d, ok := n.(*syntax.DeclClause)
		if !ok {
			return true
		}
		name := d.Variant.Value
		if name != "export" && name != "declare" && name != "typeset" {
			return true
		}
		var args []word
		for _, a := range d.Args {
			if a.Name != nil || a.Value == nil {
				return true
			}
			args = append(args, newWord(a.Value))
		}
		found = found || listsVariables(name, args)
		return true
	})
	return found
}

// findExecDumpsEnv judges the command of each -exec up to its ; or +.
func findExecDumpsEnv(args []word) bool {
	for i := 0; i < len(args); i++ {
		if v := args[i].val; v != "-exec" && v != "-execdir" && v != "-ok" && v != "-okdir" {
			continue
		}
		end := i + 1
		for end < len(args) && args[end].val != ";" && args[end].val != "+" {
			end++
		}
		var calls []effCall
		var payloads []string
		expandCall(args[i+1:end], nil, nil, "", true, 0, &calls, &payloads)
		for _, c := range calls {
			if c.name != "find" && callDumpsEnv(c) {
				return true
			}
		}
		i = end
	}
	return false
}

// ansiDumpsEnv reads a command word written as $'...', which no other rule decodes.
func ansiDumpsEnv(argv []word) bool {
	if len(argv) == 0 {
		return false
	}
	var b strings.Builder
	for _, part := range argv[0].parts {
		q, ok := part.(*syntax.SglQuoted)
		if !ok || !q.Dollar {
			return false
		}
		v, _, err := expand.Format(nil, q.Value, nil)
		if err != nil {
			return false
		}
		b.WriteString(v)
	}
	name := path.Base(b.String())
	if name != "env" && name != "printenv" {
		return false
	}
	cmd := synthetic(name)
	cmd.name = name
	var calls []effCall
	var payloads []string
	expandCall(append([]word{cmd}, argv[1:]...), nil, nil, "", true, 0, &calls, &payloads)
	for _, c := range calls {
		if callDumpsEnv(c) {
			return true
		}
	}
	return false
}
