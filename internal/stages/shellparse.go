package stages

import (
	"path"
	"regexp"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("parses", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &parsesStage{negate: cfg.Negate}, nil
	})
}

func init() {
	register("unknown-wrapper", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &unknownWrapperStage{negate: cfg.Negate}, nil
	})
}

// unknownWrapperStage continues when a wrapper call has an option it does not
// know, so the real command cannot be read.
type unknownWrapperStage struct{ negate bool }

func (s *unknownWrapperStage) Name() string             { return "unknown-wrapper" }
func (s *unknownWrapperStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *unknownWrapperStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	found := false
	for _, v := range parsedShell(ctx).variants() {
		for _, c := range effectiveCalls(v, true) {
			if len(c.argv) > 0 && c.name == "" && c.argv[0].parts == nil {
				found = true
			}
		}
	}
	if found != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// parsesStage continues when the raw command is valid shell.
type parsesStage struct{ negate bool }

func (s *parsesStage) Name() string             { return "parses" }
func (s *parsesStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *parsesStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	if (parsedShell(ctx).err == nil) != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// word is one shell word. A static word (ok) holds only literals and quotes, so
// its value is known and no expansion, in bash or in zsh, can change it.
type word struct {
	val   string // resolved text, meaningful when lit
	lit   bool   // literals and quotes only
	ok    bool   // lit, and not a form zsh expands (=cmd, ~user)
	glob  bool   // unquoted glob or brace characters
	tilde bool   // unquoted leading ~ or ~/
	many  bool   // brace expansion would give too many words; the word stays as written
	name  string // base name of the command this word names, "" when unknown
	parts []syntax.WordPart
}

func newWord(w *syntax.Word) word {
	val, lit := rmLit(w)
	wd := word{val: val, lit: lit, parts: w.Parts}
	if n, ok := rmCmdName(w); ok && n != "" {
		wd.name = path.Base(strings.TrimPrefix(n, "="))
	}
	if !lit {
		return wd
	}
	wd.glob = rmUnquotedGlob(w)
	wd.ok = true
	if len(w.Parts) > 0 {
		if l, isLit := w.Parts[0].(*syntax.Lit); isLit {
			switch {
			case strings.HasPrefix(l.Value, "="):
				wd.ok = false
			case l.Value == "~" || strings.HasPrefix(l.Value, "~/"):
				wd.tilde = true
			case strings.HasPrefix(l.Value, "~"):
				wd.ok = false
			}
		}
	}
	return wd
}

func newWords(ws []*syntax.Word) []word {
	out := make([]word, len(ws))
	for i, w := range ws {
		out[i] = newWord(w)
	}
	return out
}

// shellParse is the parse of one command text, cached on the pipeline bag.
type shellParse struct {
	src  string
	file *syntax.File
	err  error
	odd  bool // holds a character the parser treats as a blank and the shell does not
	alt  *shellParse
}

const oddChars = "\r\u0085  "

var oddNewlines = strings.NewReplacer("\r", "\n", "\u0085", "\n", " ", "\n", " ", "\n")

var (
	parseMu    sync.Mutex
	parseMemo  = map[string]*shellParse{}
	parseLimit = 512
)

// parseShell parses src once per process; the tree is only ever read.
func parseShell(src string) *shellParse {
	parseMu.Lock()
	defer parseMu.Unlock()
	if p, ok := parseMemo[src]; ok {
		return p
	}
	if len(parseMemo) >= parseLimit {
		clear(parseMemo)
	}
	f, err := syntax.NewParser().Parse(strings.NewReader(src), "")
	p := &shellParse{src: src, file: f, err: err, odd: strings.ContainsAny(src, oddChars)}
	parseMemo[src] = p
	return p
}

func rawCommand(ctx *pipeline.PipelineContext) string {
	if raw, _ := ctx.ToolInput["command"].(string); raw != "" {
		return raw
	}
	return ctx.Command()
}

// parsedShell parses the raw command once per distinct text. A rule that
// rewrites the command makes the next call parse the new text.
func parsedShell(ctx *pipeline.PipelineContext) *shellParse {
	raw := rawCommand(ctx)
	if p, ok := ctx.Bag["shell"].(*shellParse); ok && p.src == raw {
		return p
	}
	p := parseShell(raw)
	ctx.Bag["shell"] = p
	return p
}

// variants is the parse itself, plus the parse with odd separators read as
// newlines when the text holds any, so a match under either reading counts.
func (p *shellParse) variants() []*shellParse {
	if !p.odd {
		return []*shellParse{p}
	}
	if p.alt == nil {
		p.alt = parseShell(oddNewlines.Replace(p.src))
	}
	return []*shellParse{p, p.alt}
}

// effCall is one call with its wrappers stripped.
type effCall struct {
	name     string // base name of argv[0]
	argv     []word
	assigned []string // variable names assigned for this call
	chdir    bool     // a wrapper (env -C, sudo -D) changes the directory first
	rsh      []word   // values assigned to RSYNC_RSH, GIT_SSH_COMMAND or GIT_SSH for this call
	rshVars  []string // the variable name of each rsh value
	node     *syntax.CallExpr
}

const maxNest = 3

// effectiveCalls returns every call in the tree, in substitutions and compound
// commands too. With nested, the payload of sh -c, eval, xargs and sshpass is
// searched as well.
func effectiveCalls(p *shellParse, nested bool) []effCall {
	calls, _ := callsAndPayloads(p, nested)
	return calls
}

// callsAndPayloads is effectiveCalls plus the text of every script a wrapper,
// sh -c or eval hands to the shell, nested ones included.
func callsAndPayloads(p *shellParse, nested bool) ([]effCall, []string) {
	if p.err != nil || p.file == nil {
		return nil, nil
	}
	var out []effCall
	var payloads []string
	collectCalls(p.file, nested, 0, &out, &payloads)
	return out, payloads
}

func collectCalls(f *syntax.File, nested bool, depth int, out *[]effCall, pay *[]string) {
	piped := map[*syntax.Stmt]string{}
	stdin := map[*syntax.CallExpr]string{}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.BinaryCmd:
			if x.Op == syntax.Pipe || x.Op == syntax.PipeAll {
				if text, ok := printedText(x.X); ok {
					piped[x.Y] = text
				}
			}
		case *syntax.Stmt:
			if c, ok := x.Cmd.(*syntax.CallExpr); ok {
				stdin[c] = stdinText(x, piped[x])
			}
		case *syntax.CallExpr:
			expandCall(newWords(x.Args), assignNames(x.Assigns), x, stdin[x], nested, depth, out, pay)
		}
		return true
	})
}

func assignNames(as []*syntax.Assign) []string {
	var out []string
	for _, a := range as {
		if a.Name != nil {
			out = append(out, a.Name.Value)
		}
	}
	return out
}

// stdin is the literal text fed to the call, "" when there is none.
func expandCall(argv []word, assigned []string, node *syntax.CallExpr, stdin string, nested bool, depth int, out *[]effCall, pay *[]string) {
	chdir := false
	var rsh []word
	var rshVars []string
	if node != nil {
		for _, a := range node.Assigns {
			if a.Name != nil && isRshVar(a.Name.Value) {
				rshVars = append(rshVars, a.Name.Value)
				if a.Value == nil {
					rsh = append(rsh, synthetic(""))
				} else {
					rsh = append(rsh, newWord(a.Value))
				}
			}
		}
	}
	for guard := 0; guard < 16 && len(argv) > 0; guard++ {
		name := argv[0].name
		if fn, ok := wrapperTable[name]; ok {
			if w := fn(argv[1:]); w.ok && (!w.hasPayload || nested) {
				chdir = chdir || w.chdir
				rsh = append(rsh, w.rsh...)
				rshVars = append(rshVars, w.rshVars...)
				assigned = append(append([]string(nil), assigned...), w.assigned...)
				if w.hasPayload && depth < maxNest {
					reparse(w.payload, depth, out, pay)
				}
				// env -S '' splits to nothing, so env prints the environment.
				if name == "env" && len(w.inner) == 0 && strings.TrimSpace(w.payload) == "" {
					*out = append(*out, effCall{name: name, argv: argv[:1], assigned: assigned, node: node})
				}
				argv = w.inner
				if len(argv) > 0 && argv[0].name == "" && !argv[0].lit {
					argv = unknownCommand
				}
				continue
			}
		}
		*out = append(*out, effCall{name: name, argv: argv, assigned: assigned, chdir: chdir, rsh: rsh, rshVars: rshVars, node: node})
		if !nested || depth >= maxNest {
			return
		}
		switch name {
		case "sh", "bash", "zsh", "dash", "ksh":
			if payload, ok := shellPayload(argv[1:]); ok {
				reparse(payload, depth, out, pay)
			} else if stdin != "" && runsStdin(argv[1:]) {
				reparse(stdin, depth, out, pay)
			}
		case "eval":
			parts := make([]string, 0, len(argv)-1)
			for _, a := range argv[1:] {
				if a.lit {
					parts = append(parts, a.val)
				} else {
					parts = append(parts, "_")
				}
			}
			reparse(strings.Join(parts, " "), depth, out, pay)
		case "xargs":
			argv, stdin = optsOrUnknown(argv[1:], xargsSpec), ""
			continue
		case "sshpass":
			argv = optsOrUnknown(argv[1:], sshpassSpec)
			continue
		}
		return
	}
}

func reparse(payload string, depth int, out *[]effCall, pay *[]string) {
	*pay = append(*pay, payload)
	if f := parseShell(payload); f.err == nil {
		collectCalls(f.file, true, depth+1, out, pay)
	}
}

// wrapped is a wrapper call split into its inner command and what it set.
type wrapped struct {
	inner      []word
	payload    string // a command line the wrapper runs through the shell
	hasPayload bool
	assigned   []string
	chdir      bool
	rsh        []word
	rshVars    []string
	ok         bool // false: not a wrapper form (command -v), the call stays as it is
}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// optSpec lists every option a wrapper knows. An option outside it makes the
// inner command unknown, so no rule reads a guessed command.
type optSpec struct {
	valued   map[string]bool // options with a value: "-u", "--user"
	short    string          // value-less short letters
	long     map[string]bool // value-less long options
	numeric  bool            // -5 is a flag
	attached string          // letters whose value, if any, is only attached (xargs -l5)
}

func mkSpec(valued []string, short string, long ...string) optSpec {
	return optSpec{valued: set(valued...), short: short, long: set(long...), numeric: false}
}

var (
	sudoSpec = mkSpec([]string{"-u", "-g", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t", "--user", "--group", "--host",
		"--prompt", "--close-from", "--chdir", "--chroot", "--command-timeout", "--other-user", "--role", "--type"},
		"AbBEHhiKklnPSsVveNL", "--askpass", "--background", "--bell", "--preserve-env", "--login", "--remove-timestamp",
		"--reset-timestamp", "--non-interactive", "--preserve-groups", "--stdin", "--shell", "--set-home", "--edit", "--list",
		"--validate", "--version", "--help", "--no-update")
	execSpec    = mkSpec([]string{"-a"}, "cl")
	timeSpec    = mkSpec([]string{"-o", "-f", "--output", "--format"}, "plvahq", "--portability", "--verbose", "--append", "--quiet")
	stdbufSpec  = mkSpec([]string{"-i", "-o", "-e", "--input", "--output", "--error"}, "")
	timeoutSpec = mkSpec([]string{"-s", "-k", "--signal", "--kill-after"}, "v", "--preserve-status", "--foreground", "--verbose")
	watchSpec   = mkSpec([]string{"-n", "--interval"}, "dbegtxcpwqhv", "--differences", "--beep", "--errexit", "--chgexit",
		"--equexit", "--no-title", "--exec", "--color", "--no-color", "--precise", "--no-wrap", "--help", "--version", "--cumulative")
	xargsSpec = optSpec{
		valued: set("-I", "-n", "-P", "-d", "-L", "-s", "-a", "-R", "-S", "--max-args", "--max-procs", "--delimiter", "--arg-file", "--max-chars"),
		short:  "0trpxo", attached: "lei",
		long: set("--null", "--verbose", "--no-run-if-empty", "--interactive", "--exit", "--open-tty", "--show-limits",
			"--eof", "--replace", "--max-lines"),
	}
	sshpassSpec  = mkSpec([]string{"-f", "-d", "-p", "-P"}, "ehV")
	commandSpec  = mkSpec(nil, "p")
	noOptions    = mkSpec(nil, "")
	niceSpec     = optSpec{valued: set("-n", "--adjustment"), numeric: true}
	assignWordRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=`)

	shellOptValued = set("-o", "+o", "-O", "+O", "--rcfile", "--init-file")
)

func plainWrapper(sp optSpec) func([]word) wrapped {
	return func(a []word) wrapped { return wrapped{inner: optsOrUnknown(a, sp), ok: true} }
}

var wrapperTable = map[string]func([]word) wrapped{
	"sudo":    wrapSudo,
	"doas":    wrapSudo,
	"builtin": plainWrapper(noOptions),
	"nohup":   plainWrapper(noOptions),
	"exec":    plainWrapper(execSpec),
	"time":    plainWrapper(timeSpec),
	"nice":    plainWrapper(niceSpec),
	"stdbuf":  plainWrapper(stdbufSpec),
	"command": wrapCommand,
	"env":     wrapEnv,
	"timeout": wrapTimeout,
	"watch":   wrapWatch,
}

// unknownCommand stands for a command whose name cannot be read.
var unknownCommand = []word{{}}

func optsOrUnknown(args []word, sp optSpec) []word {
	rest, ok := skipOptions(args, sp)
	if !ok {
		return unknownCommand
	}
	return rest
}

func wrapSudo(args []word) wrapped {
	rest, ok := skipOptions(args, sudoSpec)
	if !ok {
		return wrapped{inner: unknownCommand, ok: true, chdir: true}
	}
	w := withAssigns(rest)
	for _, a := range args[:len(args)-len(rest)] {
		if a.lit && (strings.HasPrefix(a.val, "--chdir") || (strings.HasPrefix(a.val, "-") && !strings.HasPrefix(a.val, "--") && strings.Contains(a.val, "D"))) {
			w.chdir = true
		}
	}
	return w
}

func withAssigns(args []word) wrapped {
	w := wrapped{ok: true}
	for len(args) > 0 {
		n, ok := assignName(args[0])
		if !ok {
			break
		}
		w.assigned = append(w.assigned, n)
		w.noteRsh(n, args[0])
		args = args[1:]
	}
	w.inner = args
	return w
}

func (w *wrapped) noteRsh(name string, a word) {
	if isRshVar(name) {
		w.rsh = append(w.rsh, synthetic(a.val[len(name)+1:]))
		w.rshVars = append(w.rshVars, name)
	}
}

// isRshVar names the variables that choose the ssh program of rsync or git.
func isRshVar(name string) bool {
	return name == "RSYNC_RSH" || name == "GIT_SSH_COMMAND" || name == "GIT_SSH"
}

func assignName(w word) (string, bool) {
	if !w.lit {
		return "", false
	}
	m := assignWordRe.FindStringSubmatch(w.val)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// skipOptions drops leading option words and the value of each valued one. A
// word that is not a literal is dropped as a flag; false means an unknown option.
func skipOptions(args []word, sp optSpec) ([]word, bool) {
	for len(args) > 0 {
		a := args[0]
		if !a.lit {
			return nil, false
		}
		if a.val == "--" {
			return args[1:], true
		}
		if !strings.HasPrefix(a.val, "-") || a.val == "-" {
			return args, true
		}
		args = args[1:]
		if strings.HasPrefix(a.val, "--") {
			name, _, hasVal := strings.Cut(a.val, "=")
			switch {
			case sp.valued[name]:
				if !hasVal && len(args) > 0 {
					args = args[1:]
				}
			case sp.long[name]:
			default:
				return nil, false
			}
			continue
		}
		if sp.numeric && intRe.MatchString(a.val[1:]) {
			continue
		}
		// In a cluster a valued letter takes the rest of the word, or the next word.
		for k := 1; k < len(a.val); k++ {
			if sp.valued["-"+string(a.val[k])] {
				if k == len(a.val)-1 && len(args) > 0 {
					args = args[1:]
				}
				break
			}
			if strings.IndexByte(sp.attached, a.val[k]) >= 0 {
				break
			}
			if strings.IndexByte(sp.short, a.val[k]) < 0 {
				return nil, false
			}
		}
	}
	return args, true
}

func wrapCommand(args []word) wrapped {
	for _, a := range args {
		if !a.lit || !strings.HasPrefix(a.val, "-") || a.val == "--" {
			break
		}
		if !strings.HasPrefix(a.val, "--") && strings.ContainsAny(a.val, "vV") {
			return wrapped{}
		}
	}
	return wrapped{inner: optsOrUnknown(args, commandSpec), ok: true}
}

func wrapEnv(args []word) wrapped {
	w := wrapped{ok: true}
	endOpts := false
	for len(args) > 0 {
		a := args[0]
		if !a.lit {
			w.inner = unknownCommand
			return w
		}
		v := a.val
		if n, ok := assignName(a); ok {
			w.assigned = append(w.assigned, n)
			w.noteRsh(n, a)
			args = args[1:]
			continue
		}
		if endOpts || !strings.HasPrefix(v, "-") || v == "-" {
			break
		}
		args = args[1:]
		switch {
		case v == "--":
			endOpts = true
		case v == "--unset" || v == "--chdir" || v == "--argv0":
			w.chdir = w.chdir || v == "--chdir"
			if len(args) > 0 {
				args = args[1:]
			}
		case strings.HasPrefix(v, "--chdir="):
			w.chdir = true
		case strings.HasPrefix(v, "--unset="), strings.HasPrefix(v, "--argv0="), v == "--ignore-environment", v == "--null", v == "--debug",
			strings.HasPrefix(v, "--block-signal"), strings.HasPrefix(v, "--default-signal"), strings.HasPrefix(v, "--ignore-signal"):
		case v == "--split-string":
			if len(args) > 0 {
				w.payload, w.hasPayload = joinLit(args), true
			}
			return w
		case strings.HasPrefix(v, "--split-string="):
			w.payload, w.hasPayload = strings.TrimPrefix(v, "--split-string=")+" "+joinLit(args), true
			return w
		case !strings.HasPrefix(v, "--"):
			for k := 1; k < len(v); k++ {
				if v[k] == 'S' {
					w.payload, w.hasPayload = v[k+1:]+" "+joinLit(args), true
					return w
				}
				if strings.IndexByte("uCPLUa", v[k]) >= 0 {
					w.chdir = w.chdir || v[k] == 'C'
					if k == len(v)-1 && len(args) > 0 {
						args = args[1:]
					}
					break
				}
				if strings.IndexByte("i0v", v[k]) < 0 {
					w.inner = unknownCommand
					return w
				}
			}
		default:
			w.inner = unknownCommand
			return w
		}
	}
	w.inner = args
	return w
}

func joinLit(args []word) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a.lit {
			parts = append(parts, a.val)
		} else {
			parts = append(parts, "_")
		}
	}
	return strings.Join(parts, " ")
}

func wrapTimeout(args []word) wrapped {
	rest, ok := skipOptions(args, timeoutSpec)
	if !ok {
		return wrapped{inner: unknownCommand, ok: true}
	}
	if len(rest) == 0 {
		return wrapped{ok: true}
	}
	return wrapped{inner: rest[1:], ok: true} // rest[0] is the duration
}

func wrapWatch(args []word) wrapped {
	rest, ok := skipOptions(args, watchSpec)
	if !ok {
		return wrapped{inner: unknownCommand, ok: true}
	}
	if len(rest) == 1 && rest[0].lit {
		return wrapped{payload: rest[0].val, hasPayload: true, ok: true}
	}
	return wrapped{inner: rest, ok: true}
}

// shellPayload returns the script of sh -c, however the flags are clustered.
func shellPayload(args []word) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.lit || a.val == "--" || (!strings.HasPrefix(a.val, "-") && !strings.HasPrefix(a.val, "+")) {
			return "", false
		}
		if shellOptValued[a.val] {
			i++
			continue
		}
		if strings.HasPrefix(a.val, "-") && !strings.HasPrefix(a.val, "--") && strings.Contains(a.val, "c") {
			if i+1 < len(args) && args[i+1].lit {
				return args[i+1].val, true
			}
			return "", false
		}
	}
	return "", false
}

// stripWrappers removes the named wrappers from the front of argv. It reports
// false when a wrapper cannot be stripped or leaves no command.
func stripWrappers(argv []word, allowed []string) ([]word, []string, bool) {
	var assigned []string
	for len(argv) > 0 && argv[0].lit {
		name := argv[0].val
		fn, ok := wrapperTable[name]
		if !ok || !contains(allowed, name) {
			return argv, assigned, true
		}
		w := fn(argv[1:])
		if !w.ok || w.hasPayload {
			return nil, nil, false
		}
		assigned = append(assigned, w.assigned...)
		argv = w.inner
	}
	return argv, assigned, len(argv) > 0
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// optionTables lists the global options of a command that take a value as the
// next word; `--opt=value` and `-ovalue` are one word and need no entry.
var optionTables = map[string]map[string]bool{
	"git": set("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"),
	"docker": set("--config", "-c", "--context", "-H", "--host", "-l", "--log-level",
		"--tlscacert", "--tlscert", "--tlskey"),
	"kubectl": set("--context", "-n", "--namespace", "--kubeconfig", "-s", "--server", "--user", "--cluster",
		"--token", "--as", "--as-group", "--as-uid", "--cache-dir", "--certificate-authority",
		"--client-certificate", "--client-key", "--request-timeout", "--tls-server-name", "--profile",
		"--profile-output", "-v", "--v"),
}

func init() {
	optionTables["podman"] = optionTables["docker"]
	optionTables["nerdctl"] = optionTables["docker"]
}

// matchPhrase reports whether the call starts with the phrase, global options of
// git, docker, podman, nerdctl and kubectl skipped. It returns the index of the
// first word after the phrase and the global option words.
func matchPhrase(c effCall, phrase []string) (next int, globals []word, ok bool) {
	if len(phrase) == 0 || len(c.argv) == 0 || c.name != phrase[0] {
		return 0, nil, false
	}
	i := 1
	if valued, has := optionTables[phrase[0]]; has {
		for i < len(c.argv) && strings.HasPrefix(partialText(c.argv[i]), "-") {
			globals = append(globals, c.argv[i])
			i++
			if valued[c.argv[i-1].val] && i < len(c.argv) {
				globals = append(globals, c.argv[i])
				i++
			}
		}
	}
	if len(c.argv)-i < len(phrase)-1 {
		return 0, nil, false
	}
	for j, want := range phrase[1:] {
		if w := c.argv[i+j]; !w.lit || w.val != want {
			return 0, nil, false
		}
	}
	return i + len(phrase) - 1, globals, true
}
