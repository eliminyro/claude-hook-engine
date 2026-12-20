package stages

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("reads-credential", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &readsCredentialStage{negate: cfg.Negate, indirect: len(cfg.Args) == 1 && cfg.Args[0] == "indirect"}, nil
	})
}

// credPathRe matches the local credential stores. A private key is any .ssh/id_* name except a .pub file.
var credPathRe = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`vault-approle(-token)?\.json`, `\.vault-token`, `\.ssh/id_[^/\s'")]*`, `\.memory-token`,
	`\.config/gh/hosts`, `\.kube/config`, `\.docker/config\.json`, `\.docker/[^/]*-certs/(key|bundle)\.pem`, `\.config/gcloud`, `Library/Keychains`,
	`\.config/secretctl`, `\.cache/secretctl`, `\.ssh/[^\s'"]*[*?\[]`, `\.vault[^\s/]*[*?\[]`,
}, "|"))

// Programs that only report on a file (metadata, counts, hashes) or change its mode, owner or existence.
var credMetadata = set(
	"ls", "stat", "file", "test", "[", "[[", "wc", "du", "chmod", "chown", "chgrp", "rm", "unlink", "rmdir", "touch",
	"mkdir", "echo", "printf", "realpath", "dirname", "basename", "readlink", "sha1sum", "sha224sum", "sha256sum",
	"sha384sum", "sha512sum", "md5sum", "md5", "shasum", "cksum", "ssh-add",
)

// Programs that run code: a quoted argument or heredoc holding a credential path is code that reads it.
var credInterpreters = set(
	"python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php", "sh", "bash", "zsh", "dash", "ksh",
	"osascript", "sqlite3",
)

// Options of grep and rg that take a value, so the value cannot be read as a quiet flag.
var (
	grepShortValued = set("e", "f", "A", "B", "C", "m", "d", "D")
	rgShortValued   = set("e", "f", "g", "A", "B", "C", "m", "t", "T", "j", "M", "E", "r", "d")
	grepLongValued  = set("--regexp", "--file", "--after-context", "--before-context", "--context", "--max-count",
		"--directories", "--devices", "--include", "--exclude", "--exclude-dir", "--exclude-from", "--label", "--binary-files",
		"--glob", "--iglob", "--type", "--type-not", "--type-add", "--replace", "--threads", "--max-columns", "--max-depth",
		"--encoding", "--pre", "--pre-glob", "--sort", "--sortr", "--path-separator", "--ignore-file", "--colors",
		"--engine", "--dfa-size-limit", "--regex-size-limit", "--max-filesize", "--field-match-separator",
		"--field-context-separator", "--context-separator", "--hostname-bin", "--hyperlink-format")
	grepRunsProgram = set("--pre", "--hostname-bin", "--search-zip")
	grepQuietLong   = set("--count", "--files-with-matches", "--files-without-match", "--quiet", "--silent")
)

// readsCredentialStage continues when a call can read, copy or send a credential file's contents
// (default deny: only metadata programs may name one). With the "indirect" argument it continues
// when a credential path sits next to a call whose program or argument comes from an expansion.
type readsCredentialStage struct{ negate, indirect bool }

func (s *readsCredentialStage) Name() string             { return "reads-credential" }
func (s *readsCredentialStage) Type() pipeline.StageType { return pipeline.ClassifierType }

func (s *readsCredentialStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	hit := ""
	for _, v := range parsedShell(ctx).variants() {
		calls, payloads := callsAndPayloads(v, true)
		files := append([]*shellParse{v}, payloadParses(payloads)...)
		if s.indirect {
			hit = credIndirectHit(files)
		} else {
			cdSsh := credCdSsh(calls)
			for _, c := range calls {
				if hit = credCallHit(c, cdSsh); hit != "" {
					break
				}
			}
			if hit == "" {
				hit = credFlowCalls(calls)
			}
			for _, f := range files {
				if hit == "" {
					hit = credFileHit(f)
				}
				if hit == "" {
					hit = credPipeHit(f)
				}
			}
		}
		if hit != "" {
			break
		}
	}
	if (hit != "") == s.negate {
		return pipeline.Skip, nil
	}
	ctx.Bag["cred_read"] = hit
	return pipeline.Continue, nil
}

func payloadParses(payloads []string) []*shellParse {
	var out []*shellParse
	for _, p := range payloads {
		out = append(out, parseShell(p))
	}
	return out
}

// credFileHit finds an input redirect from a credential path, and a heredoc or here-string that
// holds a credential path and feeds an interpreter.
func credFileHit(p *shellParse) string {
	if p.err != nil || p.file == nil {
		return ""
	}
	hit := ""
	syntax.Walk(p.file, func(n syntax.Node) bool {
		st, ok := n.(*syntax.Stmt)
		if !ok || hit != "" {
			return hit == ""
		}
		interp := stmtRunsInterpreter(st)
		for _, r := range st.Redirs {
			switch r.Op {
			case syntax.RdrIn, syntax.RdrInOut:
				if r.Word != nil {
					hit = credFirst(credTexts(newWord(r.Word)))
				}
			case syntax.Hdoc, syntax.DashHdoc:
				if interp && r.Hdoc != nil {
					hit = credFirst(credTexts(newWord(r.Hdoc)))
				}
			case syntax.WordHdoc:
				if interp && r.Word != nil {
					hit = credFirst(credTexts(newWord(r.Word)))
				}
			}
			if hit != "" {
				break
			}
		}
		return hit == ""
	})
	return hit
}

func stmtRunsInterpreter(st *syntax.Stmt) bool {
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	var out []effCall
	var pay []string
	expandCall(newWords(call.Args), nil, call, false, 0, &out, &pay)
	for _, c := range out {
		if credInterpreters[c.name] {
			return true
		}
	}
	return false
}

// credCallHit returns the description of the credential a call may read, or "".
func credCallHit(c effCall, cdSsh bool) string {
	if len(c.argv) < 2 || c.name == "" {
		return ""
	}
	if c.name == "vault" {
		if _, _, ok := matchPhrase(c, []string{"vault", "login"}); ok {
			return "a Vault login (vault login)"
		}
	}
	if c.name == "security" {
		return securityHit(c.argv)
	}
	var idx []int
	label := ""
	for i, a := range c.argv[1:] {
		m, spaced := credWordMatch(a, cdSsh)
		if m == "" {
			continue
		}
		// A word with spaces is quoted prose, unless it is code handed to an interpreter.
		if spaced && !credInterpreters[c.name] {
			continue
		}
		idx = append(idx, i+1)
		if label == "" {
			label = m
		}
	}
	if len(idx) == 0 || credAllowed(c, idx) {
		return ""
	}
	return label
}

// credAllowed reports whether a call may name credential paths (the argv indexes in idx).
func credAllowed(c effCall, idx []int) bool {
	switch {
	case credMetadata[c.name]:
		return credSafeOptions(c)
	case c.name == "ssh":
		for _, i := range idx {
			t := credText(c.argv[i])
			prev := ""
			if c.argv[i-1].lit {
				prev = c.argv[i-1].val
			}
			lt := strings.ToLower(t)
			isID := prev == "-i" || strings.HasPrefix(t, "-i") || strings.HasPrefix(lt, "-oidentityfile=") ||
				(prev == "-o" && strings.HasPrefix(lt, "identityfile="))
			if !isID {
				return false
			}
		}
		return true
	case c.name == "ssh-keygen":
		return keygenFingerprintOnly(c.argv[1:])
	case c.name == "git":
		return gitSubcommandIn(c.argv[1:], "status")
	case c.name == "grep" || c.name == "egrep" || c.name == "fgrep":
		return grepQuiet(c.argv[1:], grepShortValued)
	case c.name == "rg":
		return grepQuiet(c.argv[1:], rgShortValued)
	case c.name == "mv" || c.name == "cp":
		return credOnlyDestinations(c.argv[1:], idx)
	}
	return false
}

// credSafeOptions reports whether every option of a metadata program that names a credential
// is a harmless output option. Any other option may make it read the file's content.
func credSafeOptions(c effCall) bool {
	var short string
	var long []string
	valued := "" // short option whose value is the next word, digits only
	switch {
	case c.name == "wc":
		short, long = "lwcmL", []string{"--lines", "--words", "--bytes", "--chars", "--max-line-length"}
	case c.name == "du":
		short, long, valued = "shkmacHLx", []string{"--summarize", "--human-readable", "--apparent-size", "--si"}, "d"
	case c.name == "file":
		short, long = "biLhN", []string{"--brief", "--mime", "--mime-type", "--mime-encoding", "--dereference", "--no-dereference"}
	case c.name == "md5":
		short = "qrn"
	case strings.HasSuffix(c.name, "sum") || c.name == "shasum":
		short, long = "btz", []string{"--binary", "--text", "--tag", "--zero"}
		if c.name == "shasum" {
			valued = "a"
		}
	default:
		return true
	}
	args := c.argv[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.lit {
			if strings.HasPrefix(credText(a), "-") {
				return false
			}
			continue
		}
		v := a.val
		switch {
		case v == "--" || !strings.HasPrefix(v, "-") || v == "-":
		case strings.HasPrefix(v, "--"):
			name, val, hasVal := strings.Cut(v, "=")
			if name == "--max-depth" && c.name == "du" && hasVal && isDigits(val) {
				continue
			}
			if !slices.Contains(long, v) {
				return false
			}
		default:
			cluster := v[1:]
			for j := 0; j < len(cluster); j++ {
				l := cluster[j : j+1]
				if valued != "" && l == valued {
					rest := cluster[j+1:]
					switch {
					case rest != "" && isDigits(rest):
					case rest == "" && i+1 < len(args) && args[i+1].lit && isDigits(args[i+1].val):
						i++
					default:
						return false
					}
					break
				}
				if !strings.Contains(short, l) {
					return false
				}
			}
		}
	}
	return true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func keygenFingerprintOnly(args []word) bool {
	fp := false
	for _, a := range args {
		if a.lit && strings.HasPrefix(a.val, "-") && !strings.HasPrefix(a.val, "--") {
			if strings.ContainsAny(a.val, "yeEm") {
				return false
			}
			fp = fp || strings.Contains(a.val, "l")
		}
	}
	return fp
}

func gitSubcommandIn(args []word, subs ...string) bool {
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !w.lit {
			return false
		}
		if !strings.HasPrefix(w.val, "-") {
			for _, s := range subs {
				if w.val == s {
					return true
				}
			}
			return false
		}
		if gitOptionsWithValue[w.val] {
			i++
		}
	}
	return false
}

// grepQuiet reports -c, -l, -L or -q (or the long forms) among the real options, so the output
// holds counts or names. Option values are skipped and cannot count as a flag.
func grepQuiet(args []word, valued map[string]bool) bool {
	quiet := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.lit {
			continue
		}
		switch {
		case a.val == "--":
			return quiet
		case strings.HasPrefix(a.val, "--"):
			name, _, _ := strings.Cut(a.val, "=")
			if grepRunsProgram[name] {
				return false
			}
			quiet = quiet || grepQuietLong[a.val]
			if grepLongValued[a.val] {
				i++
			}
		case strings.HasPrefix(a.val, "-") && len(a.val) > 1:
			for j := 1; j < len(a.val); j++ {
				l := a.val[j : j+1]
				if l == "z" {
					return false
				}
				if valued[l] {
					if j == len(a.val)-1 {
						i++
					}
					break
				}
				quiet = quiet || strings.Contains("clLq", l)
			}
		}
	}
	return quiet
}

// credOnlyDestinations reports whether every credential path of an mv or cp is its destination:
// the last operand, or the -t value.
func credOnlyDestinations(args []word, idx []int) bool {
	var pos []int // operand indexes into args
	target := -1
	opts := true
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case opts && a.lit && a.val == "--":
			opts = false
		case opts && a.lit && strings.HasPrefix(a.val, "--target-directory="):
			target = i
		case opts && a.lit && a.val == "--target-directory":
			if i+1 >= len(args) {
				return false
			}
			target = i + 1
			i++
		case opts && a.lit && a.val == "--suffix":
			i++
		case opts && a.lit && strings.HasPrefix(a.val, "-") && !strings.HasPrefix(a.val, "--") && len(a.val) > 1:
			// A cluster with t takes the target next; a value glued after t is not understood.
			if k := strings.IndexByte(a.val, 't'); k > 0 {
				if k != len(a.val)-1 || i+1 >= len(args) {
					return false
				}
				target = i + 1
				i++
			} else if strings.HasSuffix(a.val, "S") {
				i++
			}
		case opts && a.lit && strings.HasPrefix(a.val, "-") && len(a.val) > 1:
		default:
			pos = append(pos, i)
		}
	}
	dest := target
	if dest < 0 && len(pos) > 1 {
		dest = pos[len(pos)-1]
	}
	for _, i := range idx {
		if i-1 != dest {
			return false
		}
	}
	return true
}

// securityHit finds the keychain forms that print a secret: find-*-password -g or -w, dump-keychain -d.
func securityHit(argv []word) string {
	if len(argv) < 2 || !argv[1].lit {
		return ""
	}
	sub := argv[1].val
	letters := ""
	switch sub {
	case "find-generic-password", "find-internet-password":
		letters = "gw"
	case "dump-keychain":
		letters = "d"
	default:
		return ""
	}
	for _, a := range argv[2:] {
		if a.lit && strings.HasPrefix(a.val, "-") && !strings.HasPrefix(a.val, "--") && strings.ContainsAny(a.val[1:], letters) {
			return "a keychain secret (security " + sub + ")"
		}
	}
	return ""
}

// credIndirectHit finds a credential path outside quoted prose together with a call whose program
// or argument comes from a variable or substitution.
func credIndirectHit(files []*shellParse) string {
	path, dynamic := "", false
	found := func(w *syntax.Word, prose bool) {
		if w == nil {
			return
		}
		if m, spaced := credWordMatch(newWord(w), false); m != "" {
			if path == "" && (!prose || !spaced) {
				path = m
			}
		} else if wordIsDynamic(w) {
			dynamic = true
		}
	}
	for _, p := range files {
		if p.err != nil || p.file == nil {
			continue
		}
		syntax.Walk(p.file, func(n syntax.Node) bool {
			switch n := n.(type) {
			case *syntax.Stmt:
				// A path printed into a file can be fed to a reader later in the command.
				if call, ok := n.Cmd.(*syntax.CallExpr); ok && credWritesOutput(n.Redirs) && path == "" {
					for _, a := range call.Args[min(1, len(call.Args)):] {
						if m, spaced := credWordMatch(newWord(a), false); m != "" && !spaced {
							path, dynamic = m, true
						}
					}
				}
			case *syntax.Assign:
				if n.Value != nil && path == "" {
					path = credFirst(credTexts(newWord(n.Value)))
				}
			case *syntax.CallExpr:
				for _, a := range n.Args {
					found(a, true)
				}
			case *syntax.ForClause:
				if wi, ok := n.Loop.(*syntax.WordIter); ok {
					for _, a := range wi.Items {
						found(a, true)
					}
				}
			}
			return true
		})
	}
	if path != "" && dynamic {
		return path + " through a variable or substitution"
	}
	return ""
}

func wordIsDynamic(w *syntax.Word) bool {
	var dyn func(parts []syntax.WordPart) bool
	dyn = func(parts []syntax.WordPart) bool {
		for _, p := range parts {
			switch p := p.(type) {
			case *syntax.ParamExp, *syntax.CmdSubst, *syntax.ArithmExp, *syntax.ProcSubst:
				return true
			case *syntax.DblQuoted:
				if dyn(p.Parts) {
					return true
				}
			}
		}
		return false
	}
	return dyn(w.Parts)
}

func credWritesOutput(rs []*syntax.Redirect) bool {
	for _, r := range rs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob:
			return true
		}
	}
	return false
}

// credDirRe names the credential directories; find -exec over one reads every file in it.
var credDirRe = regexp.MustCompile(`(?i)\.ssh(/|$)|\.kube(/|$)|\.docker(/|$)|\.config/(gh|gcloud|secretctl)|\.cache/secretctl|Library/Keychains`)

var credBareKeyRe = regexp.MustCompile(`(?i)^id_(rsa|ed25519|ecdsa|dsa)[^/]*$`)

var credExecFlags = set("-exec", "-execdir", "-ok", "-okdir")

// credCdSsh reports a cd into a .ssh directory, after which a bare key name is a credential.
func credCdSsh(calls []effCall) bool {
	for _, c := range calls {
		if (c.name == "cd" || c.name == "pushd") && len(c.argv) > 1 {
			for _, t := range credTexts(c.argv[1]) {
				if credDirRe.MatchString(t) && strings.Contains(strings.ToLower(t), ".ssh") {
					return true
				}
			}
		}
	}
	return false
}

// credFlowCalls finds a credential path handed on through a program that takes its arguments from
// input (xargs, parallel, read loops, find -exec), which hides what is finally read.
func credFlowCalls(calls []effCall) string {
	label := ""
	for _, c := range calls {
		for _, a := range c.argv[min(1, len(c.argv)):] {
			if m, spaced := credWordMatch(a, false); m != "" && !spaced && label == "" {
				label = m
			}
		}
	}
	for _, c := range calls {
		switch c.name {
		case "xargs", "parallel", "read", "mapfile", "readarray":
			if label != "" {
				return label
			}
		case "find":
			exec := false
			dir := ""
			for _, a := range c.argv[1:] {
				if a.lit && credExecFlags[a.val] {
					exec = true
				}
				for _, t := range credTexts(a) {
					if credDirRe.MatchString(t) && dir == "" {
						dir = t
					}
				}
			}
			if exec && label != "" {
				return label
			}
			if exec && dir != "" {
				return dir + " (a credential directory)"
			}
		}
	}
	return ""
}

// credPipeHit finds a command that names a credential path and pipes its output into anything but
// a counter or a quiet grep.
func credPipeHit(p *shellParse) string {
	if p.err != nil || p.file == nil {
		return ""
	}
	hit := ""
	syntax.Walk(p.file, func(n syntax.Node) bool {
		b, ok := n.(*syntax.BinaryCmd)
		if !ok || hit != "" || (b.Op != syntax.Pipe && b.Op != syntax.PipeAll) {
			return hit == ""
		}
		label := ""
		syntax.Walk(b.X, func(m syntax.Node) bool {
			if call, ok := m.(*syntax.CallExpr); ok && label == "" {
				for _, a := range call.Args[min(1, len(call.Args)):] {
					if v, spaced := credWordMatch(newWord(a), false); v != "" && !spaced {
						label = v
					}
				}
			}
			return label == ""
		})
		if label != "" && !pipeSinkQuiet(b.Y) {
			hit = label
		}
		return hit == ""
	})
	return hit
}

// pipeSinkQuiet reports whether the first command of a pipe stage only counts or answers yes or no.
func pipeSinkQuiet(st *syntax.Stmt) bool {
	for st != nil {
		switch c := st.Cmd.(type) {
		case *syntax.BinaryCmd:
			st = c.X
			continue
		case *syntax.CallExpr:
			if len(c.Args) == 0 {
				return false
			}
			w := newWords(c.Args)
			switch w[0].name {
			case "wc":
				return true
			case "grep", "egrep", "fgrep":
				return grepQuiet(w[1:], grepShortValued)
			case "rg":
				return grepQuiet(w[1:], rgShortValued)
			}
		}
		return false
	}
	return false
}

// credSamples are concrete credential paths below the home directory, for matching globs.
var credSamples = [][]string{
	{".vault-token"}, {".memory-token"}, {".ssh", "id_rsa"}, {".ssh", "id_ed25519"}, {".ssh", "id_ecdsa"},
	{".ssh", "id_dsa"}, {".config", "gh", "hosts.yml"}, {".kube", "config"}, {".docker", "config.json"},
	{".docker", "x-certs", "key.pem"}, {".config", "gcloud", "credentials.db"}, {".config", "secretctl", "x"},
	{".cache", "secretctl", "x"}, {"Library", "Keychains", "login.keychain-db"},
}

// globMayMatch reports whether a shell glob can select a credential path. A leading * never
// selects a dotfile.
func globMayMatch(t string) bool {
	segs := strings.Split(t, "/")
	for i := range segs {
		rest := segs[i:]
		for _, s := range credSamples {
			if len(rest) != len(s) {
				continue
			}
			ok := true
			for j := range s {
				pat := rest[j]
				if m, _ := path.Match(pat, s[j]); !m || (strings.HasPrefix(s[j], ".") && !strings.HasPrefix(pat, ".")) {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
	}
	return false
}

// normPath collapses repeated slashes, drops . segments and resolves .. segments lexically.
func normPath(t string) string {
	segs := strings.Split(t, "/")
	out := make([]string, 0, len(segs))
	for i, s := range segs {
		switch {
		case i > 0 && s == ".", i > 0 && i < len(segs)-1 && s == "":
		case i > 0 && s == ".." && len(out) > 0 && out[len(out)-1] != ".." && out[len(out)-1] != "" && out[len(out)-1] != "~":
			out = out[:len(out)-1]
		default:
			out = append(out, s)
		}
	}
	return strings.Join(out, "/")
}

// credWordMatch names the credential a word can select: a literal path, a glob over one, or with
// cdSsh a bare private key name. spaced marks a word with whitespace, which is prose.
func credWordMatch(w word, cdSsh bool) (match string, spaced bool) {
	texts := credTexts(w)
	spaced = strings.ContainsAny(texts[0], " \t\n")
	if m := credFirst(texts); m != "" {
		return m, spaced
	}
	for _, t := range texts {
		switch {
		case w.glob && !spaced && globMayMatch(t):
			return t + " (a credential file)", spaced
		case cdSsh && !spaced && credBareKeyRe.MatchString(t) && !strings.HasSuffix(strings.ToLower(t), ".pub"):
			return t + " (a credential file)", spaced
		}
	}
	return "", spaced
}

// credText is a word's static text, quotes removed; $HOME is kept, other expansions are left out.
func credText(w word) string {
	if w.lit {
		return w.val
	}
	var b strings.Builder
	var walk func(parts []syntax.WordPart)
	walk = func(parts []syntax.WordPart) {
		for _, p := range parts {
			switch p := p.(type) {
			case *syntax.Lit:
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				walk(p.Parts)
			case *syntax.ParamExp:
				if p.Param != nil && p.Param.Value == "HOME" && p.Exp == nil && p.Slice == nil && p.Repl == nil &&
					p.Index == nil && !p.Length && !p.Excl && !p.Width {
					b.WriteString("$HOME")
				}
			}
		}
	}
	walk(w.parts)
	return b.String()
}

// credTexts is the word's text first, then its brace expansions and normalised paths.
func credTexts(w word) []string {
	t := credText(w)
	out := []string{t}
	if strings.Contains(t, "{") {
		exp, _ := expandBraces(t)
		out = append(out, exp...)
	}
	for _, e := range out {
		if n := normPath(e); n != e {
			out = append(out, n)
		}
	}
	return out
}

func credFirst(texts []string) string {
	for _, t := range texts {
		if m := credMatch(t); m != "" {
			return m
		}
	}
	return ""
}

// credMatch returns the credential path named in text, with its leading flag, @ or name= removed.
func credMatch(text string) string {
	for _, loc := range credPathRe.FindAllStringIndex(text, -1) {
		start := strings.LastIndexAny(text[:loc[0]], " \t\n'\"@=(") + 1
		end := loc[1]
		if i := strings.IndexAny(text[end:], " \t\n'\")"); i >= 0 {
			end += i
		} else {
			end = len(text)
		}
		p := strings.TrimRight(text[start:end], " \t\n'\")")
		if len(p) > 2 && p[0] == '-' && p[1] != '-' && (p[2] == '/' || p[2] == '~') {
			p = p[2:]
		}
		if strings.Contains(strings.ToLower(text[loc[0]:loc[1]]), ".ssh/id_") && strings.HasSuffix(strings.ToLower(p), ".pub") {
			continue
		}
		return p + " (a credential file)"
	}
	return ""
}
