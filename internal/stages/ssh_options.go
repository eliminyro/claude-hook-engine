package stages

import (
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// sshTool lists a tool's short options: letters that take no value, and letters
// that take one, attached (-p22) or as the next word.
type sshTool struct{ noVal, val string }

var sshTools = map[string]sshTool{
	"ssh":   {"46AaCfGgKkMNnqsTtVvXxYy", "BbcDEeFIiJLlmOoPpQRSWw"},
	"scp":   {"346ABCOpqRrsTv", "cDFiJloPSX"},
	"sftp":  {"46AaCfNpqrv", "BbcDFiJloPRSsX"},
	"rsync": {"0468vqcarRbulLkKHpEAXogDtNOJSnWxyPzhiImsFCV", "efBTM@"},
}

// rsyncValuedLong are the rsync long options that take a value; any other long
// option is a flag.
var rsyncValuedLong = set("--rsh", "--rsync-path", "--filter", "--exclude", "--exclude-from", "--include",
	"--include-from", "--files-from", "--block-size", "--temp-dir", "--partial-dir", "--backup-dir", "--suffix",
	"--compare-dest", "--copy-dest", "--link-dest", "--bwlimit", "--max-size", "--min-size", "--timeout",
	"--contimeout", "--port", "--address", "--sockopts", "--out-format", "--log-file", "--log-file-format",
	"--info", "--debug", "--chmod", "--chown", "--usermap", "--groupmap", "--max-delete", "--modify-window",
	"--checksum-choice", "--compress-choice", "--compress-level", "--skip-compress", "--protocol", "--iconv",
	"--read-batch", "--write-batch", "--only-write-batch", "--password-file", "--stop-after", "--stop-at",
	"--outbuf", "--early-input", "--remote-option", "--max-alloc", "--copy-as", "--filter-from")

type sshOpt struct {
	flag  string // "-p", "--progress"
	value string
	has   bool
	dyn   bool // the value is not static
}

// sshCall is one ssh, scp, sftp or rsync call split into options and operands.
type sshCall struct {
	tool      string
	opts      []sshOpt
	unknown   bool // an option the tables do not know
	dynamic   bool // an option word or value that is not static
	execRsh   bool // an rsync remote shell that is not a plain ssh call
	dest      word // ssh destination
	hasDest   bool
	operands  []word // scp, sftp and rsync operands
	remoteCmd []word // ssh remote command words, not inspected
	nested    []*sshCall
	globArg   bool // an unquoted glob that can expand to an option
	tooMany   bool // an option, destination or operand that expands to too many words
}

const maxBraceWords = 256

// braceCount estimates how many words a brace expansion yields. Every count
// saturates at maxBraceWords+1, so nothing overflows.
func braceCount(parts []syntax.WordPart) int {
	const sat = maxBraceWords + 1
	n := 1
	for _, p := range parts {
		be, ok := p.(*syntax.BraceExp)
		if !ok {
			continue
		}
		c := 0
		if be.Sequence {
			c = seqCount(be)
		} else {
			for _, e := range be.Elems {
				c = min(c+braceCount(e.Parts), sat)
			}
		}
		n = min(n*min(max(c, 1), sat), sat)
	}
	return n
}

func seqCount(be *syntax.BraceExp) int {
	const sat = maxBraceWords + 1
	const lim = 100000
	if len(be.Elems) < 2 {
		return sat
	}
	v0, v1 := newWord(be.Elems[0]).val, newWord(be.Elems[1]).val
	from, e1 := strconv.ParseInt(v0, 10, 64)
	to, e2 := strconv.ParseInt(v1, 10, 64)
	if e1 != nil || e2 != nil { // mvdan counts the first byte of each end
		if v0 == "" || v1 == "" {
			return sat
		}
		from, to = int64(v0[0]), int64(v1[0])
	}
	if from > lim || from < -lim || to > lim || to < -lim {
		return sat
	}
	step := int64(1)
	if len(be.Elems) > 2 {
		st, err := strconv.ParseInt(newWord(be.Elems[2]).val, 10, 64)
		if err != nil || st > lim || st < -lim || (from < to && st < 0) || (from > to && st > 0) {
			return sat // mvdan loops or miscounts on these; deny instead of expanding
		}
		if st != 0 {
			step = max(st, -st)
		}
	}
	diff := max(from-to, to-from)
	return int(min(diff/step+1, sat))
}

const (
	maxBraceWordLen = 4096
	maxOpenBraces   = 64
)

// bigBraceWord reports a word with braces whose text is long or has many
// opening braces; SplitBraces is quadratic on those.
func bigBraceWord(w word) bool {
	open := 0
	for _, p := range w.parts {
		if l, ok := p.(*syntax.Lit); ok {
			open += strings.Count(l.Value, "{")
		}
	}
	if open == 0 || len(w.parts) == 0 {
		return false
	}
	span := w.parts[len(w.parts)-1].End().Offset() - w.parts[0].Pos().Offset()
	return open > maxOpenBraces || span > maxBraceWordLen
}

// braceExpand returns the words bash would pass after brace expansion. A word
// that would expand to more than maxBraceWords stays as written, marked many.
func braceExpand(ws []word) []word {
	out := make([]word, 0, len(ws))
	for _, w := range ws {
		if bigBraceWord(w) {
			w.many = true
			out = append(out, w)
			continue
		}
		nw := &syntax.Word{Parts: slices.Clone(w.parts)}
		if w.parts == nil || !syntax.SplitBraces(nw) {
			out = append(out, w)
			continue
		}
		if len(out)+braceCount(nw.Parts) > maxBraceWords {
			w.many = true
			out = append(out, w)
			continue
		}
		for _, e := range expand.Braces(nw) {
			out = append(out, newWord(e))
		}
	}
	return out
}

// globPrefix returns the literal text before the first unquoted * ? or [ of
// the word, and whether there is one.
func globPrefix(w word) (string, bool) {
	var pre strings.Builder
	for _, p := range w.parts {
		switch p := p.(type) {
		case *syntax.Lit:
			v := p.Value
			for i := 0; i < len(v); i++ {
				switch {
				case v[i] == '\\' && i+1 < len(v):
					i++
					pre.WriteByte(v[i])
				case strings.IndexByte("*?[", v[i]) >= 0:
					return pre.String(), true
				default:
					pre.WriteByte(v[i])
				}
			}
		case *syntax.SglQuoted:
			pre.WriteString(p.Value)
		case *syntax.DblQuoted:
			if v, ok := rmLitParts(p.Parts); ok {
				pre.WriteString(v)
			} else {
				pre.WriteString("x")
			}
		}
	}
	return "", false
}

// globLead reports an unquoted glob whose literal text before it is empty or
// starts with a dash, so the word can expand to an option.
func globLead(w word) bool {
	pre, ok := globPrefix(w)
	return ok && (pre == "" || pre[0] == '-')
}

// optionGlob reports a glob in an option word that can change the option. An
// rsync long option's glob after = only changes its value.
func optionGlob(w word, rsync bool) bool {
	pre, ok := globPrefix(w)
	return ok && (!rsync || !strings.HasPrefix(pre, "--") || !strings.Contains(pre, "="))
}

func hasGlob(w word) bool { _, ok := globPrefix(w); return ok }

func (sc *sshCall) markGlob() { sc.globArg, sc.unknown = true, true }

func (sc *sshCall) use(w word) {
	if w.many {
		sc.tooMany, sc.unknown = true, true
	}
}

func dynOption(w word) bool {
	if w.lit || len(w.parts) == 0 {
		return false
	}
	l, ok := w.parts[0].(*syntax.Lit)
	return ok && strings.HasPrefix(l.Value, "-")
}

func parseSSHCall(c effCall) *sshCall {
	sc := &sshCall{tool: c.name}
	t := sshTools[c.name]
	args := braceExpand(c.argv[1:])
	for _, a := range args {
		sc.use(a)
	}
	if c.name == "rsync" {
		for _, r := range c.rsh {
			sc.addOpt(sshOpt{flag: "-e", value: r.val, has: true, dyn: !r.lit})
		}
	}
	endOpts := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if dynOption(a) {
			sc.dynamic, sc.unknown = true, true
			continue
		}
		isOpt := !endOpts && a.lit && strings.HasPrefix(a.val, "-") && a.val != "-"
		if !isOpt {
			if c.name == "ssh" {
				if !sc.hasDest {
					if globLead(a) {
						sc.markGlob()
					}
					sc.dest, sc.hasDest = a, true
					continue
				}
				if globLead(a) {
					sc.markGlob()
				}
				sc.remoteCmd = args[i:]
				return sc
			}
			if globLead(a) {
				sc.markGlob()
			}
			sc.operands = append(sc.operands, a)
			continue
		}
		if optionGlob(a, c.name == "rsync") {
			sc.markGlob()
			continue
		}
		v := a.val
		if v == "--" {
			endOpts = true
			continue
		}
		if strings.HasPrefix(v, "--") {
			if c.name != "rsync" {
				sc.unknown = true
				continue
			}
			name, val, hasVal := strings.Cut(v, "=")
			o := sshOpt{flag: name, value: val, has: hasVal}
			if !hasVal && rsyncValuedLong[name] {
				i++
				o.has = true
				if i >= len(args) {
					sc.unknown = true
				} else if globLead(args[i]) {
					sc.markGlob()
				} else if args[i].lit {
					o.value = args[i].val
				} else {
					o.dyn = true
				}
			}
			sc.addOpt(o)
			continue
		}
		for j := 1; j < len(v); j++ {
			ch := v[j]
			if strings.IndexByte(t.noVal, ch) >= 0 {
				sc.addOpt(sshOpt{flag: "-" + string(ch)})
				continue
			}
			if strings.IndexByte(t.val, ch) < 0 {
				sc.unknown = true
				break
			}
			o := sshOpt{flag: "-" + string(ch), value: v[j+1:], has: true}
			if o.value == "" {
				i++
				switch {
				case i >= len(args):
					sc.unknown = true
				case globLead(args[i]) || (ch == 'o' && hasGlob(args[i])):
					sc.markGlob()
				case args[i].lit:
					o.value = args[i].val
				default:
					o.dyn = true
				}
			}
			sc.addOpt(o)
			break
		}
	}
	return sc
}

// parseGitSSH reads the ssh program a git call is given: GIT_SSH_COMMAND, GIT_SSH
// and -c core.sshCommand=... Each value is parsed like an rsync remote shell.
func parseGitSSH(c effCall) *sshCall {
	sc := &sshCall{tool: "git"}
	for _, r := range c.rsh {
		sc.addOpt(sshOpt{flag: "-e", value: r.val, has: true, dyn: !r.lit})
	}
	args := braceExpand(c.argv[1:])
	for _, a := range args {
		sc.use(a)
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !a.lit || !strings.HasPrefix(a.val, "-c") {
			continue
		}
		v := a.val[2:]
		if v == "" {
			if i+1 >= len(args) {
				break
			}
			i++
			if !args[i].lit {
				continue
			}
			v = args[i].val
		}
		if key, val, _ := strings.Cut(v, "="); strings.EqualFold(key, "core.sshcommand") {
			sc.addOpt(sshOpt{flag: "-e", value: val, has: true})
		}
	}
	return sc
}

// addOpt records an option and parses an rsync remote shell as an ssh call.
func (sc *sshCall) addOpt(o sshOpt) {
	sc.opts = append(sc.opts, o)
	if (sc.tool != "rsync" && sc.tool != "git") || (o.flag != "-e" && o.flag != "--rsh") {
		return
	}
	if o.dyn {
		sc.dynamic = true
		return
	}
	p := parseShell(o.value)
	if p.err != nil || !plainSSHCall(p) {
		sc.execRsh = true
		return
	}
	for _, c := range effectiveCalls(p, true) {
		if c.name == "ssh" {
			sc.nested = append(sc.nested, parseSSHCall(c))
		}
	}
}

// plainSSHCall reports one simple call whose command word is exactly ssh.
func plainSSHCall(p *shellParse) bool {
	if p.file == nil || len(p.file.Stmts) != 1 {
		return false
	}
	st := p.file.Stmts[0]
	c, ok := simpleCall(st)
	return ok && len(st.Redirs) == 0 && len(c.Assigns) == 0 && newWord(c.Args[0]).val == "ssh"
}

type hostRef struct {
	user, host string
}

var urlSchemes = []string{"ssh://", "scp://", "sftp://", "rsync://"}

// authorityHost splits [user@]host[:port] or [user@][v6][:port].
func authorityHost(auth string, stripPort bool) hostRef {
	var r hostRef
	if i := strings.LastIndexByte(auth, '@'); i >= 0 {
		r.user, auth = auth[:i], auth[i+1:]
	}
	switch {
	case strings.HasPrefix(auth, "["):
		if j := strings.IndexByte(auth, ']'); j > 0 {
			auth = auth[1:j]
		}
	case stripPort && strings.Count(auth, ":") == 1:
		auth = auth[:strings.IndexByte(auth, ':')]
	}
	r.host = auth
	return r
}

func urlHost(v string) (hostRef, bool) {
	for _, s := range urlSchemes {
		if rest, ok := strings.CutPrefix(v, s); ok {
			auth, _, _ := strings.Cut(rest, "/")
			return authorityHost(auth, true), true
		}
	}
	return hostRef{}, false
}

// remoteOperand reports host:path forms: a colon before the first slash.
func remoteOperand(v string) (hostRef, bool) {
	if r, ok := urlHost(v); ok {
		return r, true
	}
	colon := strings.IndexByte(v, ':')
	slash := strings.IndexByte(v, '/')
	if colon < 0 || (slash >= 0 && slash < colon) {
		return hostRef{}, false
	}
	if open := strings.IndexByte(v, '['); open >= 0 && open < colon {
		if end := strings.IndexByte(v, ']'); end > open {
			r := hostRef{host: v[open+1 : end]}
			r.user = strings.TrimSuffix(v[:open], "@")
			return r, true
		}
	}
	return authorityHost(v[:colon], false), true
}

func destHost(v string) hostRef {
	if r, ok := urlHost(v); ok {
		return r
	}
	r := authorityHost(v, false)
	return r
}

// hostRefs are the hosts the call talks to. unknown is set when one cannot be read.
func (sc *sshCall) hostRefs() (refs []hostRef, unknown bool) {
	if sc.tool == "ssh" {
		if !sc.hasDest {
			return nil, false
		}
		if !sc.dest.ok {
			return nil, true
		}
		r := destHost(sc.dest.val)
		for _, o := range sc.opts {
			if o.flag == "-l" && o.has && r.user == "" {
				r.user = o.value
			}
		}
		return []hostRef{r}, false
	}
	for i, w := range sc.operands {
		if !w.lit {
			unknown = true
			continue
		}
		if r, ok := remoteOperand(w.val); ok {
			refs = append(refs, r)
		} else if sc.tool == "sftp" && i == 0 {
			// sftp takes a bare host as its first operand
			refs = append(refs, destHost(w.val))
		}
	}
	return refs, unknown
}

var (
	numericHostRe = regexp.MustCompile(`^(0[xX][0-9a-fA-F]+|[0-9]+)(\.(0[xX][0-9a-fA-F]+|[0-9]+))*$`)
)

func loopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.SplitN(host, "%", 2)[0], ".")
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		return a.IsLoopback() || a.IsUnspecified()
	}
	return numericHostRe.MatchString(h)
}

func selfHost(host string, patterns []string, loopback bool) bool {
	h := strings.ToLower(host)
	for _, p := range patterns {
		if ok, _ := path.Match(strings.ToLower(p), h); ok {
			return true
		}
	}
	return loopback && loopbackHost(host)
}

// splitOption splits the value of -o into a lower-case key and its value, the
// way OpenSSH does: blanks, newlines and = separate them, quotes in the key are
// dropped. ok is false when the key stays ambiguous.
func splitOption(value string) (key, val string, ok bool) {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "="))
	i := strings.IndexAny(v, "= \t\r\n")
	if i < 0 {
		i = len(v)
	}
	key = strings.NewReplacer(`"`, "", `'`, "").Replace(v[:i])
	if i < len(v) {
		val = strings.TrimSpace(strings.TrimLeft(v[i:], "= \t\r\n"))
	}
	return strings.ToLower(key), val, key != "" && !strings.ContainsAny(key, `\`+"`$")
}
