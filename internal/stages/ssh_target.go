package stages

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
	"mvdan.cc/sh/v3/syntax"
)

func init() {
	register("ssh-target", func(cfg config.StageConfig) (pipeline.Stage, error) {
		var w sshTargetWith
		if err := decodeWith(cfg, &w); err != nil {
			return nil, err
		}
		if err := checkScope("ssh-target", w.Scope); err != nil {
			return nil, err
		}
		if len(w.Match) == 0 {
			return nil, fmt.Errorf("ssh-target: match is required")
		}
		s := &sshTargetStage{with: w, negate: cfg.Negate, env: newZoneEnv(), main: w.Scope == "main"}
		for _, m := range w.Match {
			switch m {
			case "self-host", "redirect-option", "exec-option", "config-file", "dynamic-option", "glob-option", "brace-overflow":
			case "allowed":
				s.main = true
			default:
				return nil, fmt.Errorf("ssh-target: unknown fact %q", m)
			}
		}
		s.redirect = lowerSet(w.RedirectKeys)
		s.exec = lowerSet(w.ExecKeys)
		s.execAllow = map[string][]*regexp.Regexp{}
		for key, pats := range w.ExecAllow {
			k := strings.ToLower(key)
			if !s.exec[k] || len(pats) == 0 {
				return nil, fmt.Errorf("ssh-target: exec_allow key %q must be in exec_keys with patterns", key)
			}
			for _, p := range pats {
				re, err := regexp.Compile(p)
				if err != nil {
					return nil, fmt.Errorf("ssh-target: exec_allow %q: %w", key, err)
				}
				s.execAllow[k] = append(s.execAllow[k], re)
			}
		}
		if contains(w.Match, "allowed") {
			if err := s.compileAllow(); err != nil {
				return nil, err
			}
		}
		return s, nil
	})
}

func lowerSet(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, x := range list {
		m[strings.ToLower(x)] = true
	}
	return m
}

type toolPolicy struct {
	Flags      string            `json:"flags"`
	ValueFlags map[string]string `json:"value_flags"`
	Long       []string          `json:"long"`
	PushLong   []string          `json:"push_long"`
}

type sshTargetWith struct {
	Scope        string              `json:"scope"`
	Match        []string            `json:"match"`
	SelfHosts    []string            `json:"self_hosts"`
	Loopback     bool                `json:"loopback"`
	RedirectKeys []string            `json:"redirect_keys"`
	ExecKeys     []string            `json:"exec_keys"`
	ExecAllow    map[string][]string `json:"exec_allow"`

	Hosts       []string       `json:"hosts"`
	UserPattern string         `json:"user_pattern"`
	SSH         toolPolicy     `json:"ssh"`
	SCP         toolPolicy     `json:"scp"`
	Rsync       toolPolicy     `json:"rsync"`
	Options     map[string]any `json:"options"`
	Push        bool           `json:"push"`
	PullZones   []string       `json:"pull_zones"`
}

// sshTargetStage parses ssh, scp, sftp and rsync calls and continues when one
// has a selected fact.
type sshTargetStage struct {
	with      sshTargetWith
	negate    bool
	main      bool
	env       zoneEnv
	redirect  map[string]bool
	exec      map[string]bool
	execAllow map[string][]*regexp.Regexp
	userRe    *regexp.Regexp
	options   map[string]func(string) bool
}

func (s *sshTargetStage) Name() string             { return "ssh-target" }
func (s *sshTargetStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *sshTargetStage) needsSingleCall() bool    { return s.main }

func (s *sshTargetStage) compileAllow() error {
	re, err := regexp.Compile(s.with.UserPattern)
	if err != nil || s.with.UserPattern == "" {
		return fmt.Errorf("ssh-target: user_pattern must be a regex")
	}
	s.userRe = re
	s.options = make(map[string]func(string) bool, len(s.with.Options))
	for key, spec := range s.with.Options {
		switch t := spec.(type) {
		case string:
			v, ok := validators[t]
			if !ok {
				return fmt.Errorf("ssh-target: option %q: unknown validator %q", key, t)
			}
			s.options[strings.ToLower(key)] = v
		case []any:
			var allowed []string
			for _, a := range t {
				str, ok := a.(string)
				if !ok {
					return fmt.Errorf("ssh-target: option %q: values must be strings", key)
				}
				allowed = append(allowed, str)
			}
			s.options[strings.ToLower(key)] = func(v string) bool {
				for _, a := range allowed {
					if strings.EqualFold(a, v) {
						return true
					}
				}
				return false
			}
		default:
			return fmt.Errorf("ssh-target: option %q must be a validator name or a list", key)
		}
	}
	return nil
}

func (s *sshTargetStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	p := parsedShell(ctx)
	if p.err != nil {
		return pipeline.Skip, nil
	}
	var calls []effCall
	var mc *mainCall
	if s.main {
		if mc = mainOf(ctx, p); mc == nil {
			return pipeline.Skip, nil
		}
		calls = []effCall{mc.call}
	} else {
		for _, v := range p.variants() {
			calls = append(calls, effectiveCalls(v, true)...)
		}
	}
	taint := false
	for _, v := range p.variants() {
		taint = taint || !lone(v)
	}
	matched := false
	for _, c := range calls {
		var sc *sshCall
		switch _, isSSH := sshTools[c.name]; {
		case isSSH:
			sc = parseSSHCall(c)
			// A variable set elsewhere (export, declare, earlier statement) can change every rsync.
			sc.execRsh = sc.execRsh || (sc.tool == "rsync" && unreadVar(p.src, c, "RSYNC_RSH"))
		case c.name == "git":
			sc = parseGitSSH(c)
			sc.execRsh = sc.execRsh || unreadVar(p.src, c, "GIT_SSH") || unreadVar(p.src, c, "GIT_SSH_COMMAND")
		default:
			continue
		}
		if s.matches(s.facts(sc, taint), sc, mc, c) {
			matched = true
			break
		}
	}
	if matched != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

// unreadVar reports that the command text names a variable more often than
// the call's own parsed assignments account for.
func unreadVar(src string, c effCall, name string) bool {
	n := strings.Count(src, name)
	if name == "GIT_SSH" {
		n -= strings.Count(src, "GIT_SSH_COMMAND")
	}
	read := 0
	for _, v := range c.rshVars {
		if v == name {
			read++
		}
	}
	return n > read
}

type sshFacts struct{ self, redirect, exec, config, dynamic, glob, many bool }

func (s *sshTargetStage) facts(sc *sshCall, taint bool) sshFacts {
	var f sshFacts
	refs, unknown := sc.hostRefs()
	f.self = unknown // a host that cannot be read may be this machine
	for _, r := range refs {
		if selfHost(r.host, s.with.SelfHosts, s.with.Loopback) {
			f.self = true
		}
	}
	f.dynamic = sc.dynamic
	f.exec = sc.execRsh
	f.glob, f.many = sc.globArg, sc.tooMany
	if sc.tool != "rsync" {
		for _, o := range sc.opts {
			switch o.flag {
			case "-I": // loads a PKCS#11 library
				f.exec = true
			case "-J":
				f.redirect = true
			case "-F":
				f.config = true
			case "-S":
				f.exec = f.exec || sc.tool != "ssh"
			case "-D":
				f.exec = f.exec || sc.tool == "sftp" || sc.tool == "scp"
			case "-o":
				if o.dyn {
					f.dynamic = true
					continue
				}
				key, _, ok := splitOption(o.value)
				f.redirect = f.redirect || s.redirect[key]
				f.exec = f.exec || !ok || (s.exec[key] && (taint || !s.execExempt(sc, key)))
			}
		}
	}
	for _, n := range sc.nested {
		nf := s.facts(n, taint)
		f.self, f.redirect, f.exec = f.self || nf.self, f.redirect || nf.redirect, f.exec || nf.exec
		f.config, f.dynamic, f.glob, f.many = f.config || nf.config, f.dynamic || nf.dynamic, f.glob || nf.glob, f.many || nf.many
	}
	return f
}

var exemptTools = set("ssh", "scp", "sftp", "rsync", "git")

// lone reports that the command is exactly one plain ssh, scp, sftp, rsync or
// git call: no wrapper, assignment, redirection, control flow or substitution.
// exec_allow applies only then, so no environment or other command can change
// what an allowed ProxyCommand runs.
func lone(p *shellParse) bool {
	if p.err != nil || p.file == nil || len(p.file.Stmts) != 1 {
		return false
	}
	st := p.file.Stmts[0]
	c, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || st.Background || st.Coprocess || st.Negated || len(st.Redirs) > 0 || len(c.Assigns) > 0 || len(c.Args) == 0 {
		return false
	}
	if parts := c.Args[0].Parts; len(parts) != 1 {
		return false
	} else if l, ok := parts[0].(*syntax.Lit); !ok || !exemptTools[l.Value] {
		return false
	}
	plain := true
	syntax.Walk(st, func(n syntax.Node) bool {
		switch n.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			plain = false
		}
		return plain
	})
	return plain
}

// execExempt holds when every -o occurrence of key on this invocation has a
// single-line value matching one of the key's exec_allow patterns.
func (s *sshTargetStage) execExempt(sc *sshCall, key string) bool {
	pats := s.execAllow[key]
	if len(pats) == 0 {
		return false
	}
	for _, o := range sc.opts {
		if o.flag != "-o" {
			continue
		}
		if o.dyn {
			return false // an unreadable -o may be another value of key
		}
		k, val, ok := splitOption(o.value)
		if k != key {
			continue
		}
		if !ok || !matchAny(pats, strictValue(o.value, val)) {
			return false
		}
	}
	return true
}

// strictValue returns val, or "" when it starts with a second = or a blank
// after the key separator, or holds a line break; "" matches no pattern.
func strictValue(raw, val string) string {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "="))
	i := strings.IndexAny(v, "= \t\r\n")
	if i < 0 || strings.ContainsAny(val, "\r\n") {
		return ""
	}
	rest := strings.TrimPrefix(strings.TrimLeft(v[i:], " \t"), "=")
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" || rest[0] == '=' {
		return ""
	}
	return rest
}

func matchAny(res []*regexp.Regexp, v string) bool {
	for _, re := range res {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

func (s *sshTargetStage) matches(f sshFacts, sc *sshCall, mc *mainCall, c effCall) bool {
	for _, m := range s.with.Match {
		switch m {
		case "self-host":
			if f.self {
				return true
			}
		case "redirect-option":
			if f.redirect {
				return true
			}
		case "exec-option":
			if f.exec {
				return true
			}
		case "config-file":
			if f.config {
				return true
			}
		case "dynamic-option":
			if f.dynamic {
				return true
			}
		case "brace-overflow":
			if f.many {
				return true
			}
		case "glob-option":
			if f.glob {
				return true
			}
		case "allowed":
			if s.allowed(sc, mc, c) {
				return true
			}
		}
	}
	return false
}

func (s *sshTargetStage) policy(tool string) (toolPolicy, bool) {
	switch tool {
	case "ssh":
		return s.with.SSH, true
	case "scp":
		return s.with.SCP, true
	case "rsync":
		return s.with.Rsync, true
	}
	return toolPolicy{}, false // sftp is never allowed
}

func (s *sshTargetStage) validValue(kind, v string) bool {
	if kind == "user" {
		return s.userRe.MatchString(v)
	}
	check, ok := validators[kind]
	return ok && check(v)
}

// allowed holds when the call is one ssh, scp or rsync to listed hosts with
// only listed options, and a pull lands inside the pull zones.
func (s *sshTargetStage) allowed(sc *sshCall, mc *mainCall, c effCall) bool {
	pol, ok := s.policy(sc.tool)
	if !ok || sc.unknown || sc.dynamic || len(sc.nested) > 0 {
		return false
	}
	pushLong := false
	for _, o := range sc.opts {
		if o.dyn {
			return false
		}
		switch {
		case strings.HasPrefix(o.flag, "--"):
			switch {
			case contains(pol.Long, o.flag) && !o.has:
			case contains(pol.PushLong, o.flag) && !o.has:
				pushLong = true
			default:
				return false
			}
		case o.flag == "-o" && sc.tool != "rsync":
			key, val, valid := splitOption(o.value)
			check, ok := s.options[key]
			if !valid || !ok || !check(val) {
				return false
			}
		case !o.has && strings.Contains(pol.Flags, o.flag[1:]):
		default:
			kind, ok := pol.ValueFlags[o.flag]
			if !ok || !o.has || !s.validValue(kind, o.value) {
				return false
			}
		}
	}
	refs, unknown := sc.hostRefs()
	if unknown {
		return false
	}
	for _, r := range refs {
		if !contains(s.with.Hosts, r.host) || (r.user != "" && !s.userRe.MatchString(r.user)) {
			return false
		}
	}
	if sc.tool == "ssh" {
		if !sc.hasDest {
			return false
		}
		if len(sc.remoteCmd) > 0 && (!sc.remoteCmd[0].ok || sc.remoteCmd[0].glob) {
			return false
		}
		return true
	}
	return s.transferAllowed(sc, mc, c, pushLong)
}

func (s *sshTargetStage) transferAllowed(sc *sshCall, mc *mainCall, c effCall, pushLong bool) bool {
	n := len(sc.operands)
	if n < 2 {
		return false
	}
	remote := make([]bool, n)
	others := 0
	for i, w := range sc.operands {
		if !w.ok {
			return false
		}
		_, remote[i] = remoteOperand(w.val)
		if remote[i] && i < n-1 {
			others++
		}
	}
	switch {
	case remote[n-1] && others == 0:
		return s.with.Push
	case !remote[n-1] && others == n-1:
		if pushLong {
			return false
		}
		dest := sc.operands[n-1]
		if dest.glob {
			return false
		}
		return s.env.inside(s.env.roots(s.with.PullZones), dest, mc.cwd, c.assigned)
	}
	return false
}
