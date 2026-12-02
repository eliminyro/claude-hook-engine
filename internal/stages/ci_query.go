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
	register("ci-query", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &ciQueryStage{negate: cfg.Negate}, nil
	})
}

// ciQueryStage continues when a parsed call reads CI status: gh, glab,
// woodpecker-cli or curl/wget against a pipeline API. Matching is per call, so
// the same words inside a quoted argument or a request body never trigger it.
type ciQueryStage struct{ negate bool }

func (s *ciQueryStage) Name() string             { return "ci-query" }
func (s *ciQueryStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *ciQueryStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	if commandQueriesCI(ctx.Command(), 0) != s.negate {
		return pipeline.Continue, nil
	}
	return pipeline.Skip, nil
}

var (
	ciGhPathRe   = regexp.MustCompile(`actions/runs(/|\?|$)|actions/workflows/[^/?]+/runs(/|\?|$)|check-runs|check-suites|commits/[^/?]+/status(es)?`)
	ciGlabPathRe = regexp.MustCompile(`(^|/)pipelines(/|\?|$)`)
	ciURLRe      = regexp.MustCompile(`/repos/[^/]+/[^/]+/.*(actions/runs(/|\?|$)|actions/workflows/[^/?]+/runs(/|\?|$)|check-runs|check-suites|commits/[^/?]+/status)` +
		`|/api/v4/projects/[^/]+/pipelines|/api/repos/([^/]+/){1,2}pipelines`)

	ciShells     = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true}
	ciWrappers   = map[string]bool{"env": true, "command": true, "nohup": true, "exec": true, "sudo": true, "nice": true, "watch": true, "stdbuf": true}
	ciWrapOpts   = map[string]bool{"-u": true, "-C": true, "-S": true, "-g": true, "-h": true, "-p": true, "-D": true, "-R": true, "-T": true, "-U": true, "-n": true}
	ciWatchOpts  = map[string]bool{"-n": true, "--interval": true}
	ciStdbufOpts = map[string]bool{"-i": true, "-o": true, "-e": true, "--input": true, "--output": true, "--error": true}
	ciShellOpts  = map[string]bool{"-o": true, "+o": true, "-O": true, "+O": true, "--rcfile": true, "--init-file": true}
	ciXargsOpts  = map[string]bool{"-I": true, "-n": true, "-P": true, "-d": true, "-L": true, "-l": true, "-E": true, "-e": true, "-s": true, "-a": true, "-R": true, "-S": true}

	ciGhOpts   = map[string]bool{"-R": true, "--repo": true, "--hostname": true}
	ciGlabOpts = map[string]bool{"-R": true, "--repo": true, "-g": true, "--group": true}
	ciWpOpts   = map[string]bool{"-s": true, "--server": true, "-t": true, "--token": true, "--log-level": true, "--log-file": true, "-c": true, "--config": true}
	ciAPIOpts  = map[string]bool{"-H": true, "--header": true,
		"-q": true, "--jq": true, "-t": true, "--template": true, "--hostname": true, "--cache": true, "-p": true, "--preview": true}
	ciFetchOpts = map[string]bool{"-H": true, "--header": true, "-d": true, "--data": true, "--data-raw": true, "--data-binary": true,
		"--data-urlencode": true, "--data-ascii": true, "-X": true, "--request": true, "--method": true, "-o": true, "--output": true, "-u": true,
		"--user": true, "-A": true, "--user-agent": true, "-U": true, "-e": true, "--referer": true, "-b": true, "--cookie": true, "-c": true,
		"--cookie-jar": true, "-w": true, "--write-out": true, "-m": true, "--max-time": true, "--connect-timeout": true, "-F": true, "--form": true,
		"--json": true, "-T": true, "--upload-file": true, "--retry": true, "--cacert": true, "--cert": true, "--key": true, "-x": true,
		"--proxy": true, "--resolve": true, "-K": true, "--config": true, "-t": true, "--tries": true, "--timeout": true, "--password": true,
		"--post-data": true, "--post-file": true, "--body-data": true, "--body-file": true}
	ciWgetOpts = map[string]bool{"-T": true, "--timeout": true, "-t": true, "--tries": true, "-O": true, "--output-document": true, "-o": true,
		"--output-file": true, "-U": true, "--user-agent": true, "--header": true, "-e": true, "-P": true, "--directory-prefix": true,
		"--user": true, "--password": true, "-w": true, "--wait": true, "--referer": true, "-i": true, "--input-file": true, "-X": true,
		"--post-data": true, "--post-file": true, "--body-data": true, "--body-file": true, "--method": true}
	ciWgetBodyOpts = map[string]bool{"--post-data": true, "--post-file": true, "--body-data": true, "--body-file": true}
	ciCurlBodyOpts = map[string]bool{"-d": true, "--json": true, "-F": true, "--form": true, "-T": true, "--upload-file": true}
	ciBodyOpts     = map[string]bool{"-d": true, "--data": true, "--data-raw": true, "--data-binary": true, "--data-urlencode": true, "--data-ascii": true,
		"-F": true, "--form": true, "--json": true, "-T": true, "--upload-file": true, "--post-data": true, "--post-file": true,
		"--body-data": true, "--body-file": true, "--input": true, "-f": true, "--raw-field": true, "--field": true}
)

// commandQueriesCI reports whether any call in src, however nested, reads CI status.
// A script that will not parse matches nothing.
func commandQueriesCI(src string, depth int) bool {
	f, err := syntax.NewParser().Parse(strings.NewReader(src), "")
	if err != nil {
		return false
	}
	found := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if c, ok := n.(*syntax.CallExpr); ok && !found {
			args := make([]string, len(c.Args))
			for i, w := range c.Args {
				if v, ok := rmLit(w); ok {
					args[i] = v
				} else {
					args[i] = unquote(src[w.Pos().Offset():w.End().Offset()])
				}
			}
			found = argsQueryCI(args, depth)
		}
		return !found
	})
	return found
}

func argsQueryCI(args []string, depth int) bool {
	if len(args) == 0 {
		return false
	}
	name := path.Base(args[0])
	rest := args[1:]
	switch {
	case name == "gh":
		return ghQueriesCI(skipOpts(rest, ciGhOpts))
	case name == "glab":
		return glabQueriesCI(skipOpts(rest, ciGlabOpts))
	case name == "woodpecker-cli":
		r := skipOpts(rest, ciWpOpts)
		return len(r) >= 2 && r[0] == "pipeline" && slices.Contains([]string{"ls", "list", "info", "ps", "logs", "last"}, r[1])
	case name == "curl" || name == "wget":
		return fetchQueriesCI(rest, name == "wget")
	case ciWrappers[name]:
		r := rest
		valued := ciWrapOpts
		switch name {
		case "watch":
			valued = ciWatchOpts
		case "stdbuf":
			valued = ciStdbufOpts
		}
		for len(r) > 0 && (strings.HasPrefix(r[0], "-") || (name == "env" && strings.Contains(r[0], "="))) {
			skip := valued[r[0]] && name != "command"
			r = r[1:]
			if skip && len(r) > 0 {
				r = r[1:]
			}
		}
		if name == "watch" && len(r) == 1 && depth < 3 {
			return commandQueriesCI(r[0], depth+1)
		}
		return argsQueryCI(r, depth)
	case name == "xargs":
		r := rest
		for len(r) > 0 && strings.HasPrefix(r[0], "-") {
			skip := ciXargsOpts[r[0]]
			r = r[1:]
			if skip && len(r) > 0 {
				r = r[1:]
			}
		}
		return argsQueryCI(r, depth)
	case ciShells[name] && depth < 3:
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if a == "--" || (!strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+")) {
				break
			}
			if ciShellOpts[a] {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "c") && i+1 < len(rest) {
				return commandQueriesCI(rest[i+1], depth+1)
			}
		}
	case name == "eval" && depth < 3:
		return commandQueriesCI(strings.Join(rest, " "), depth+1)
	}
	return false
}

// skipOpts drops leading global options, and the value of those that take one.
func skipOpts(args []string, withValue map[string]bool) []string {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		skip := withValue[args[0]]
		args = args[1:]
		if skip && len(args) > 0 {
			args = args[1:]
		}
	}
	return args
}

func ghQueriesCI(args []string) bool {
	if len(args) < 2 {
		return false
	}
	switch args[0] {
	case "run":
		return args[1] == "list" || args[1] == "view" || args[1] == "watch"
	case "pr":
		switch args[1] {
		case "checks":
			return true
		case "view":
			for i, a := range args[2:] {
				v, ok := strings.CutPrefix(a, "--json=")
				if a == "--json" && i+3 < len(args) {
					v, ok = args[i+3], true
				}
				if ok && strings.Contains(v, "statusCheckRollup") {
					return true
				}
			}
			return false
		}
	case "api":
		return apiQueriesCI(args[1:], ciGhPathRe)
	}
	return false
}

func glabQueriesCI(args []string) bool {
	if len(args) < 2 {
		return false
	}
	switch args[0] {
	case "ci":
		return slices.Contains([]string{"status", "view", "list", "trace", "get"}, args[1])
	case "api":
		return apiQueriesCI(args[1:], ciGlabPathRe)
	}
	return false
}

// apiQueriesCI checks the path argument of a gh/glab api call; any write method or request body exempts it.
func apiQueriesCI(args []string, pathRe *regexp.Regexp) bool {
	var p, method string
	fields := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(a, "=")
		switch {
		case !strings.HasPrefix(a, "-"):
			if p == "" {
				p = a
			}
		case a == "-X" || a == "--method" || (hasVal && name == "--method"):
			method = val
			if !hasVal && i+1 < len(args) {
				i++
				method = args[i]
			}
		case strings.HasPrefix(a, "-X"):
			method = a[2:]
		case ciBodyOpts[name]:
			fields = true
			if !hasVal {
				i++
			}
		case ciAPIOpts[a]:
			i++
		}
	}
	method = strings.ToUpper(method)
	if (method != "" && method != "GET" && method != "HEAD") || (method == "" && fields) {
		return false
	}
	return p != "" && pathRe.MatchString(p)
}

func fetchQueriesCI(args []string, wget bool) bool {
	opts := ciFetchOpts
	if wget {
		opts = ciWgetOpts
	}
	var urls []string
	write := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(a, "=")
		if !strings.HasPrefix(a, "-") {
			urls = append(urls, a)
			continue
		}
		takes := opts[name] && !hasVal || (name == "--url" && !hasVal)
		v := val
		if takes && i+1 < len(args) {
			i++
			v = args[i]
		}
		switch {
		case name == "--url":
			urls = append(urls, v)
		case name == "--method" || (!wget && (name == "-X" || name == "--request")):
			write = write || !slices.Contains([]string{"GET", "HEAD"}, strings.ToUpper(v))
		case wget:
			write = write || ciWgetBodyOpts[name]
		case strings.HasPrefix(a, "-X") && len(a) > 2:
			write = write || !slices.Contains([]string{"GET", "HEAD"}, strings.ToUpper(a[2:]))
		case ciCurlBodyOpts[name] || strings.HasPrefix(name, "--data") || (strings.HasPrefix(a, "-d") && !strings.HasPrefix(a, "--")):
			write = true
		}
	}
	if write {
		return false
	}
	for _, u := range urls {
		if ciURLRe.MatchString(u) {
			return true
		}
	}
	return false
}
