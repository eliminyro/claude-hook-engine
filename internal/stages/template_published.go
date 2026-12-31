package stages

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/eliminyro/claude-hook-engine/internal/config"
	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

func init() {
	register("template-published", func(cfg config.StageConfig) (pipeline.Stage, error) {
		return &templatePublishedStage{}, nil
	})
}

var (
	historyCmds = []string{"commit", "tag", "notes", "merge", "stash", "revert", "cherry-pick", "am", "commit-tree", "subtree"}
	// forgeCredentialCmds store or use a secret and publish nothing.
	forgeCredentialCmds = map[string]bool{
		"gh secret set": true, "gh variable set": true, "gh auth login": true,
		"glab variable set": true, "glab variable create": true, "glab variable new": true,
		"glab variable update": true, "glab auth login": true, "glab config set token": true,
		"gh repo clone": true, "glab repo clone": true, "glab ci run-trig": true,
	}
	glabAliases    = map[string]string{"var": "variable", "project": "repo"}
	forgeTokenVars = set("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
		"GITLAB_TOKEN", "GITLAB_ACCESS_TOKEN", "OAUTH_TOKEN")
	forgeValueFlags = set("-R", "--repo", "--hostname", "-g", "--group")
	// headerWordRe matches the header flag of gh and glab api, alone or with its value attached.
	headerWordRe  = regexp.MustCompile(`^["']?(?:--header=|-i*H)`)
	headerAloneRe = regexp.MustCompile(`^(?:--header|-i*H)$`)
)

// templatePublishedStage continues when a gh, glab or git call would publish a
// filled template: in a PR, issue, release, gist or history text.
type templatePublishedStage struct{}

func (s *templatePublishedStage) Name() string             { return "template-published" }
func (s *templatePublishedStage) Type() pipeline.StageType { return pipeline.ClassifierType }
func (s *templatePublishedStage) Run(ctx *pipeline.PipelineContext) (pipeline.StageResult, error) {
	for _, v := range parsedShell(ctx).variants() {
		if publishesTemplate(v, 0) {
			return pipeline.Continue, nil
		}
	}
	return pipeline.Skip, nil
}

func publishesTemplate(p *shellParse, depth int) bool {
	if p.err != nil || p.file == nil {
		// Unreadable: any mention of a publishing command counts.
		f := strings.Fields(p.src)
		has := func(w string) bool { return slices.Contains(f, w) }
		return HasTemplate(p.src) && (has("gh") || has("glab") || has("git") && slices.ContainsFunc(historyCmds, has))
	}
	found := false
	var groups []syntax.Node // compounds whose redirect holds a template
	syntax.Walk(p.file, func(n syntax.Node) bool {
		st, ok := n.(*syntax.Stmt)
		if !ok || st.Cmd == nil {
			return !found
		}
		fed := slices.ContainsFunc(st.Redirs, func(r *syntax.Redirect) bool {
			return r.Word != nil && HasTemplate(p.text(r.Word, r.Word)) || r.Hdoc != nil && HasTemplate(p.text(r.Hdoc, r.Hdoc))
		})
		call, ok := st.Cmd.(*syntax.CallExpr)
		if !ok {
			if fed {
				groups = append(groups, st.Cmd)
			}
			return !found
		}
		fed = fed || slices.ContainsFunc(groups, func(g syntax.Node) bool {
			return g.Pos().Offset() <= call.Pos().Offset() && call.End().Offset() <= g.End().Offset()
		})
		found = found || p.argvPublishes(newWords(call.Args), assignNames(call.Assigns), call, stdinText(st, ""), fed, depth)
		return !found
	})
	return found
}

func (p *shellParse) text(from, to syntax.Node) string {
	return p.src[from.Pos().Offset():to.End().Offset()]
}

// argvPublishes judges the calls argv runs, and the scripts they hand to a shell.
func (p *shellParse) argvPublishes(argv []word, assigned []string, node *syntax.CallExpr, stdin string, fed bool, depth int) bool {
	var calls []effCall
	var payloads []string
	expandCall(argv, assigned, node, stdin, true, depth, &calls, &payloads)
	// Calls read out of a script have other nodes; the script is judged as its own source.
	return slices.ContainsFunc(calls, func(c effCall) bool { return c.node == node && p.callPublishes(c, fed, depth) }) ||
		depth < maxNest && slices.ContainsFunc(payloads, func(s string) bool { return publishesTemplate(parseShell(s), depth+1) })
}

// callPublishes judges one call; fed reports a template in its redirects.
func (p *shellParse) callPublishes(c effCall, fed bool, depth int) bool {
	if next, _, ok := matchPhrase(c, []string{"secretctl", "exec"}); ok {
		rest := c.argv[next:]
		for len(rest) > 0 && rest[0].lit && strings.HasPrefix(rest[0].val, "-") {
			rest = rest[1:]
		}
		if len(rest) == 1 && rest[0].lit {
			return depth < maxNest && publishesTemplate(parseShell(rest[0].val), depth+1)
		}
		return p.argvPublishes(rest, nil, c.node, "", fed, depth)
	}
	switch c.name {
	case "git":
		writes := slices.ContainsFunc(historyCmds, func(sub string) bool {
			_, _, ok := matchPhrase(c, []string{"git", sub})
			return ok
		})
		return writes && (fed || HasTemplate(p.text(c.node, c.node)))
	case "gh", "glab":
		verbs := forgeVerbs(c.argv[1:])
		if c.name == "glab" && len(verbs) > 0 {
			verbs[0] = cmp.Or(glabAliases[verbs[0]], verbs[0])
		}
		for n := 2; n <= len(verbs); n++ {
			if forgeCredentialCmds[c.name+" "+strings.Join(verbs[:n], " ")] {
				return false
			}
		}
		return fed || HasTemplate(p.outsideCredentials(c, len(verbs) > 0 && verbs[0] == "api"))
	}
	return false
}

// forgeVerbs returns up to three leading positional words of a gh or glab call.
func forgeVerbs(args []word) []string {
	var out []string
	for i := 0; i < len(args) && len(out) < 3 && args[i].lit; i++ {
		v := args[i].val
		valued := forgeValueFlags[v]
		if len(out) > 0 && out[0] == "config" {
			valued = v == "-h" || v == "--host" // -g is --global here
		}
		switch {
		case valued:
			i++
		case !strings.HasPrefix(v, "-"):
			out = append(out, v)
		}
	}
	return out
}

// outsideCredentials is the call's source with the places that take a credential
// blanked: token variables and, for api, header values.
func (p *shellParse) outsideCredentials(c effCall, api bool) string {
	src := []byte(p.src)
	blank := func(from, to syntax.Node) {
		for i := from.Pos().Offset(); i < to.End().Offset(); i++ {
			src[i] = ' '
		}
	}
	for _, a := range c.node.Assigns {
		if a.Name != nil && forgeTokenVars[a.Name.Value] {
			blank(a, a)
		}
	}
	// env and sudo take assignments as words ahead of the command; later ones are its arguments.
	for _, a := range c.node.Args {
		if len(c.argv[0].parts) == 0 || a.Pos().Offset() >= c.argv[0].parts[0].Pos().Offset() {
			break
		}
		if name, ok := assignName(newWord(a)); ok && forgeTokenVars[name] {
			blank(a, a)
		}
	}
	blankWord := func(w word) {
		if len(w.parts) > 0 {
			blank(w.parts[0], w.parts[len(w.parts)-1])
		}
	}
	for i := 1; api && i < len(c.argv); i++ {
		w := c.argv[i]
		switch {
		case w.lit && headerAloneRe.MatchString(w.val):
			if i++; i < len(c.argv) {
				blankWord(c.argv[i])
			}
		case len(w.parts) > 0 && headerWordRe.MatchString(p.text(w.parts[0], w.parts[len(w.parts)-1])):
			blankWord(w)
		}
	}
	return string(src[c.node.Pos().Offset():c.node.End().Offset()])
}
