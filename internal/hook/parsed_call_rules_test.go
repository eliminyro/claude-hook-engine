package hook_test

import (
	"strings"
	"testing"
)

// The git and token rules of rules.json, judged through the whole hook.
func TestProductionParsedCallRules(t *testing.T) {
	const (
		discard = "destroy uncommitted work"
		bare    = "Bare force push"
		token   = "prints a token"
	)
	tests := []struct {
		cmd      string
		decision string
		reason   string // part of the deny reason
	}{
		// Global options before the subcommand.
		{`git -C x reset --hard`, "deny", discard},
		{`git -c a=b reset --hard`, "deny", discard},
		{`git --git-dir=x --work-tree y reset --hard`, "deny", discard},
		{`git --git-dir="$D/.git" reset --hard`, "deny", discard},
		{`git -C x clean -f`, "deny", discard},
		{`git -C x push --force origin main`, "deny", ""},
		{`git -C x restore a.go`, "ask", ""},
		// Quoting, clusters, order and long forms.
		{`git clean '-fdx'`, "deny", discard},
		{`git clean . -f`, "deny", discard},
		{`git push -uf origin main`, "deny", ""},
		{`git push -uf origin feat`, "deny", bare},
		{`git push origin feat --force`, "deny", bare},
		{`git push origin +feat`, "deny", bare},
		{`git push origin '+main'`, "deny", ""},
		{`git push origin +x:main`, "deny", ""},
		{`git push --force-with-lease origin main`, "deny", discard},
		{`git push origin HEAD:main --force-with-lease`, "deny", discard},
		{`git push --force-with-lease=main origin refs/heads/main`, "deny", discard},
		{`git push --force-with-lease origin "$SHA:master"`, "deny", discard},
		{`FOO=$(git reset --hard) true`, "deny", discard},
		// Must pass.
		{`git push --force-with-lease origin feat/x`, "none", ""},
		{`git push --force-with-lease=main:abc origin feat`, "none", ""},
		{`git push --force-with-lease origin maintenance`, "none", ""},
		{`git push --force-with-lease -o -f origin feat`, "none", ""},
		{`git restore --staged a.go`, "none", ""},
		{`git clean -n`, "none", ""},
		{`git clean -n -efoo`, "none", ""},
		{`git clean -n -e -f`, "none", ""},
		{`git reset -- --hard`, "none", ""},
		{`git branch -D x`, "none", ""},
		{`git commit -m "376 | fix: undo git reset --hard"`, "none", ""},
		{`gh pr create --title t --body "git push --force origin main"`, "none", ""},
		// A value flag's value is not the flag or the ref.
		{`git restore -s --staged a.go`, "ask", ""},
		// Unparsable: the text patterns still apply.
		{"git reset --hard\necho 'x", "deny", discard},
		{"git push -f origin feat\necho 'x", "deny", bare},
		{"git restore a.go\necho 'x", "ask", ""},
		{"git restore --staged a.go\necho 'x", "none", ""},
		{"glab auth status -t\necho 'x", "deny", token},
		// Scripts on a shell's stdin.
		{`bash <<< 'git reset --hard'`, "deny", discard},
		{"sh <<'EOF'\ngit clean -f\nEOF", "deny", discard},
		{`echo 'git reset --hard' | sh`, "deny", discard},
		{`printf 'cd x\ngit reset --hard\n' | bash`, "deny", discard},
		{`printf '%s\n' ls 'git reset --hard' | sudo bash`, "deny", discard},
		{`bash -s -- a <<< 'git reset --hard'`, "deny", discard},
		{"bash -euo pipefail <<'EOF'\ngit reset --hard\nEOF", "deny", discard},
		{`ls && echo 'git reset --hard' | sh`, "deny", discard},
		{`bash run.sh <<< 'git reset --hard'`, "none", ""},
		{`bash -n <<< 'git reset --hard'`, "none", ""},
		{`bash -c true <<< 'git reset --hard'`, "none", ""},
		{`echo 'git reset --hard' | cat`, "none", ""},
		{`echo 'git reset --hard' | bash < run.sh`, "none", ""},
		{`echo 'git reset --hard' | xargs bash`, "none", ""},
		// Token printing.
		{`glab auth status '-t'`, "deny", token},
		{`glab auth status --show-token=true`, "deny", token},
		{`kubectl config view "--raw"`, "deny", token},
		{`kubectl --context x config view -o yaml --raw`, "deny", token},
		{`glab auth status`, "none", ""},
		{`kubectl config view`, "none", ""},
		// Token printing inside calls the parser does not follow.
		{`ssh nas 'cd /x && kubectl config view --raw'`, "deny", token},
		{`ssh nas 'TOKEN=$(kubectl config view --raw)'`, "deny", token},
		{`docker --context nas exec c sh -c 'true && kubectl config view --raw'`, "deny", token},
		{`kubectl exec pod -- sh -c 'cd x; kubectl config view --raw'`, "deny", token},
		{"ssh nas bash -s <<'EOF'\ncd /x; kubectl config view --raw\nEOF", "deny", token},
		{`kubectl $CTX config view --raw`, "deny", token},
		{`kubectl ${CTX:+--context "$CTX"} config view --raw`, "deny", token},
		{`ssh nas ls; gh pr create --title t --body "kubectl config view --raw"`, "none", ""},
		// --raw of another command is not the kubeconfig's.
		{`ssh nas 'kubectl config view -o json | jq --raw-output .clusters'`, "allow", ""},
		{`kubectl config view -o json | jq --raw-output .clusters`, "none", ""},
		{`kubectl config view --minify && kubectl get --raw /readyz`, "none", ""},
		// Zsh the parser rejects: only a git call in command position counts.
		{`ls **/*.go(N) ; git commit -m "376 | docs: drop git reset --hard now"`, "none", ""},
		{`for f (*.go) echo $f; gh pr create --title t --body "use git push --force origin feat"`, "none", ""},
		{`for f (*.go) echo $f; git reset --hard`, "deny", discard},
		{"ls\ngit clean -f\necho 'x", "deny", discard},
		{`for f (*.go) { git reset --hard }`, "deny", discard},
		{"for f (*.go) echo $f\n  git reset --hard;", "deny", discard},
		{`for f (*.go) echo $f; do git reset --hard; done`, "deny", discard},
		{`for f (*.go) echo $f; gh pr create --title t --body "never do git reset --hard"`, "none", ""},
		// Odd separators, heredoc forms and shell input.
		{"echo a\rgit reset --hard", "deny", discard},
		{"bash <<-EOF\n\tgit reset --hard\n\tEOF", "deny", discard},
		{"bash 3<<'EOF'\ngit reset --hard\nEOF", "none", ""},
		{`echo -e 'ls\ngit reset --hard' | sh`, "deny", discard},
		{"bash - <<EOF\ngit reset --hard\nEOF", "deny", discard},
		// ssh loading a local library.
		{`ssh -I /tmp/x.so nas ls`, "deny", "local library"},
		{`ssh -I/tmp/x.so nas ls`, "deny", "local library"},
	}
	for _, tc := range tests {
		d, r := preReason(t, tc.cmd)
		if d != tc.decision || !strings.Contains(r, tc.reason) {
			t.Errorf("%q: decision %q (%q), want %q containing %q", tc.cmd, d, r, tc.decision, tc.reason)
		}
	}
}
