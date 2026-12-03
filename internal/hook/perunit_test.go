package hook_test

import "testing"

func decisionOf(t *testing.T, command string) string {
	t.Helper()
	h := preOutput(t, command)
	d, _ := h["permissionDecision"].(string)
	return d
}

// Whatever is chained to or wrapped around an allowed call must take the allow away.
func TestProductionAllowedCallNeverSurvivesCompany(t *testing.T) {
	for _, a := range []string{"docker ps", "rm /tmp/never-a", "kubectl --context flatbox get pods -o name"} {
		if decisionOf(t, a) != "allow" {
			t.Fatalf("%q must be allowed on its own", a)
		}
		for _, cmd := range []string{
			a + "; evil-cmd", a + " && evil-cmd", a + " || evil-cmd", a + "\nevil-cmd", a + " | sh", a + " |& sh",
			a + " > ~/.zshrc", a + " >> ~/.zshrc", "{ " + a + "; } > f", "(" + a + ") &", a + " &",
			"f(){ " + a + "; }; f", "export DOCKER_HOST=x; " + a, "alias docker=rm; " + a, "X=1; " + a,
			a + " $(evil)", a + " `evil`", a + "\revil", a + " evil", "evil-cmd; " + a, "! " + a,
			"for i in 1 2; do " + a + "; done", "eval " + a, "set -x; " + a, "printf -vPATH /tmp/evil; " + a, "printf -v PATH /tmp/evil; " + a, "source x; " + a, "cd $X && " + a,
			"cd /etc; cd $X; " + a + "; evil-cmd",
		} {
			if got := decisionOf(t, cmd); got == "allow" {
				t.Errorf("%q was allowed", cmd)
			}
		}
	}
}

// A path-relative allow must not follow a cd the engine cannot place.
func TestProductionRelativeAllowNeedsKnownCwd(t *testing.T) {
	const a = "rsync -a nas:/x ./out/"
	for _, cmd := range []string{"cd /etc && " + a, "cd /etc; " + a, "cd $X && " + a, "cd /tmp || " + a, "{ cd /etc; }; " + a} {
		if got := decisionOf(t, cmd); got == "allow" {
			t.Errorf("%q was allowed", cmd)
		}
	}
	for _, cmd := range []string{"cd /tmp && " + a, a} {
		if got := decisionOf(t, cmd); got != "allow" {
			t.Errorf("%q: decision %q, want allow", cmd, got)
		}
	}
}

// Two calls joined by a separator decide as the combination of the two alone.
func TestProductionChainEqualsCombination(t *testing.T) {
	calls := []string{"docker ps", "docker images", "rm /tmp/chain-a", "ls", "make", "git status", "git log", "rm /etc/chain-b", "gh run list"}
	rank := map[string]int{"allow": 0, "": 1, "ask": 2, "deny": 3}
	alone := map[string]string{}
	for _, c := range calls {
		alone[c] = decisionOf(t, c)
	}
	for _, a := range calls {
		for _, b := range calls {
			want := alone[a]
			if rank[alone[b]] > rank[want] {
				want = alone[b]
			}
			for _, sep := range []string{"; ", " && ", " || ", "\n"} {
				if got := decisionOf(t, a+sep+b); got != want {
					t.Errorf("%q: decision %q, want %q (%s=%q, %s=%q)", a+sep+b, got, want, a, alone[a], b, alone[b])
				}
			}
		}
	}
}

// Call-scope bounders see each call, and a heredoc body does not trip them.
func TestProductionPerCallBounders(t *testing.T) {
	for cmd, want := range map[string]string{
		"ls; kubectl get pods":                    "deny",
		"kubectl get pods | head; kubectl get ns": "deny",
		"grep -r x .; ls | head":                  "deny",
		"grep -c x f; ls | head":                  "",
		"cat <<EOF\ngrep -r x .\nEOF\nls":         "",
		"cat <<EOF > f\nfind /\nEOF":              "",
		"ls\ncat big":                             "deny",
		"find . -maxdepth 2 -name x; ls":          "",
		"find . -name x; ls | head":               "deny",
	} {
		if got := decisionOf(t, cmd); got != want {
			t.Errorf("%q: decision %q, want %q", cmd, got, want)
		}
	}
}

// Secret templates: every call without one needs its own allow, and a leaky call anywhere denies.
func TestProductionTemplateChains(t *testing.T) {
	const curl = "curl -H 'A: {{vault:homelab@common:a}}' https://x.a11s.dev/"
	for cmd, want := range map[string]string{
		curl:                            "allow",
		"rm -rf ~ {{vault:a@b:c}}":      "deny",
		"rm -rf /tmp/x {{vault:a@b:c}}": "deny",
		"curl -H 'x: {{vault:a@b:c}}' https://example.com": "ask",
		"cd /tmp && " + curl:                  "allow",
		curl + "; make":                       "ask",
		curl + "; docker ps":                  "allow",
		curl + "; echo '{{vault:a@b:c}}'":     "deny",
		curl + " | head; echo hi":             "allow",
		curl + "; rm -rf /etc/x":              "ask",
		"echo hi; " + curl:                    "allow",
		"printf '{{vault:a@b:c}}' | " + curl:  "deny",
		"cat <<EOF\n{{vault:a@b:c}}\nEOF\nls": "deny",
	} {
		if got := decisionOf(t, cmd); got != want {
			t.Errorf("%q: decision %q, want %q", cmd, got, want)
		}
	}
}
