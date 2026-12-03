package stages

import (
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
)

var kubectlConnectionFlags = []string{"--kubeconfig", "--server", "-s", "--token", "--certificate-authority", "--client-certificate",
	"--client-key", "--username", "--password", "--as", "--as-group", "--as-uid", "--cluster", "--user", "--cache-dir", "--profile",
	"--profile-output", "--tls-server-name", "--insecure-skip-tls-verify"}

func kubectlReadCfg() map[string]any {
	return map[string]any{
		"command":     "kubectl",
		"pre_flags":   map[string]any{"--context": map[string]any{"required": true}, "--namespace": map[string]any{"alias": []string{"-n"}}},
		"subcommands": []string{"get", "describe", "logs", "top", "explain", "api-resources", "version", "config get-contexts"},
		"max":         map[string]any{"--context": 1},
		"value_flags": []string{"-o", "-l", "-n", "-c", "-L"},
		"deny_flags": append([]string{"--raw", "-f", "--follow", "--filename", "-w", "--watch", "-k", "--kustomize",
			"--template", "--template-file"}, kubectlConnectionFlags...),
		"flag_values": map[string]any{"--output": map[string]any{"alias": []string{"-o"}, "deny": []string{"*file*"}}},
	}
}

func dockerCfg() map[string]any {
	return map[string]any{
		"command":   "docker",
		"pre_flags": map[string]any{"--context": map[string]any{"alias": []string{"-c"}, "values": []string{"flatbox", "nas", "ovh"}}},
		"max":       map[string]any{"--context": 1},
		"deny_subcommands": []string{"context", "load", "import", "save", "export", "cp",
			"image cp", "container cp", "image load", "container save"},
		"deny_flags":        []string{"--env-file", "--label-file", "--secret", "--build-context", "--ssh", "--config", "--tlscacert", "-H", "--host"},
		"deny_arg_patterns": []string{`(^|[/\s])\.\.(/|\s|$)`, `(^|\s)(login|logout)(\s|$)`},
	}
}

func cliPipe(w map[string]any) []config.StageConfig {
	return []config.StageConfig{singleCallCfg(map[string]any{"wrappers": []string{"timeout"}}), withCfg("cli-args", w)}
}

func checkTable(t *testing.T, w map[string]any, accepted, refused []string) {
	t.Helper()
	for _, cmd := range accepted {
		if !runPipe(t, cliPipe(w), cmd, "/h") {
			t.Errorf("%q: want accepted", cmd)
		}
	}
	for _, cmd := range refused {
		if runPipe(t, cliPipe(w), cmd, "/h") {
			t.Errorf("%q: want refused", cmd)
		}
	}
}

func TestCLIArgsKubectlRead(t *testing.T) {
	checkTable(t, kubectlReadCfg(), []string{
		"kubectl --context flatbox get pods -A -o name",
		"kubectl -n foo --context x get pods",
		"kubectl --context=x get pods",
		"kubectl --context x -n foo get pods",
		"kubectl --context x --namespace=foo get pods",
		"kubectl --context x config get-contexts",
		"kubectl --context x logs foo --tail 20 -c app",
		"kubectl --context x get pods -oname",
		"kubectl --context x get pods -o=name -l app=x",
		"kubectl --context x get pods | head -5",
		"timeout 5 kubectl --context x get pods",
		"kubectl --context x describe pod foo 2>&1 | tail -20",
	}, []string{
		"kubectl get pods",
		"kubectl --context x get pods --context y",
		"kubectl --context x --context y get pods",
		"kubectl --context x get pods -f x.yaml",
		"kubectl --context x get pods -fx",
		"kubectl --context x get pods -f=x",
		"kubectl --context x get pods -Af",
		"kubectl --context x get pods -w",
		"kubectl --context x get pods --watch",
		"kubectl --context x get --raw /x",
		"kubectl --context x get pods --kubeconfig x",
		"kubectl --context x get pods --server=x",
		"kubectl --context x get pods -s x",
		"kubectl --context x get pods --token t",
		"kubectl --context x get pods -o jsonpath-file=x",
		"kubectl --context x get pods -ojsonpath-file=x",
		"kubectl --context x get pods --output=go-template-file=x",
		"kubectl --context x get pods --template x",
		"kubectl --context x exec pod ls",
		"kubectl --context x config view",
		"kubectl --kubeconfig x --context y get pods",
		"kubectl --context $(echo x) get pods",
		"kubectl --context x -n \"$NS\" get pods",
		"kubectl --context x",
		"kubectl --context x delete pod foo",
		"kubectl --context x get pods; ls",
		"kubectl --context x get pods --selector -- --kubeconfig /tmp/k",
		"sudo kubectl --context x get pods",
		"/tmp/evil/kubectl --context x get pods",
	})
}

func TestCLIArgsKubectlDevDelete(t *testing.T) {
	w := map[string]any{
		"command":     "kubectl",
		"pre_flags":   map[string]any{"--context": map[string]any{"required": true, "values": []string{"gke_a11s-dev_*"}}, "--namespace": map[string]any{"alias": []string{"-n"}}},
		"subcommands": []string{"delete"},
		"max":         map[string]any{"--context": 1},
		"deny_flags":  kubectlConnectionFlags,
	}
	checkTable(t, w, []string{
		"kubectl --context gke_a11s-dev_europe-west4-b_jx delete pod foo",
		"kubectl -n x --context gke_a11s-dev_europe delete pod foo",
		"kubectl --context=gke_a11s-dev_x delete pod foo -n y",
	}, []string{
		"kubectl --context gke_a11s-live_europe delete pod foo",
		"kubectl --context gke_a11s-dev_x get pods",
		"kubectl --context gke_a11s-dev_x delete pod foo --kubeconfig x",
		"kubectl --context gke_a11s-dev_x delete pod foo -s x",
		"kubectl delete pod foo",
	})
}

func TestCLIArgsDocker(t *testing.T) {
	checkTable(t, dockerCfg(), []string{
		"docker ps",
		"docker --context nas ps",
		"docker -c nas ps",
		"docker --context=nas ps",
		"docker --context nas exec app rm -rf /data/cache",
		"docker --context nas exec app sh -c 'echo ok'",
		"docker --context nas compose up -d",
		"docker --context nas image ls",
		"docker --context nas logs app --tail 50 2>&1 | tail -20",
		"docker build -t img:1 .",
		"docker --context nas exec app cp /etc/a /etc/b",
	}, []string{
		"docker --context other ps",
		"docker -H tcp://10.0.0.5:2375 ps",
		"docker --host x ps",
		"docker --context nas --context nas ps",
		"docker --context nas cp a b",
		"docker --context nas container cp a b",
		"docker --context nas image cp a b",
		"docker --context nas context ls",
		"docker --context nas load -i x.tar",
		"docker --context nas run --env-file x alpine",
		"docker --context nas run --env-file=x alpine",
		"docker --context nas run -H x alpine",
		"docker --context nas exec app login",
		"docker --context nas run -v ../x:/y alpine",
		"docker --context nas run -v /a/../b:/y alpine",
		"docker --config /x ps",
		"docker --context nas",
		"docker ps $(x)",
		"docker --context nas run --name -- --env-file /etc/x img",
	})
}

func TestCLIArgsDashesAnyAndScopeAny(t *testing.T) {
	w := map[string]any{
		"command":     "vault",
		"scope":       "any",
		"pre_flags":   map[string]any{},
		"subcommands": []string{"kv put", "kv patch"},
		"deny_flags":  []string{"--address", "-format", "-f"},
		"flag_dashes": "any",
	}
	// Scope any needs no single-call and looks inside sh -c and wrappers.
	pipe := []config.StageConfig{withCfg("cli-args", w)}
	for cmd, want := range map[string]bool{
		"vault kv put a=b":                 true,
		"vault kv put -address=x a=b":      false,
		"vault kv put --address x a=b":     false,
		"vault kv put -format=json a=b":    false,
		"sh -c 'vault kv put a=b'":         true,
		"sh -c 'vault kv put -address=x'":  false,
		"echo hi; sudo vault kv patch a=b": true,
		"vault kv get a":                   false,
		"vault kv put -xf a=b":             false,
		"vault kv put -f a=b":              false,
		"vault kv put -x a=b":              true,
		"echo vault kv put a=b":            false,
	} {
		if got := runPipe(t, pipe, cmd, ""); got != want {
			t.Errorf("%q: got %v, want %v", cmd, got, want)
		}
	}
}

func TestCLIArgsBuildErrors(t *testing.T) {
	bad := []map[string]any{
		{},
		{"command": 5},
		{"command": "x", "typo": true},
		{"command": "x", "deny_arg_patterns": []string{"["}},
		{"command": "x", "flag_dashes": "some"},
		{"command": "x", "scope": "sideways"},
	}
	for _, w := range bad {
		if _, err := Build(withCfg("cli-args", w)); err == nil {
			t.Errorf("with %v: expected a build error", w)
		}
	}
}
