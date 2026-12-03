package config_test

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/eliminyro/claude-hook-engine/internal/config"
)

func TestLoadExpandsSetsInWith(t *testing.T) {
	path := writeTestConfig(t, `{
		"version": 1,
		"sets": {"a": ["x", "y"], "b": ["@a", "z"]},
		"filters": {"head": {"bundle": "a-z"}, "egrep": {"same_as": "head"}},
		"pre": [{"id": "r", "tool": "Bash", "pipeline": [
			{"stage": "other", "with": {"names": ["@b", "head"], "nested": {"list": ["@a", "k"]}}}
		]}]
	}`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	st := cfg.Pre[0].Pipeline[0]
	want := []any{"x", "y", "z", "head"}
	if got := st.With["names"]; !reflect.DeepEqual(got, want) {
		t.Errorf("names = %v, want %v", got, want)
	}
	if got := st.With["nested"].(map[string]any)["list"]; !reflect.DeepEqual(got, []any{"x", "y", "k"}) {
		t.Errorf("nested list = %v", got)
	}
	if !reflect.DeepEqual(cfg.Sets["b"], []string{"x", "y", "z"}) {
		t.Errorf("set b = %v", cfg.Sets["b"])
	}
}

func TestLoadAttachesFilterSpecs(t *testing.T) {
	path := writeTestConfig(t, `{
		"version": 1,
		"filters": {"head": {"bundle": "a-z", "int_after_flag": true}, "egrep": {"same_as": "head"}},
		"pre": [{"id": "r", "tool": "Bash", "pipeline": [
			{"stage": "single-call", "with": {"filters": ["head", "egrep"]}}
		]}]
	}`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := cfg.Pre[0].Pipeline[0].Filters
	if len(got) != 2 || got["egrep"].Bundle != "a-z" || !got["egrep"].IntAfterFlag {
		t.Errorf("filters not attached or same_as not resolved: %+v", got)
	}
}

func TestLoadRejectsBadReferences(t *testing.T) {
	cases := map[string]string{
		"unknown set in with": `{"pre": [{"id": "r", "tool": "Bash", "pipeline": [{"stage": "s", "with": {"k": ["@nope"]}}]}]}`,
		"unknown set in set":  `{"sets": {"a": ["@nope"]}}`,
		"set cycle":           `{"sets": {"a": ["@b"], "b": ["@a"]}}`,
		"unknown filter":      `{"pre": [{"id": "r", "tool": "Bash", "pipeline": [{"stage": "single-call", "with": {"filters": ["nope"]}}]}]}`,
		"same_as chain":       `{"filters": {"a": {"same_as": "b"}, "b": {"same_as": "c"}, "c": {}}}`,
	}
	for name, body := range cases {
		if _, err := config.Load(writeTestConfig(t, `{"version": 1, `+strings.TrimPrefix(body, "{"))); err == nil {
			t.Errorf("%s: expected a load error", name)
		}
	}
}

func TestLocalSettingsReplaceSets(t *testing.T) {
	path := writeTestConfig(t, `{
		"version": 1,
		"sets": {"hosts": ["a"]},
		"pre": [{"id": "r", "tool": "Bash", "pipeline": [{"stage": "s", "with": {"h": ["@hosts"]}}]}]
	}`)
	if err := os.WriteFile(config.LocalPath(path), []byte(`{"sets": {"hosts": ["b", "c"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Pre[0].Pipeline[0].With["h"]; !reflect.DeepEqual(got, []any{"b", "c"}) {
		t.Errorf("h = %v, want the local set", got)
	}
}
