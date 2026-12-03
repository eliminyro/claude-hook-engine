package config

import (
	"fmt"
	"slices"
	"strings"
)

// expandSets replaces "@name" list elements under every stage's with by the
// named set, resolves nested sets, and hands each stage the filter specs it names.
func expandSets(cfg *Config) error {
	sets, err := resolveSets(cfg.Sets)
	if err != nil {
		return err
	}
	cfg.Sets = sets
	filters, err := resolveFilters(cfg.Filters)
	if err != nil {
		return err
	}
	cfg.Filters = filters
	for _, rules := range [][]Rule{cfg.Pre, cfg.Post} {
		for i := range rules {
			for j := range rules[i].Pipeline {
				st := &rules[i].Pipeline[j]
				if st.With == nil {
					continue
				}
				v, err := expandValue(st.With, sets)
				if err != nil {
					return fmt.Errorf("rule %q stage %q: %w", rules[i].ID, st.Stage, err)
				}
				st.With = v.(map[string]any)
				if err := attachFilters(st, filters); err != nil {
					return fmt.Errorf("rule %q stage %q: %w", rules[i].ID, st.Stage, err)
				}
			}
		}
	}
	return nil
}

func resolveSets(raw map[string][]string) (map[string][]string, error) {
	out := make(map[string][]string, len(raw))
	var resolve func(name string, stack []string) ([]string, error)
	resolve = func(name string, stack []string) ([]string, error) {
		if v, ok := out[name]; ok {
			return v, nil
		}
		items, ok := raw[name]
		if !ok {
			return nil, fmt.Errorf("unknown set %q", name)
		}
		if slices.Contains(stack, name) {
			return nil, fmt.Errorf("set %q refers to itself", name)
		}
		res := []string{}
		for _, it := range items {
			ref, isRef := strings.CutPrefix(it, "@")
			if !isRef {
				res = append(res, it)
				continue
			}
			sub, err := resolve(ref, append(stack, name))
			if err != nil {
				return nil, err
			}
			res = append(res, sub...)
		}
		out[name] = res
		return res, nil
	}
	for name := range raw {
		if _, err := resolve(name, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func resolveFilters(raw map[string]FilterSpec) (map[string]FilterSpec, error) {
	out := make(map[string]FilterSpec, len(raw))
	for name, spec := range raw {
		if spec.SameAs != "" {
			base, ok := raw[spec.SameAs]
			if !ok || base.SameAs != "" {
				return nil, fmt.Errorf("filter %q: same_as %q is not a filter with its own spec", name, spec.SameAs)
			}
			spec = base
		}
		out[name] = spec
	}
	return out, nil
}

func expandValue(v any, sets map[string][]string) (any, error) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			nx, err := expandValue(x, sets)
			if err != nil {
				return nil, err
			}
			t[k] = nx
		}
		return t, nil
	case []any:
		out := make([]any, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				if ref, isRef := strings.CutPrefix(s, "@"); isRef {
					list, ok := sets[ref]
					if !ok {
						return nil, fmt.Errorf("unknown set %q", ref)
					}
					for _, item := range list {
						out = append(out, item)
					}
					continue
				}
			}
			ne, err := expandValue(e, sets)
			if err != nil {
				return nil, err
			}
			out = append(out, ne)
		}
		return out, nil
	}
	return v, nil
}

func attachFilters(st *StageConfig, filters map[string]FilterSpec) error {
	names, ok := st.With["filters"].([]any)
	if !ok {
		return nil
	}
	st.Filters = make(map[string]FilterSpec, len(names))
	for _, n := range names {
		name, ok := n.(string)
		if !ok {
			return fmt.Errorf("filters must be a list of names")
		}
		spec, ok := filters[name]
		if !ok {
			return fmt.Errorf("unknown filter %q", name)
		}
		st.Filters[name] = spec
	}
	return nil
}
