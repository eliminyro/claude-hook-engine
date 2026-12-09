package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/eliminyro/claude-hook-engine/internal/pipeline"
)

const maxSupportedVersion = 3

type Config struct {
	Version            int                                `json:"version" yaml:"version"`
	UnsupportedVersion bool                               `json:"-" yaml:"-"`
	Defaults           pipeline.DefaultsConfig            `json:"defaults" yaml:"defaults"`
	Categories         map[string]pipeline.CategoryConfig `json:"categories" yaml:"categories"`
	Providers          map[string]ProviderConfig          `json:"providers" yaml:"providers"`
	Detection          pipeline.DetectionConfig           `json:"detection" yaml:"detection"`
	Exec               pipeline.ExecConfig                `json:"exec" yaml:"exec"`
	Pre                []Rule                             `json:"pre" yaml:"pre"`
	Post               []Rule                             `json:"post" yaml:"post"`
	Projects           map[string]ProjectConfig           `json:"projects" yaml:"projects"`
	MemoryMCP          MemoryMCPConfig                    `json:"memory_mcp" yaml:"memory_mcp"`
	SelfUpdate         SelfUpdateConfig                   `json:"self_update" yaml:"self_update"`
	Journal            JournalConfig                      `json:"journal" yaml:"journal"`

	// Sets are named string lists that "@name" elements under a stage's with expand to.
	Sets map[string][]string `json:"sets" yaml:"sets"`
	// Filters are the argument specs single-call checks the pipe tail against.
	Filters map[string]FilterSpec `json:"filters" yaml:"filters"`
}

// FilterSpec describes the arguments one read-only filter command accepts.
type FilterSpec struct {
	SameAs         string            `json:"same_as,omitempty" yaml:"same_as,omitempty"`
	Bundle         string            `json:"bundle,omitempty" yaml:"bundle,omitempty"` // character class of single-letter flags
	IntAfterFlag   bool              `json:"int_after_flag,omitempty" yaml:"int_after_flag,omitempty"`
	ValueFlags     map[string]string `json:"value_flags,omitempty" yaml:"value_flags,omitempty"` // flag -> validator
	Long           []string          `json:"long,omitempty" yaml:"long,omitempty"`
	LongValues     map[string]string `json:"long_values,omitempty" yaml:"long_values,omitempty"`
	Operands       int               `json:"operands,omitempty" yaml:"operands,omitempty"`
	OperandsUnless string            `json:"operands_unless,omitempty" yaml:"operands_unless,omitempty"`
	DenyWords      []string          `json:"deny_words,omitempty" yaml:"deny_words,omitempty"`
}

// JournalConfig switches the compact/clear session summaries written to the
// memory-mcp journal. Off unless Enabled.
type JournalConfig struct {
	Enabled bool   `json:"enabled" yaml:"enabled"`
	Model   string `json:"model" yaml:"model"` // claude -p model; haiku when unset
}

const defaultJournalModel = "haiku"

// ModelOrDefault is the summarising model, haiku when unset.
func (j JournalConfig) ModelOrDefault() string {
	if j.Model == "" {
		return defaultJournalModel
	}
	return j.Model
}

// SelfUpdateConfig points the updater at a GitHub repository's releases and at
// the binary they replace. An absent block leaves the feature entirely off.
type SelfUpdateConfig struct {
	Repo          string `json:"repo" yaml:"repo"`                       // owner/name
	BinaryPath    string `json:"binary_path" yaml:"binary_path"`         // the installed binary to replace
	StateDir      string `json:"state_dir" yaml:"state_dir"`             // holds the throttle stamp file
	CheckInterval string `json:"check_interval" yaml:"check_interval"`   // duration; 24h when unset
	MinReleaseAge string `json:"min_release_age" yaml:"min_release_age"` // duration; 3h when unset
	RulesBranch   string `json:"rules_branch" yaml:"rules_branch"`       // branch holding rules.json; master when unset
}

const (
	defaultCheckInterval = 24 * time.Hour
	defaultMinReleaseAge = 3 * time.Hour
	defaultRulesBranch   = "master"
)

// RulesBranchOrDefault is the branch the rules sync fetches rules.json from.
func (s SelfUpdateConfig) RulesBranchOrDefault() string {
	if s.RulesBranch == "" {
		return defaultRulesBranch
	}
	return s.RulesBranch
}

// Interval is the configured check interval, falling back to the default when
// unset or unparsable — a typo must not turn into a check on every session.
func (s SelfUpdateConfig) Interval() time.Duration {
	return durationOr(s.CheckInterval, defaultCheckInterval)
}

// MinAge is how long a release must have been published before it is eligible,
// defaulted the same way as Interval — a typo must not disarm the delay.
func (s SelfUpdateConfig) MinAge() time.Duration {
	return durationOr(s.MinReleaseAge, defaultMinReleaseAge)
}

func durationOr(s string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// ProjectConfig maps directory patterns to project metadata for auto-context.
type ProjectConfig struct {
	Paths       []string `json:"paths" yaml:"paths"`             // Directory paths (or suffixes) that identify this project
	Memory      string   `json:"memory" yaml:"memory"`           // Memory MCP path: category/subcategory/slug
	Description string   `json:"description" yaml:"description"` // Short description for context hint
}

// MemoryMCPConfig holds memory-mcp connection details plus the SessionStart
// prompt-injection config (prompts assembled from memory).
type MemoryMCPConfig struct {
	URL       string         `json:"url" yaml:"url"`
	APIKey    string         `json:"api_key" yaml:"api_key"`
	Prompts   []PromptConfig `json:"prompts" yaml:"prompts"`
	Authority string         `json:"authority" yaml:"authority"`
}

// PromptConfig is one prompt document written out as @-imported layer files at
// session start. Path is category/subcategory/slug in memory; LayersDir and
// ImportsIn are both required.
type PromptConfig struct {
	Path      string   `json:"path" yaml:"path"`
	Paths     []string `json:"paths" yaml:"paths"`           // cwd gate; empty = always
	Scope     []string `json:"scope" yaml:"scope"`           // gates the document's conditional includes
	LayersDir string   `json:"layers_dir" yaml:"layers_dir"` // one file per layer, @-imported instead of injected
	ImportsIn string   `json:"imports_in" yaml:"imports_in"` // file whose managed block holds the @-imports
}

type ProviderConfig struct {
	Type   string         `json:"type" yaml:"type"`
	Config map[string]any `json:"config" yaml:"config"`
}

type Rule struct {
	ID          string `json:"id" yaml:"id"`
	Tool        string `json:"tool" yaml:"tool"`
	Category    string `json:"category,omitempty" yaml:"category,omitempty"`
	Description string `json:"description" yaml:"description"`
	// Per is "command" (default): the rule judges the whole command. "call": it judges each call of a Bash command.
	Per      string        `json:"per,omitempty" yaml:"per,omitempty"`
	Pipeline []StageConfig `json:"pipeline" yaml:"pipeline"`
}

const (
	PerCommand = "command"
	PerCall    = "call"
)

// callScopeVersion is the first rules version that may hold per: call rules.
const callScopeVersion = 3

func validatePer(cfg *Config) error {
	for _, set := range [][]Rule{cfg.Pre, cfg.Post} {
		for _, r := range set {
			switch r.Per {
			case "", PerCommand:
			case PerCall:
				if cfg.Version < callScopeVersion {
					return fmt.Errorf("rule %q: per: call needs rules version %d", r.ID, callScopeVersion)
				}
			default:
				return fmt.Errorf("rule %q: per must be %q or %q, got %q", r.ID, PerCommand, PerCall, r.Per)
			}
		}
	}
	return nil
}

type StageConfig struct {
	Stage     string   `json:"stage" yaml:"stage"`
	Negate    bool     `json:"negate,omitempty" yaml:"negate,omitempty"`
	Raw       bool     `json:"raw,omitempty" yaml:"raw,omitempty"` // command-regex: match quoted text as written
	Args      []string `json:"args,omitempty" yaml:"args,omitempty"`
	Message   string   `json:"message,omitempty" yaml:"message,omitempty"`
	Condition string   `json:"condition,omitempty" yaml:"condition,omitempty"`
	Prefixes  []string `json:"prefixes,omitempty" yaml:"prefixes,omitempty"`
	Patterns  []string `json:"patterns,omitempty" yaml:"patterns,omitempty"`
	Tool      string   `json:"tool,omitempty" yaml:"tool,omitempty"`
	Use       string   `json:"use,omitempty" yaml:"use,omitempty"`

	// command-verb stage fields
	Command     string            `json:"command,omitempty" yaml:"command,omitempty"`
	Verb        []string          `json:"verb,omitempty" yaml:"verb,omitempty"`
	GlobalFlags map[string]string `json:"global-flags,omitempty" yaml:"global-flags,omitempty"`

	// rm-scope stage fields: git work trees under ReposUnder and the plain Dirs are safe to delete in
	ReposUnder []string `json:"repos_under,omitempty" yaml:"repos_under,omitempty"`
	Dirs       []string `json:"dirs,omitempty" yaml:"dirs,omitempty"`

	// Edit/Write payload stage fields
	Fields []string `json:"fields,omitempty" yaml:"fields,omitempty"`
	Exempt []string `json:"exempt,omitempty" yaml:"exempt,omitempty"`
	Max    int      `json:"max,omitempty" yaml:"max,omitempty"`

	// With is the settings block of the parser stages; each stage decodes it strictly.
	With map[string]any `json:"with,omitempty" yaml:"with,omitempty"`
	// Filters is filled by Load with the specs named in With["filters"].
	Filters map[string]FilterSpec `json:"-" yaml:"-"`
}

// LocalPath is the machine-only settings file that sits next to a rules file:
// rules.json -> rules.local.json.
func LocalPath(rulesFile string) string {
	return strings.TrimSuffix(rulesFile, filepath.Ext(rulesFile)) + ".local.json"
}

// Load reads and parses a rules config file. Supports JSON and YAML.
// If path has no extension, tries .json, .yaml, .yml in order. A sibling
// <name>.local.json is merged over it, see mergeLocal.
func Load(path string) (*Config, error) {
	resolvedPath, err := ResolvePath(path)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(resolvedPath)
	if err != nil {
		return nil, fmt.Errorf("reading rules config: %w", err)
	}

	var cfg Config
	ext := strings.ToLower(filepath.Ext(resolvedPath))
	switch ext {
	case ".yaml", ".yml":
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("parsing rules config (yaml): %w", err)
		}
	default:
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("parsing rules config (json): %w", err)
		}
	}

	if err := mergeLocal(&cfg, LocalPath(resolvedPath)); err != nil {
		return nil, &LocalSettingsError{Err: err}
	}

	if cfg.Version == 0 {
		cfg.Version = 1
	}
	if cfg.Version > maxSupportedVersion {
		fmt.Fprintf(os.Stderr, "warning: rules config version %d is not supported (max: %d), passing through\n", cfg.Version, maxSupportedVersion)
		cfg.UnsupportedVersion = true
		return &cfg, nil
	}

	if err := validatePer(&cfg); err != nil {
		return nil, fmt.Errorf("rules config: %w", err)
	}
	if err := expandSets(&cfg); err != nil {
		return nil, fmt.Errorf("rules config: %w", err)
	}
	applyDefaults(&cfg)
	return &cfg, nil
}

// LocalSettingsError marks a failure caused by the local settings file, so
// callers can tell it from a fault in the rules file itself.
type LocalSettingsError struct{ Err error }

func (e *LocalSettingsError) Error() string { return e.Err.Error() }
func (e *LocalSettingsError) Unwrap() error { return e.Err }

// mergeLocal replaces every top-level key the local file sets. The local file
// is settings only: rules stay in the rules file. A missing file is fine.
func mergeLocal(cfg *Config, path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading local settings: %w", err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return fmt.Errorf("parsing local settings %s: %w", path, err)
	}
	for _, k := range []string{"pre", "post"} {
		if _, ok := keys[k]; ok {
			return fmt.Errorf("local settings %s must not hold %q: rules belong in the rules file", path, k)
		}
	}
	// Zero each field the file sets, so decoding replaces it instead of merging into it.
	v := reflect.ValueOf(cfg).Elem()
	for i := 0; i < v.NumField(); i++ {
		name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
		if _, ok := keys[name]; ok {
			v.Field(i).SetZero()
		}
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return fmt.Errorf("parsing local settings %s: %w", path, err)
	}
	return nil
}

// ResolvePath finds the config file, trying multiple extensions if needed.
func ResolvePath(path string) (string, error) {
	// If path exists as-is, use it
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}

	// Try without extension: .json, .yaml, .yml
	ext := filepath.Ext(path)
	if ext == "" || ext == "." {
		base := strings.TrimSuffix(path, ext)
		for _, candidate := range []string{base + ".json", base + ".yaml", base + ".yml"} {
			if _, err := os.Stat(candidate); err == nil {
				return candidate, nil
			}
		}
	}

	// Try in directory: if path is a directory, look for rules.* inside
	dir := filepath.Dir(path)
	baseName := strings.TrimSuffix(filepath.Base(path), ext)
	for _, candidate := range []string{
		filepath.Join(dir, baseName+".json"),
		filepath.Join(dir, baseName+".yaml"),
		filepath.Join(dir, baseName+".yml"),
	} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}

	return path, fmt.Errorf("config file not found: %s", path)
}

// applyDefaults fills in zero-value fields with sensible defaults.
// This is the v1→v2 bridge: v1 configs lack providers/detection/exec sections.
func applyDefaults(cfg *Config) {
	if cfg.Categories == nil {
		cfg.Categories = make(map[string]pipeline.CategoryConfig)
	}

	// Detection defaults
	defaults := pipeline.DefaultDetection()
	if len(cfg.Detection.StacktracePatterns) == 0 {
		cfg.Detection.StacktracePatterns = defaults.StacktracePatterns
	}
	if cfg.Detection.StacktraceMinMatches == 0 {
		cfg.Detection.StacktraceMinMatches = defaults.StacktraceMinMatches
	}
	if len(cfg.Detection.ErrorPatterns) == 0 {
		cfg.Detection.ErrorPatterns = defaults.ErrorPatterns
	}
	if cfg.Detection.ErrorContextLines == 0 {
		cfg.Detection.ErrorContextLines = defaults.ErrorContextLines
	}
	ft := &cfg.Detection.FormatThresholds
	dft := defaults.FormatThresholds
	if ft.TableTolerance == 0 {
		ft.TableTolerance = dft.TableTolerance
	}
	if ft.TableMinLines == 0 {
		ft.TableMinLines = dft.TableMinLines
	}
	if ft.TableAlignmentRatio == 0 {
		ft.TableAlignmentRatio = dft.TableAlignmentRatio
	}
	if ft.TableTabMatchRatio == 0 {
		ft.TableTabMatchRatio = dft.TableTabMatchRatio
	}
	if ft.CSVMatchRatio == 0 {
		ft.CSVMatchRatio = dft.CSVMatchRatio
	}
	if ft.CSVMinLines == 0 {
		ft.CSVMinLines = dft.CSVMinLines
	}

	// Exec defaults
	if cfg.Exec.RewritePrefix == "" {
		cfg.Exec.RewritePrefix = pipeline.DefaultExec().RewritePrefix
	}
}

func (c *Config) ResolveCategory(name string) pipeline.CategoryConfig {
	base := pipeline.CategoryConfig{Truncate: c.Defaults.Truncate}
	cat, ok := c.Categories[name]
	if !ok || name == "" {
		return base
	}
	if cat.Truncate.Head > 0 {
		base.Truncate.Head = cat.Truncate.Head
	}
	if cat.Truncate.Tail > 0 {
		base.Truncate.Tail = cat.Truncate.Tail
	}
	if cat.Truncate.MaxLines > 0 {
		base.Truncate.MaxLines = cat.Truncate.MaxLines
	}
	return base
}
