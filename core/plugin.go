package core

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
)

// ── Option (Metasploit Datastore pattern) ────────────────────────────────────

// Option declares a single plugin parameter. Plugins return these from Options()
// so the framework can validate input, show help, and build UI forms.
type Option struct {
	Name        string      // case-insensitive key (e.g. "RHOST", "METHOD")
	Type        string      // "string" / "int" / "bool" / "address" / "port" / "path"
	Required    bool        // must be set before Execute
	Default     interface{} // nil = no default
	Description string
	Group       string // "standard" (default) / "advanced" / "evasion"
}

// ── Plugin Interface ─────────────────────────────────────────────────────────

type Plugin interface {
	Name() string
	Category() string          // recon/privesc/persist/lateral/creds/evasion/kernel/exfil/frenzy
	Tags() []string            // multi-label (NSE style): ["windows","intrusive","admin"]
	Platform() []string        // ["windows"] / ["linux"] / ["darwin"] / ["*"]
	RequiresPrivilege() string // "none" / "admin" / "system" / "root"
	RiskLevel() int            // 1-5
	Dependencies() []string    // other plugin names required
	Options() []Option         // declarative parameter list

	Init(ctx *AgentContext) error
	Execute(args map[string]string) (Result, error)
	Cleanup() error
}

// ── Engine Interface ─────────────────────────────────────────────────────────

type Engine interface {
	Name() string
	Init(cfg map[string]interface{}) error
	Evaluate(env HoloNumber, plugins []Plugin) ([]AttackPath, error)
	Update(result Result) error
}

// ── Bridge Interface ─────────────────────────────────────────────────────────

type Bridge interface {
	Name() string
	Available() bool
	Execute(cmd string, args ...string) (string, error)
	ParseResult(output string) (map[string]interface{}, error)
}

// ── Transport Interface ──────────────────────────────────────────────────────

type Transport interface {
	Name() string
	Connect(server string) error
	Send(data []byte) error
	Recv() ([]byte, error)
	Close() error
	IsAlive() bool
	Stealth() int   // 1-5
	Bandwidth() int // bytes/s estimate
}

// ── Data Types ───────────────────────────────────────────────────────────────

type Result struct {
	Success bool
	Output  string
	Data    []byte
	Error   string
}

type AttackPath struct {
	Steps    []AttackStep
	Weight   float64
	Risk     int
	Platform string
}

type AttackStep struct {
	Plugin string
	Args   map[string]string
	Risk   int
	Reason string
}

type AgentContext struct {
	OS       string
	Arch     string
	User     string
	Hostname string
	IsAdmin  bool
	PID      int
	Risk     RiskProfile
	Plugins  map[string]Plugin
	Engines  map[string]Engine
	Bridges  map[string]Bridge
	Send     func(Result)
}

// ── Registry ─────────────────────────────────────────────────────────────────

var (
	registryMu sync.Mutex
	plugins    []Plugin
	engines    []Engine
	bridges    []Bridge
)

func Register(p Plugin) {
	registryMu.Lock()
	defer registryMu.Unlock()
	plugins = append(plugins, p)
}

func RegisterEngine(e Engine) {
	registryMu.Lock()
	defer registryMu.Unlock()
	engines = append(engines, e)
}

func RegisterBridge(b Bridge) {
	registryMu.Lock()
	defer registryMu.Unlock()
	bridges = append(bridges, b)
}

// LoadPlugins filters registered plugins by current platform and returns them.
func LoadPlugins() []Plugin {
	registryMu.Lock()
	defer registryMu.Unlock()

	var loaded []Plugin
	os := runtime.GOOS
	for _, p := range plugins {
		if matchPlatform(p.Platform(), os) {
			loaded = append(loaded, p)
		}
	}
	return loaded
}

func LoadEngines() []Engine {
	registryMu.Lock()
	defer registryMu.Unlock()
	return append([]Engine{}, engines...)
}

func LoadBridges() []Bridge {
	registryMu.Lock()
	defer registryMu.Unlock()
	return append([]Bridge{}, bridges...)
}

func matchPlatform(platforms []string, os string) bool {
	for _, p := range platforms {
		if p == "*" || strings.EqualFold(p, os) {
			return true
		}
	}
	return false
}

func FindPlugin(name string, ctx *AgentContext) (Plugin, error) {
	if p, ok := ctx.Plugins[name]; ok {
		return p, nil
	}
	return nil, fmt.Errorf("plugin %q not found", name)
}

// FindByTag returns all loaded plugins that carry the given tag.
func FindByTag(tag string, ctx *AgentContext) []Plugin {
	var out []Plugin
	for _, p := range ctx.Plugins {
		for _, t := range p.Tags() {
			if strings.EqualFold(t, tag) {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// ValidateOptions checks that all required options are present in args.
func ValidateOptions(p Plugin, args map[string]string) error {
	for _, opt := range p.Options() {
		if opt.Required {
			found := false
			for k := range args {
				if strings.EqualFold(k, opt.Name) {
					found = true
					break
				}
			}
			if !found && opt.Default == nil {
				return fmt.Errorf("plugin %s: required option %q not set", p.Name(), opt.Name)
			}
		}
	}
	return nil
}
