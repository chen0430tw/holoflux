package core

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
)

// ── Plugin Interface ─────────────────────────────────────────────────────────

type Plugin interface {
	Name() string
	Category() string        // recon/privesc/persist/lateral/creds/evasion/kernel/exfil/frenzy
	Platform() []string      // ["windows"] / ["linux"] / ["darwin"] / ["*"]
	RequiresPrivilege() string // "none" / "admin" / "system" / "root"
	RiskLevel() int          // 1-5
	Dependencies() []string  // other plugin names required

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
