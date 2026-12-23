package recon

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"holoflux/core"
)

func init() {
	core.Register(&Network{})
}

// Network collects active connections, listening ports, ARP table, and routing info.
type Network struct {
	ctx *core.AgentContext
}

func (n *Network) Name() string              { return "network" }
func (n *Network) Category() string           { return "recon" }
func (n *Network) Tags() []string             { return []string{"recon", "safe", "default"} }
func (n *Network) Platform() []string         { return []string{"*"} }
func (n *Network) RequiresPrivilege() string  { return "none" }
func (n *Network) RiskLevel() int             { return 1 }
func (n *Network) Dependencies() []string     { return nil }

func (n *Network) Options() []core.Option {
	return []core.Option{
		{Name: "SECTION", Type: "string", Default: "all",
			Description: "which info to collect: all/connections/listeners/arp/routes"},
		{Name: "RESOLVE", Type: "bool", Default: false,
			Description: "resolve hostnames (slower, more visible)", Group: "advanced"},
	}
}

func (n *Network) Init(ctx *core.AgentContext) error {
	n.ctx = ctx
	return nil
}

func (n *Network) Execute(args map[string]string) (core.Result, error) {
	section := "all"
	if s, ok := args["SECTION"]; ok && s != "" {
		section = strings.ToLower(s)
	}

	resolve := false
	if r, ok := args["RESOLVE"]; ok && strings.EqualFold(r, "true") {
		resolve = true
	}

	var sb strings.Builder

	switch runtime.GOOS {
	case "windows":
		n.collectWindows(&sb, section, resolve)
	case "linux":
		n.collectLinux(&sb, section, resolve)
	case "darwin":
		n.collectDarwin(&sb, section, resolve)
	default:
		return core.Result{Error: "unsupported platform"}, nil
	}

	return core.Result{
		Success: true,
		Output:  sb.String(),
	}, nil
}

func (n *Network) Cleanup() error { return nil }

// ── Windows ─────────────────────────────────────────────────────────────────

func (n *Network) collectWindows(sb *strings.Builder, section string, resolve bool) {
	if section == "all" || section == "connections" || section == "listeners" {
		sb.WriteString("=== CONNECTIONS & LISTENERS ===\n")
		args := []string{"-ano"}
		if !resolve {
			args = append(args, "-n")
		}
		if out, err := exec.Command("netstat", args...).Output(); err == nil {
			sb.Write(out)
		}
		sb.WriteString("\n")
	}

	if section == "all" || section == "arp" {
		sb.WriteString("=== ARP TABLE ===\n")
		if out, err := exec.Command("arp", "-a").Output(); err == nil {
			sb.Write(out)
		}
		sb.WriteString("\n")
	}

	if section == "all" || section == "routes" {
		sb.WriteString("=== ROUTES ===\n")
		if out, err := exec.Command("route", "print").Output(); err == nil {
			sb.Write(out)
		}
		sb.WriteString("\n")
	}
}

// ── Linux ───────────────────────────────────────────────────────────────────

func (n *Network) collectLinux(sb *strings.Builder, section string, resolve bool) {
	if section == "all" || section == "connections" || section == "listeners" {
		sb.WriteString("=== CONNECTIONS & LISTENERS ===\n")
		// Try ss first (modern), fallback to netstat
		args := []string{"-tunap"}
		if !resolve {
			args = append(args, "-n")
		}
		if out, err := exec.Command("ss", args...).Output(); err == nil {
			sb.Write(out)
		} else if out2, err2 := exec.Command("netstat", append([]string{"-tunap"}, args[1:]...)...).Output(); err2 == nil {
			sb.Write(out2)
		} else {
			// Last resort: read /proc/net/tcp directly
			sb.WriteString(n.readProcNet())
		}
		sb.WriteString("\n")
	}

	if section == "all" || section == "arp" {
		sb.WriteString("=== ARP TABLE ===\n")
		if out, err := exec.Command("ip", "neigh", "show").Output(); err == nil {
			sb.Write(out)
		} else if out2, err2 := exec.Command("arp", "-a").Output(); err2 == nil {
			sb.Write(out2)
		}
		sb.WriteString("\n")
	}

	if section == "all" || section == "routes" {
		sb.WriteString("=== ROUTES ===\n")
		if out, err := exec.Command("ip", "route", "show").Output(); err == nil {
			sb.Write(out)
		} else if out2, err2 := exec.Command("route", "-n").Output(); err2 == nil {
			sb.Write(out2)
		}
		sb.WriteString("\n")
	}
}

func (n *Network) readProcNet() string {
	var sb strings.Builder
	for _, proto := range []string{"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp"} {
		if out, err := exec.Command("cat", proto).Output(); err == nil {
			sb.WriteString(fmt.Sprintf("--- %s ---\n", proto))
			sb.Write(out)
		}
	}
	return sb.String()
}

// ── macOS ───────────────────────────────────────────────────────────────────

func (n *Network) collectDarwin(sb *strings.Builder, section string, resolve bool) {
	if section == "all" || section == "connections" || section == "listeners" {
		sb.WriteString("=== CONNECTIONS & LISTENERS ===\n")
		args := []string{"-an"}
		if out, err := exec.Command("netstat", args...).Output(); err == nil {
			sb.Write(out)
		}
		sb.WriteString("\n")
	}

	if section == "all" || section == "arp" {
		sb.WriteString("=== ARP TABLE ===\n")
		if out, err := exec.Command("arp", "-a").Output(); err == nil {
			sb.Write(out)
		}
		sb.WriteString("\n")
	}

	if section == "all" || section == "routes" {
		sb.WriteString("=== ROUTES ===\n")
		if out, err := exec.Command("netstat", "-rn").Output(); err == nil {
			sb.Write(out)
		}
		sb.WriteString("\n")
	}
}
