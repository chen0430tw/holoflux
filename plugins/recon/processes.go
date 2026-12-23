package recon

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"holoflux/core"
)

func init() {
	core.Register(&Processes{})
}

// Processes enumerates running processes with PID, name, command line, and parent PID.
type Processes struct {
	ctx *core.AgentContext
}

func (p *Processes) Name() string              { return "processes" }
func (p *Processes) Category() string           { return "recon" }
func (p *Processes) Tags() []string             { return []string{"recon", "safe", "default"} }
func (p *Processes) Platform() []string         { return []string{"*"} }
func (p *Processes) RequiresPrivilege() string  { return "none" }
func (p *Processes) RiskLevel() int             { return 1 }
func (p *Processes) Dependencies() []string     { return nil }

func (p *Processes) Options() []core.Option {
	return []core.Option{
		{Name: "FILTER", Type: "string", Description: "filter process name (substring match)"},
		{Name: "TREE", Type: "bool", Default: false, Description: "show parent-child tree", Group: "advanced"},
	}
}

func (p *Processes) Init(ctx *core.AgentContext) error {
	p.ctx = ctx
	return nil
}

func (p *Processes) Execute(args map[string]string) (core.Result, error) {
	var out string
	var err error

	switch runtime.GOOS {
	case "windows":
		out, err = p.windowsProcesses()
	case "linux":
		out, err = p.linuxProcesses()
	case "darwin":
		out, err = p.darwinProcesses()
	default:
		return core.Result{Error: "unsupported platform"}, nil
	}

	if err != nil {
		return core.Result{Error: err.Error()}, nil
	}

	// Apply filter
	if filter, ok := args["FILTER"]; ok && filter != "" {
		var filtered []string
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(strings.ToLower(line), strings.ToLower(filter)) {
				filtered = append(filtered, line)
			}
		}
		out = strings.Join(filtered, "\n")
	}

	return core.Result{
		Success: true,
		Output:  out,
	}, nil
}

func (p *Processes) Cleanup() error { return nil }

func (p *Processes) windowsProcesses() (string, error) {
	// wmic: PID, Name, CommandLine, ParentProcessId
	cmd := exec.Command("wmic", "process", "get",
		"ProcessId,Name,CommandLine,ParentProcessId", "/format:csv")
	out, err := cmd.Output()
	if err != nil {
		// Fallback: tasklist
		cmd2 := exec.Command("tasklist", "/V", "/FO", "CSV")
		out2, err2 := cmd2.Output()
		if err2 != nil {
			return "", fmt.Errorf("wmic: %v, tasklist: %v", err, err2)
		}
		return string(out2), nil
	}
	return string(out), nil
}

func (p *Processes) linuxProcesses() (string, error) {
	// ps with full format
	cmd := exec.Command("ps", "auxww")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (p *Processes) darwinProcesses() (string, error) {
	cmd := exec.Command("ps", "auxww")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}
