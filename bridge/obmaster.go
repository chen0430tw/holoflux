package bridge

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"runtime"
	"strings"

	"holoflux/core"
)

func init() {
	core.RegisterBridge(&ObMasterBridge{})
}

// ObMasterBridge wraps the ObMaster.exe CLI (D:\ObMaster).
// 68 commands for Windows kernel operations: callbacks, drivers, PTE, tokens, etc.
// Only available on Windows where ObMaster.exe is in PATH or known location.
type ObMasterBridge struct {
	exePath string
}

func (b *ObMasterBridge) Name() string { return "obmaster" }

func (b *ObMasterBridge) Available() bool {
	if runtime.GOOS != "windows" {
		return false
	}
	if b.exePath != "" {
		return true
	}
	// Try known locations
	for _, p := range []string{
		`D:\ObMaster\build\Release\ObMaster.exe`,
		`C:\ObMaster\ObMaster.exe`,
		`ObMaster.exe`,
	} {
		if _, err := exec.LookPath(p); err == nil {
			b.exePath = p
			return true
		}
	}
	// Try PATH
	if p, err := exec.LookPath("ObMaster.exe"); err == nil {
		b.exePath = p
		return true
	}
	return false
}

func (b *ObMasterBridge) Execute(cmd string, args ...string) (string, error) {
	if !b.Available() {
		return "", fmt.Errorf("ObMaster not available on %s", runtime.GOOS)
	}

	fullArgs := append([]string{cmd}, args...)
	c := exec.Command(b.exePath, fullArgs...)
	out, err := c.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("obmaster %s: %w\n%s", cmd, err, out)
	}
	return string(out), nil
}

func (b *ObMasterBridge) ParseResult(output string) (map[string]interface{}, error) {
	// ObMaster ?json mode returns JSON
	if strings.HasPrefix(strings.TrimSpace(output), "{") {
		var result map[string]interface{}
		if err := json.Unmarshal([]byte(output), &result); err == nil {
			return result, nil
		}
	}
	// Fallback: wrap raw text
	return map[string]interface{}{
		"raw": output,
	}, nil
}

// ── Convenience methods for common operations ───────────────────────────────

// DisableNotifyCallbacks removes kernel notify callbacks (PsSetCreateProcessNotify etc.)
func (b *ObMasterBridge) DisableNotifyCallbacks() (string, error) {
	return b.Execute("/ndisable")
}

// DisableObCallbacks removes object callbacks (ObRegisterCallbacks)
func (b *ObMasterBridge) DisableObCallbacks() (string, error) {
	return b.Execute("/obcb", "/disable")
}

// KillCmCallback removes a specific CmRegisterCallback by index
func (b *ObMasterBridge) KillCmCallback(index string) (string, error) {
	return b.Execute("/notify", "registry", "--kill", index)
}

// ElevatePID sets a process token to SYSTEM
func (b *ObMasterBridge) ElevatePID(pid string) (string, error) {
	return b.Execute("/elevate-pid", pid)
}

// ElevateSelf elevates current process to SYSTEM
func (b *ObMasterBridge) ElevateSelf() (string, error) {
	return b.Execute("/elevate-self")
}

// LoadDriver loads a driver via BYOVD
func (b *ObMasterBridge) LoadDriver(path string) (string, error) {
	return b.Execute("/drv-load", path)
}

// NukeDriver force-unloads a driver (clear callbacks + NtUnloadDriver + PnP remove)
func (b *ObMasterBridge) NukeDriver(name string) (string, error) {
	return b.Execute("/nuke-driver", name)
}

// PnpRemove removes a PnP device
func (b *ObMasterBridge) PnpRemove(instanceID string) (string, error) {
	return b.Execute("/pnp-remove", instanceID)
}

// ReadMem reads memory at address
func (b *ObMasterBridge) ReadMem(addr string, size string) (string, error) {
	return b.Execute("/rd8", addr, size)
}

// WriteMem writes to memory address
func (b *ObMasterBridge) WriteMem(addr string, value string) (string, error) {
	return b.Execute("/wr64", addr, value)
}

// ListNotifyCallbacks lists all registered notify callbacks
func (b *ObMasterBridge) ListNotifyCallbacks() (string, error) {
	return b.Execute("/notify", "all", "?json")
}

// ListObCallbacks lists object callbacks
func (b *ObMasterBridge) ListObCallbacks() (string, error) {
	return b.Execute("/obcb", "?json")
}
