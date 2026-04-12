package core

import (
	"os"
	"os/user"
	"runtime"
)

type SysInfo struct {
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Hostname string `json:"hostname"`
	User     string `json:"user"`
	PID      int    `json:"pid"`
	NumCPU   int    `json:"num_cpu"`
}

func CollectSysInfo() SysInfo {
	hostname, _ := os.Hostname()
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}

	return SysInfo{
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Hostname: hostname,
		User:     username,
		PID:      os.Getpid(),
		NumCPU:   runtime.NumCPU(),
	}
}
