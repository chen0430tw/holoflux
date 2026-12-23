package recon

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"holoflux/core"
)

func init() {
	core.Register(&Files{})
}

// Files searches for sensitive files: passwords, keys, configs, credentials.
type Files struct {
	ctx *core.AgentContext
}

func (f *Files) Name() string              { return "files" }
func (f *Files) Category() string           { return "recon" }
func (f *Files) Tags() []string             { return []string{"recon", "safe", "creds"} }
func (f *Files) Platform() []string         { return []string{"*"} }
func (f *Files) RequiresPrivilege() string  { return "none" }
func (f *Files) RiskLevel() int             { return 1 }
func (f *Files) Dependencies() []string     { return nil }

func (f *Files) Options() []core.Option {
	return []core.Option{
		{Name: "ROOT", Type: "path", Description: "root directory to search (default: home dir)"},
		{Name: "PATTERNS", Type: "string", Default: "default",
			Description: "comma-separated file patterns, or 'default' for built-in sensitive file list"},
		{Name: "MAX_DEPTH", Type: "int", Default: 5,
			Description: "max directory depth", Group: "advanced"},
		{Name: "MAX_FILES", Type: "int", Default: 500,
			Description: "max files to return", Group: "advanced"},
	}
}

func (f *Files) Init(ctx *core.AgentContext) error {
	f.ctx = ctx
	return nil
}

func (f *Files) Execute(args map[string]string) (core.Result, error) {
	root := f.defaultRoot()
	if r, ok := args["ROOT"]; ok && r != "" {
		root = r
	}

	patterns := defaultPatterns()
	if p, ok := args["PATTERNS"]; ok && p != "" && p != "default" {
		patterns = strings.Split(p, ",")
		for i := range patterns {
			patterns[i] = strings.TrimSpace(patterns[i])
		}
	}

	maxDepth := 5
	maxFiles := 500

	var found []string
	baseDepth := strings.Count(filepath.Clean(root), string(os.PathSeparator))

	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // skip permission errors
		}
		if len(found) >= maxFiles {
			return filepath.SkipAll
		}

		// Depth check
		depth := strings.Count(filepath.Clean(path), string(os.PathSeparator)) - baseDepth
		if depth > maxDepth {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if info.IsDir() {
			// Skip well-known heavy directories
			name := strings.ToLower(info.Name())
			for _, skip := range []string{"node_modules", ".git", "__pycache__", "vendor", ".cache"} {
				if name == skip {
					return filepath.SkipDir
				}
			}
			return nil
		}

		// Match against patterns
		name := strings.ToLower(info.Name())
		for _, pat := range patterns {
			matched, _ := filepath.Match(strings.ToLower(pat), name)
			if matched || strings.Contains(name, strings.ToLower(pat)) {
				size := info.Size()
				found = append(found, fmt.Sprintf("%s  (%s)", path, humanSize(size)))
				break
			}
		}
		return nil
	})

	if len(found) == 0 {
		return core.Result{
			Success: true,
			Output:  fmt.Sprintf("No sensitive files found under %s (searched %d patterns)", root, len(patterns)),
		}, nil
	}

	return core.Result{
		Success: true,
		Output:  fmt.Sprintf("Found %d sensitive files under %s:\n%s", len(found), root, strings.Join(found, "\n")),
	}, nil
}

func (f *Files) Cleanup() error { return nil }

func (f *Files) defaultRoot() string {
	home, err := os.UserHomeDir()
	if err != nil {
		if runtime.GOOS == "windows" {
			return `C:\Users`
		}
		return "/home"
	}
	return home
}

func defaultPatterns() []string {
	return []string{
		// Credentials & secrets
		"*.pem", "*.key", "*.p12", "*.pfx", "*.jks",
		"id_rsa", "id_ed25519", "id_ecdsa",
		"*.ppk", // PuTTY
		"credentials", "credentials.json", "credentials.xml",
		".env", ".env.local", ".env.production",
		"*.kdbx", "*.kdb", // KeePass
		"*.keychain", "*.keychain-db",
		// Config files that may contain secrets
		"wp-config.php",
		"web.config",
		"application.yml", "application.properties",
		"appsettings.json",
		"database.yml",
		"config.json", "config.yaml", "config.toml",
		".npmrc", ".pypirc",
		".docker/config.json",
		".aws/credentials",
		".azure/accessTokens.json",
		".gcloud/credentials.db",
		"kubeconfig",
		// History & logs
		".bash_history", ".zsh_history",
		".mysql_history", ".psql_history",
		// Network
		"*.pcap", "*.pcapng",
		// Database
		"*.sqlite", "*.db",
	}
}

func humanSize(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%c", float64(b)/float64(div), "KMGTPE"[exp])
}
