package config

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultPort       = 8765
	DBName            = "board.db"
	OperatorTokenFile = "operator.token"
	ServerLockFile    = "server.lock"
)

// DefaultDataDir returns the default application directory (~/appdata/interoffice),
// overridable via INTEROFFICE_DATA_DIR or --data-dir.
func DefaultDataDir() string {
	if env := strings.TrimSpace(os.Getenv("INTEROFFICE_DATA_DIR")); env != "" {
		return ExpandPath(env)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", "appdata", "interoffice")
	}
	return filepath.Join(home, "appdata", "interoffice")
}

func ExpandPath(p string) string {
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
	}
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

type Limits struct {
	MaxBodyBytes             int
	MaxAttachmentsPerMessage int
	MaxPageSize              int
	DefaultPageSize          int
	MaxPageBytes             int
	MaxWaitSeconds           float64
	MaxOpenPolls             int
	MaxPendingWrites         int
	ReaderConns              int
	MaxQueuedReads           int
	ReadQueueTimeout         time.Duration
	MaxReadTimeout           time.Duration
	PollCoalesceDuration     time.Duration
	AuthCacheTTL             time.Duration
	MaxUploadBytes           int64
	MaxConcurrentUploads     int
	MaxStorageFileBytes      int64
	MaxStorageBytes          int64
	MaxDocBytes              int
}

var DefaultLimits = Limits{
	MaxBodyBytes:             64 * 1024,
	MaxAttachmentsPerMessage: 16,
	MaxPageSize:              500,
	DefaultPageSize:          100,
	MaxPageBytes:             4 * 1024 * 1024,
	MaxWaitSeconds:           30.0,
	MaxOpenPolls:             2000,
	MaxPendingWrites:         512,
	ReaderConns:              4,
	MaxQueuedReads:           1000,
	ReadQueueTimeout:         15 * time.Second,
	MaxReadTimeout:           10 * time.Second,
	PollCoalesceDuration:     150 * time.Millisecond,
	AuthCacheTTL:             30 * time.Second,
	MaxUploadBytes:           50 * 1024 * 1024,
	MaxConcurrentUploads:     4,
	MaxStorageFileBytes:      512 * 1024 * 1024,
	MaxStorageBytes:          5 * 1024 * 1024 * 1024,
	MaxDocBytes:              256 * 1024,
}

// ResolveHost resolves special host aliases like "tailscale" into a concrete bind address.
func ResolveHost(host string) (string, error) {
	if strings.EqualFold(host, "tailscale") || strings.EqualFold(host, "ts") {
		ip, err := DetectTailscaleIP()
		if err != nil {
			return "", fmt.Errorf("resolve tailscale address: %w", err)
		}
		return ip, nil
	}
	return host, nil
}

// IsLoopbackOrTailscale returns true for loopback or CGNAT Tailscale addresses (100.64.0.0/10, fd7a:115c:a1e0::/48).
func IsLoopbackOrTailscale(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	return isTailscaleIP(ip)
}

func isTailscaleIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10 (RFC 6598 CGNAT range used by Tailscale)
		return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
	}
	// fd7a:115c:a1e0::/48 (Tailscale IPv6 ULA prefix)
	if len(ip) == net.IPv6len {
		return ip[0] == 0xfd && ip[1] == 0x7a && ip[2] == 0x11 && ip[3] == 0x5c && ip[4] == 0xa1 && ip[5] == 0xe0
	}
	return false
}

// DetectTailscaleIP returns the host's Tailscale IPv4 address using local network interfaces,
// falling back to `tailscale ip -4` if available.
func DetectTailscaleIP() (string, error) {
	// Prefer local interface scan (fast, works without spawning a subprocess).
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				var ip net.IP
				switch v := addr.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip != nil && ip.To4() != nil && isTailscaleIP(ip) {
					return ip.To4().String(), nil
				}
			}
		}
	}
	// Fallback to the `tailscale` CLI if installed.
	out, err := exec.Command("tailscale", "ip", "-4").Output()
	if err == nil {
		line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
		if ip := net.ParseIP(line); ip != nil {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("no Tailscale IPv4 address found (is Tailscale connected?)")
}
