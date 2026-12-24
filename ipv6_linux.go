//go:build !android

package netbird

import (
	"os"
	"strings"
)

func systemIPv6Available() bool {
	for _, path := range []string{"/proc/sys/net/ipv6/conf/all/disable_ipv6", "/proc/sys/net/ipv6/conf/default/disable_ipv6"} {
		content, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(content)) != "0" {
			return false
		}
	}
	return true
}
