//go:build !linux || android

package netbird

func systemIPv6Available() bool {
	return true
}
