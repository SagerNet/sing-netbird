//go:build !darwin && !linux && !windows

package netbird

import "runtime"

func readSystemVersion() systemVersion {
	return systemVersion{kernel: runtime.GOOS, os: runtime.GOOS}
}
