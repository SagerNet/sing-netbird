package netbird

import (
	"runtime"

	"golang.org/x/sys/unix"
)

func readSystemVersion() systemVersion {
	osVersion, _ := unix.Sysctl("kern.osproductversion")
	if runtime.GOOS == "ios" {
		return systemVersion{kernel: "iOS", kernelVersion: osVersion, os: "iOS", osVersion: osVersion}
	}
	kernelVersion, _ := unix.Sysctl("kern.osrelease")
	return systemVersion{kernel: "Darwin", kernelVersion: kernelVersion, os: "Darwin", osVersion: osVersion}
}
