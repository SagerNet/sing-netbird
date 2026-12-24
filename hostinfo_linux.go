package netbird

import (
	"os"
	"runtime"
	"strings"

	"github.com/sagernet/sing/common/shell"

	"golang.org/x/sys/unix"
)

func readSystemVersion() systemVersion {
	version := systemVersion{kernel: "Linux", os: "Linux"}
	var uname unix.Utsname
	if unix.Uname(&uname) == nil {
		version.kernelVersion = unix.ByteSliceToString(uname.Release[:])
	}
	if runtime.GOOS == "android" {
		version.os = "Android"
		output, _ := shell.Exec("/system/bin/getprop", "ro.build.version.release").ReadOutput()
		version.osVersion = strings.TrimSpace(output)
		return version
	}
	content, _ := os.ReadFile("/etc/os-release")
	for line := range strings.Lines(string(content)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		value = strings.Trim(value, `"'`)
		switch name {
		case "NAME":
			version.os = value
		case "VERSION_ID":
			version.osVersion = value
		}
	}
	return version
}
