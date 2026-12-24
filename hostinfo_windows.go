package netbird

import (
	F "github.com/sagernet/sing/common/format"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func readSystemVersion() systemVersion {
	major, minor, build := windows.RtlGetNtVersionNumbers()
	var revision uint64
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err == nil {
		revision, _, _ = key.GetIntegerValue("UBR")
		_ = key.Close()
	}
	version := F.ToString(major, ".", minor, ".", build, ".", revision)
	return systemVersion{kernel: "windows", kernelVersion: version, os: "Windows", osVersion: version}
}
