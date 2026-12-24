package netbird

import (
	"runtime"
	"sync"

	"github.com/sagernet/sing-netbird/control"
)

const netbirdVersion = "0.85.0"

type systemVersion struct {
	kernel        string
	kernelVersion string
	os            string
	osVersion     string
}

var currentSystemVersion = sync.OnceValue(readSystemVersion)

func buildSystemMeta(options Options, pqMode control.PQMode, disableIPv6 bool) control.SystemMeta {
	system := currentSystemVersion()
	uiVersion := options.AppName
	if uiVersion != "" && options.AppVersion != "" {
		uiVersion += "/" + options.AppVersion
	}
	return control.SystemMeta{
		Hostname:       options.Hostname,
		GoOS:           runtime.GOOS,
		Kernel:         system.kernel,
		Platform:       runtime.GOARCH,
		OS:             system.os,
		NetBirdVersion: netbirdVersion,
		UIVersion:      uiVersion,
		KernelVersion:  system.kernelVersion,
		OSVersion:      system.osVersion,
		Flags: control.ClientFlags{
			DisableIPv6:    disableIPv6,
			PQMLKEMEnabled: pqMode.Enabled(),
			PQMLKEMStrict:  pqMode.Strict(),
		},
	}
}
