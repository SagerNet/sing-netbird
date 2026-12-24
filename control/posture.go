package control

import "net/netip"

type Checks struct {
	Processes []string
}

type Posture struct {
	NetworkAddresses []netip.Prefix
	RunningProcesses []string
}
