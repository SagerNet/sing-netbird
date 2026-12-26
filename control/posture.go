package control

import "net/netip"

type Checks struct {
	Processes  []string
	Challenges []CertificateChallenge
}

type CertificateChallenge struct {
	Nonce          []byte
	CACertificates []string
}

type Posture struct {
	NetworkAddresses  []netip.Prefix
	RunningProcesses  []string
	CertificateProofs []CertificateProof
}

type CertificateProof struct {
	Nonce              []byte
	Chain              [][]byte
	SignatureAlgorithm string
	Signature          []byte
}
