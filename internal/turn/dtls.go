package turn

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"

	E "github.com/sagernet/sing/common/exceptions"

	"github.com/pion/dtls/v3"
	dtlsnet "github.com/pion/dtls/v3/pkg/net"
)

func dtlsClient(ctx context.Context, conn net.Conn, config *tls.Config) (net.Conn, error) {
	client, err := dtls.ClientWithOptions(dtlsnet.PacketConnFromConn(conn), conn.RemoteAddr(),
		dtls.WithServerName(config.ServerName),
		// pion v3.1.5 verifies against the system time, and accepts any host if ServerName is an IP address.
		dtls.WithInsecureSkipVerify(true),
		dtls.WithVerifyPeerCertificate(func(rawCertificates [][]byte, _ [][]*x509.Certificate) error {
			return verifyCertificate(config, rawCertificates)
		}),
	)
	if err != nil {
		return nil, err
	}
	// pion interrupts a pending read by its deadline only, which not every detour supports.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err = client.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return client, nil
}

func verifyCertificate(config *tls.Config, rawCertificates [][]byte) error {
	if config.InsecureSkipVerify {
		return nil
	}
	certificates := make([]*x509.Certificate, len(rawCertificates))
	for i, raw := range rawCertificates {
		certificate, err := x509.ParseCertificate(raw)
		if err != nil {
			return E.Cause(err, "parse server certificate")
		}
		certificates[i] = certificate
	}
	options := x509.VerifyOptions{
		Roots:         config.RootCAs,
		DNSName:       config.ServerName,
		Intermediates: x509.NewCertPool(),
	}
	if config.Time != nil {
		options.CurrentTime = config.Time()
	}
	for _, certificate := range certificates[1:] {
		options.Intermediates.AddCert(certificate)
	}
	_, err := certificates[0].Verify(options)
	return err
}
