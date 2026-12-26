package posture

import (
	"cmp"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const CheckInterval = time.Minute

type Options struct {
	Logger    logger.ContextLogger
	PublicKey func() key.Public
	Host      underlay.Host
	Time      func() time.Time
}

type Collector struct {
	options Options

	access         sync.Mutex
	processes      []string
	processesError bool
	challenges     []*challenge
	challenged     chan struct{}

	proveAccess sync.Mutex
}

type challenge struct {
	control.CertificateChallenge
	proof   *control.CertificateProof
	warning string
}

func NewCollector(options Options) *Collector {
	return &Collector{
		options:    options,
		challenged: make(chan struct{}, 1),
	}
}

func (c *Collector) SetChecks(checks control.Checks) {
	processes := slices.Clone(checks.Processes)
	slices.Sort(processes)
	processes = slices.Compact(processes)
	requests := common.Filter(checks.Challenges, func(request control.CertificateChallenge) bool {
		return len(request.Nonce) == nonceLen
	})
	for index, request := range requests {
		roots := slices.Clone(request.CACertificates)
		slices.Sort(roots)
		requests[index].CACertificates = slices.Compact(roots)
	}
	slices.SortFunc(requests, func(first, second control.CertificateChallenge) int {
		return cmp.Or(slices.Compare(first.CACertificates, second.CACertificates), slices.Compare(first.Nonce, second.Nonce))
	})
	requests = slices.CompactFunc(requests, func(first, second control.CertificateChallenge) bool {
		return slices.Equal(first.CACertificates, second.CACertificates) && slices.Equal(first.Nonce, second.Nonce)
	})

	c.access.Lock()
	defer c.access.Unlock()
	if len(processes) > 0 && !slices.Equal(c.processes, processes) {
		if c.options.Host.RunningProcesses != nil {
			c.options.Logger.Info("management checks for running processes: ", strings.Join(processes, ", "))
		} else {
			c.options.Logger.Warn("management checks for running processes, which is not supported on this platform: ", strings.Join(processes, ", "))
		}
	}
	c.processes = processes
	if len(requests) > 0 && len(c.challenges) == 0 && len(c.options.Host.ClientCertificates) == 0 {
		c.options.Logger.Warn("management checks for client certificates, but none are configured")
	}
	challenges := common.Map(requests, c.challengeFor)
	if slices.Equal(c.challenges, challenges) {
		return
	}
	c.challenges = challenges
	select {
	case c.challenged <- struct{}{}:
	default:
	}
}

func (c *Collector) challengeFor(request control.CertificateChallenge) *challenge {
	var previous *challenge
	for _, current := range c.challenges {
		if !slices.Equal(current.CACertificates, request.CACertificates) {
			continue
		}
		if slices.Equal(current.Nonce, request.Nonce) {
			return current
		}
		previous = current
	}
	current := &challenge{CertificateChallenge: request}
	if previous != nil {
		current.warning = previous.warning
		if previous.proof != nil && nonceAcceptedAlongside(previous.proof.Nonce, current.Nonce) {
			current.proof = previous.proof
		}
	}
	return current
}

func (c *Collector) Collect(ctx context.Context) *control.Posture {
	c.access.Lock()
	processes := c.processes
	var proofs []control.CertificateProof
	for _, current := range c.challenges {
		if current.proof != nil && !slices.ContainsFunc(proofs, func(it control.CertificateProof) bool {
			return slices.Equal(it.Nonce, current.proof.Nonce) && sameProof(it, *current.proof)
		}) {
			proofs = append(proofs, *current.proof)
		}
	}
	c.access.Unlock()

	result := &control.Posture{CertificateProofs: proofs}
	interfaces, err := c.options.Host.Interfaces(ctx)
	if err != nil {
		c.options.Logger.WarnContext(ctx, E.Cause(err, "list interfaces"))
	}
	result.NetworkAddresses = networkAddresses(interfaces)
	if len(processes) == 0 || c.options.Host.RunningProcesses == nil {
		return result
	}
	running, err := c.options.Host.RunningProcesses(ctx, processes)
	if ctx.Err() != nil {
		return result
	}
	c.access.Lock()
	defer c.access.Unlock()
	if err != nil {
		if !c.processesError {
			c.options.Logger.WarnContext(ctx, E.Cause(err, "query running processes"))
		}
		c.processesError = true
		return result
	}
	c.processesError = false
	result.RunningProcesses = common.Filter(processes, func(it string) bool { return slices.Contains(running, it) })
	return result
}

func (c *Collector) ChecksProcesses() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return len(c.processes) > 0 && c.options.Host.RunningProcesses != nil
}

func Equal(delivered *control.Posture, current *control.Posture) bool {
	return slices.Equal(networks(delivered.NetworkAddresses), networks(current.NetworkAddresses)) &&
		slices.Equal(delivered.RunningProcesses, current.RunningProcesses) &&
		slices.EqualFunc(delivered.CertificateProofs, current.CertificateProofs, sameProof)
}

func (c *Collector) ProveCertificates(ctx context.Context, onChanged func()) {
	if len(c.options.Host.ClientCertificates) == 0 {
		return
	}
	for {
		var retry <-chan time.Time
		if len(c.unanswered()) > 0 {
			done := make(chan struct{})
			go func() {
				defer close(done)
				if c.prove(ctx) {
					onChanged()
				}
			}()
			select {
			case <-done:
			case <-ctx.Done():
				return
			}
			if len(c.unanswered()) > 0 {
				retry = time.After(CheckInterval)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-c.challenged:
		case <-retry:
		}
	}
}

func (c *Collector) unanswered() []*challenge {
	c.access.Lock()
	defer c.access.Unlock()
	return common.Filter(c.challenges, func(it *challenge) bool {
		return it.proof == nil || !slices.Equal(it.proof.Nonce, it.Nonce)
	})
}

func (c *Collector) prove(ctx context.Context) bool {
	if !c.proveAccess.TryLock() {
		return false
	}
	defer c.proveAccess.Unlock()
	pending := c.unanswered()
	var (
		sourceErrors []error
		changed      bool
	)
	for _, source := range c.options.Host.ClientCertificates {
		if len(pending) == 0 || ctx.Err() != nil {
			break
		}
		identities, intermediates, err := source()
		if err != nil {
			sourceErrors = append(sourceErrors, err)
			continue
		}
		if len(identities) == 0 {
			continue
		}
		pending = common.Filter(pending, func(current *challenge) bool {
			proof, err := c.answer(ctx, identities, intermediates, current)
			c.access.Lock()
			defer c.access.Unlock()
			if ctx.Err() != nil || !slices.Contains(c.challenges, current) {
				return false
			}
			if err != nil {
				sourceErrors = append(sourceErrors, err)
			}
			if proof == nil {
				return true
			}
			current.proof = proof
			current.warning = ""
			changed = true
			return false
		})
	}
	c.access.Lock()
	defer c.access.Unlock()
	if ctx.Err() != nil {
		return false
	}
	warning := "no usable client certificate chains to the certificate authorities required by management"
	sourceError := E.Errors(sourceErrors...)
	if sourceError != nil {
		warning = E.Cause(sourceError, warning).Error()
	}
	for _, current := range pending {
		if !slices.Contains(c.challenges, current) {
			continue
		}
		if sourceError == nil && current.proof != nil {
			current.proof = nil
			changed = true
		}
		if current.warning != warning {
			current.warning = warning
			c.options.Logger.WarnContext(ctx, warning)
		}
	}
	return changed
}

func (c *Collector) answer(ctx context.Context, identities []tls.Certificate, intermediates []*x509.Certificate, request *challenge) (*control.CertificateProof, error) {
	roots := x509.NewCertPool()
	for _, certificate := range request.CACertificates {
		roots.AppendCertsFromPEM([]byte(certificate))
	}
	now := time.Now()
	if c.options.Time != nil {
		now = c.options.Time()
	}
	var signErrors []error
	for _, identity := range identities {
		signer, isSigner := identity.PrivateKey.(crypto.Signer)
		if !isSigner {
			continue
		}
		chain, err := verifiedChain(identity, intermediates, roots, now)
		if err != nil {
			continue
		}
		c.access.Lock()
		active := slices.Contains(c.challenges, request)
		c.access.Unlock()
		if !active || ctx.Err() != nil {
			return nil, nil
		}
		algorithm, signature, err := signProof(signer, request.Nonce, c.options.PublicKey())
		if err != nil {
			signErrors = append(signErrors, E.Cause(err, "sign with client certificate"))
			continue
		}
		return &control.CertificateProof{
			Nonce:              request.Nonce,
			Chain:              chain,
			SignatureAlgorithm: algorithm,
			Signature:          signature,
		}, nil
	}
	return nil, E.Errors(signErrors...)
}
