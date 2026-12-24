package management

import (
	"context"
	"errors"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const peerLoginExpiredSubstring = "peer login has expired"

var (
	ErrPermissionDenied         = E.New("management permission denied")
	ErrPeerLoginExpired         = E.New("peer login has expired")
	ErrNotSupported             = E.New("operation not supported by management server")
	ErrMissingAuth              = E.New("login required, but the management server provides no interactive login")
	ErrNoPendingChallenge       = E.New("no pending authentication challenge")
	ErrChallengeCanceled        = E.New("authentication challenge canceled")
	ErrUnexpectedEnvelopeFormat = E.New("unexpected component network map envelope")
)

func IsPermissionDenied(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrPermissionDenied) || errors.Is(err, ErrPeerLoginExpired) {
		return true
	}
	s, ok := status.FromError(err)
	return ok && s.Code() == codes.PermissionDenied
}

func IsPeerLoginExpired(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrPeerLoginExpired) {
		return true
	}
	s, ok := status.FromError(err)
	return ok && s.Code() == codes.PermissionDenied && strings.Contains(s.Message(), peerLoginExpiredSubstring)
}

func IsAuthError(err error) bool {
	if err == nil {
		return false
	}
	if IsPermissionDenied(err) || errors.Is(err, ErrMissingAuth) || errors.Is(err, ErrChallengeCanceled) {
		return true
	}
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	switch s.Code() {
	case codes.PermissionDenied, codes.InvalidArgument, codes.Unauthenticated, codes.FailedPrecondition:
		return true
	default:
		return false
	}
}

func IsNotSupported(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNotSupported) {
		return true
	}
	s, ok := status.FromError(err)
	return ok && (s.Code() == codes.NotFound || s.Code() == codes.Unimplemented)
}

func classifyGRPCError(err error) error {
	if err == nil {
		return nil
	}
	s, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch s.Code() {
	case codes.PermissionDenied:
		if strings.Contains(s.Message(), peerLoginExpiredSubstring) {
			return E.Cause1(ErrPeerLoginExpired, err)
		}
		return E.Cause1(ErrPermissionDenied, err)
	case codes.NotFound, codes.Unimplemented:
		return E.Cause1(ErrNotSupported, err)
	default:
		return err
	}
}

func isRetryableError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if IsAuthError(err) || IsNotSupported(err) {
		return false
	}
	s, ok := status.FromError(err)
	if !ok {
		return !E.IsClosedOrCanceled(err)
	}
	switch s.Code() {
	case codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted, codes.Aborted, codes.Internal, codes.Canceled:
		return true
	default:
		return false
	}
}
