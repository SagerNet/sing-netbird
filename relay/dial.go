package relay

import (
	"context"
	"errors"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type dialAttemptResult struct {
	conn     transportConn
	protocol string
	err      error
}

func dialTransport(
	ctx context.Context,
	log logger.ContextLogger,
	timeout time.Duration,
	address string,
	serverName string,
	dialers []transportDialer,
) (transportConn, error) {
	raceCtx, cancelRace := context.WithCancel(ctx)
	results := make(chan dialAttemptResult, len(dialers))

	for _, d := range dialers {
		go func() {
			attemptCtx, cancel := context.WithTimeout(raceCtx, timeout)
			defer cancel()
			log.DebugContext(ctx, "dialing relay ", address, " via ", d.Protocol())
			conn, err := d.Dial(attemptCtx, address, serverName)
			results <- dialAttemptResult{conn: conn, protocol: d.Protocol(), err: err}
		}()
	}

	errsByProto := make(map[string]error, len(dialers))
	remaining := len(dialers)
	for remaining > 0 {
		res := <-results
		remaining--
		if res.err != nil {
			if !errors.Is(res.err, context.Canceled) {
				log.DebugContext(ctx, "relay dial via ", res.protocol, " failed: ", res.err)
				errsByProto[res.protocol] = E.Cause(res.err, res.protocol)
			}
			continue
		}
		log.DebugContext(ctx, "connected to relay ", address, " via ", res.protocol)
		cancelRace()
		if remaining > 0 {
			go func() {
				for range remaining {
					extra := <-results
					if extra.conn != nil {
						_ = extra.conn.Close()
					}
				}
			}()
		}
		return res.conn, nil
	}
	cancelRace()

	ordered := make([]error, 0, len(errsByProto))
	for _, d := range dialers {
		if err, ok := errsByProto[d.Protocol()]; ok {
			ordered = append(ordered, err)
		}
	}
	if len(ordered) == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, E.New("no relay transport available")
	}
	return nil, E.Errors(ordered...)
}
