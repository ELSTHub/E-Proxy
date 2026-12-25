package proxy

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// tunnel proxies bytes bidirectionally between client and upstream, applying
// the effective rate limit and returning byte counts for each direction. When
// ttl > 0 the tunnel is closed after that duration (session lifetime).
func tunnel(srv *Server, client, upstream net.Conn, srcIP, username string, userKbps int, ttl time.Duration) (bytesIn, bytesOut int64) {
	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup

	pipe := func(dst, src net.Conn, counter *int64) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if lim := srv.rateLimiter(); lim != nil {
					if werr := lim.Wait(ctx, srcIP, username, userKbps, n); werr != nil {
						done <- result{err: werr}
						return
					}
				}
				wn, werr := dst.Write(buf[:n])
				atomic.AddInt64(counter, int64(wn))
				if werr != nil {
					done <- result{err: werr}
					return
				}
			}
			if err != nil {
				done <- result{err: err}
				return
			}
		}
	}

	wg.Add(2)
	// client -> upstream is upload (bytesOut); upstream -> client is download (bytesIn).
	go pipe(upstream, client, &bytesOut)
	go pipe(client, upstream, &bytesIn)

	var timer *time.Timer
	if ttl > 0 {
		timer = time.AfterFunc(ttl, func() {
			done <- result{err: errSessionExpired}
			cancel()
			_ = client.SetDeadline(time.Now())
			_ = upstream.SetDeadline(time.Now())
		})
	}

	<-done
	cancel()
	if timer != nil {
		timer.Stop()
	}
	// Give the peer a short grace period to flush, then force close.
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	_ = upstream.SetDeadline(time.Now().Add(2 * time.Second))
	_ = client.Close()
	_ = upstream.Close()
	wg.Wait()

	return bytesIn, bytesOut
}

var errSessionExpired = &sessionError{}

type sessionError struct{}

func (e *sessionError) Error() string { return "session expired" }
