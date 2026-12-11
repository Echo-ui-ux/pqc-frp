//go:build linux || darwin || windows

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"
)

var (
	errRelayIdle  = errors.New("relay idle timeout")
	errRelayDrain = errors.New("relay half-close drain timeout")
	errAdmission  = errors.New("established relay limit reached")
)

type limits struct {
	pending, established   int
	handshake, idle, drain time.Duration
}

func (c config) lifecycleLimits() (limits, error) {
	if c.MaxPending < 0 || c.MaxPending > 512 || c.MaxEstablished < 0 || c.MaxEstablished > 4096 ||
		c.HandshakeSeconds < 0 || c.HandshakeSeconds > 60 || c.IdleSeconds < 0 || c.IdleSeconds > 86400 ||
		c.DrainSeconds < 0 || c.DrainSeconds > 3600 {
		return limits{}, errors.New("lifecycle limit out of range")
	}
	l := limits{
		c.MaxPending,
		c.MaxEstablished,
		time.Duration(c.HandshakeSeconds) * time.Second,
		time.Duration(c.IdleSeconds) * time.Second,
		time.Duration(c.DrainSeconds) * time.Second,
	}
	if l.pending == 0 {
		l.pending = 32
	}
	if l.established == 0 {
		l.established = 128
	}
	if l.handshake == 0 {
		l.handshake = 15 * time.Second
	}
	if l.idle == 0 {
		l.idle = 10 * time.Minute
	}
	if l.drain == 0 {
		l.drain = 30 * time.Second
	}
	return l, nil
}

type relayWrite struct {
	dst   net.Conn
	last  *atomic.Int64
	start time.Time
}

func (w relayWrite) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.last.Store(int64(time.Since(w.start)))
	}
	return n, err
}

func relay(ctx context.Context, a, b net.Conn, l limits) error {
	defer a.Close()
	defer b.Close()
	type outcome struct{ err error }
	done := make(chan outcome, 2)
	start := time.Now()
	var last atomic.Int64
	copySide := func(dst, src net.Conn) {
		_, err := io.Copy(relayWrite{dst: dst, last: &last, start: start}, src)
		if err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok {
				err = half.CloseWrite()
			} else {
				err = errors.New("relay connection does not support half-close")
			}
		}
		done <- outcome{err}
	}
	go copySide(a, b)
	go copySide(b, a)
	interval := min(l.idle, l.drain) / 8
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	tick := time.NewTicker(min(interval, time.Second))
	defer tick.Stop()
	// Close both ends before waiting on a failed copy, so blocked writes exit.
	var first error
	var halfClosed time.Time
	remaining := 2
	for remaining > 0 {
		select {
		case result := <-done:
			remaining--
			if result.err != nil && first == nil {
				first = result.err
				a.Close()
				b.Close()
			}
			if halfClosed.IsZero() {
				halfClosed = time.Now()
			}
		case <-ctx.Done():
			if first == nil {
				first = ctx.Err()
			}
			a.Close()
			b.Close()
			for remaining > 0 {
				<-done
				remaining--
			}
		case now := <-tick.C:
			if first != nil {
				continue
			}
			if now.Sub(start)-time.Duration(last.Load()) >= l.idle {
				first = errRelayIdle
			}
			if !halfClosed.IsZero() && now.Sub(halfClosed) >= l.drain {
				first = errRelayDrain
			}
			if first != nil {
				a.Close()
				b.Close()
			}
		}
	}
	return first
}
