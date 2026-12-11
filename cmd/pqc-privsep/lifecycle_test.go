//go:build linux || darwin || windows

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func localPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	a, e := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close() })
	b, e := l.AcceptTCP()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { b.Close() })
	for _, x := range []*net.TCPConn{a, b} {
		x.SetDeadline(time.Now().Add(5 * time.Second))
	}
	return a, b
}

func TestRelayHalfCloseLargeResponse(t *testing.T) {
	a, x := localPair(t)
	b, y := localPair(t)
	done := make(chan error, 1)
	go func() { done <- relay(context.Background(), x, y, limits{idle: time.Second, drain: time.Second}) }()
	if _, e := a.Write([]byte("request")); e != nil {
		t.Fatal(e)
	}
	if e := a.CloseWrite(); e != nil {
		t.Fatal(e)
	}
	req, e := io.ReadAll(b)
	if e != nil || string(req) != "request" {
		t.Fatalf("bad request %q %v", req, e)
	}
	payload := strings.Repeat("response", 65536)
	written := make(chan error, 1)
	go func() {
		_, e := io.WriteString(b, payload)
		if e == nil {
			e = b.CloseWrite()
		}
		written <- e
	}()
	resp, e := io.ReadAll(a)
	if e != nil || string(resp) != payload {
		t.Fatalf("bad reply length %d %v", len(resp), e)
	}
	if e = <-written; e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}

func TestRelayIdleAndDrain(t *testing.T) {
	for _, half := range []bool{false, true} {
		a, x := localPair(t)
		_, y := localPair(t)
		done := make(chan error, 1)
		ll := limits{idle: 50 * time.Millisecond, drain: 50 * time.Millisecond}
		want := errRelayIdle
		if half {
			ll.idle = time.Second
			want = errRelayDrain
		}
		go func() { done <- relay(context.Background(), x, y, ll) }()
		if half {
			a.CloseWrite()
		}
		select {
		case e := <-done:
			if !errors.Is(e, want) {
				t.Fatalf("want %v got %v", want, e)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("relay leaked")
		}
	}
}

func TestRelayShutdown(t *testing.T) {
	_, x := localPair(t)
	_, y := localPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := relay(ctx, x, y, limits{idle: time.Second, drain: time.Second}); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
