//go:build linux || darwin || windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/fatedier/frp/pkg/privsep"
	"github.com/fatedier/frp/pkg/transport"
)

const (
	signerTimeout = 3 * time.Second
	signerRate    = 16.0
	signerBurst   = 32.0
)

type signerGuard struct {
	mu                          sync.Mutex
	tokens                      float64
	last                        time.Time
	accepted, rejected, limited uint64
	lastAudit                   time.Time
}

func (g *signerGuard) allow(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.last.IsZero() {
		g.tokens = signerBurst
		g.last = now
	} else if elapsed := now.Sub(g.last); elapsed > 0 {
		g.tokens = min(signerBurst, g.tokens+elapsed.Seconds()*signerRate)
		g.last = now
	}
	if g.tokens < 1 {
		return false
	}
	g.tokens--
	return true
}

// audit inputs are fixed internal labels, not request contents, identifiers,
// paths, credentials, nonces, exporter values or signatures. Log emission is
// bounded even when a local IPC peer floods the signer.
func (g *signerGuard) audit(role transport.PQProofRole, outcome string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch outcome {
	case "accepted":
		g.accepted++
	case "rate-limited":
		g.limited++
	default:
		g.rejected++
	}
	now := time.Now()
	if g.lastAudit.IsZero() || now.Sub(g.lastAudit) >= time.Second {
		g.lastAudit = now
		log.Printf("signer audit: role=%s outcome=%s accepted=%d rejected=%d rate_limited=%d", role, outcome, g.accepted, g.rejected, g.limited)
	}
}

func newSignerHandler(keyFile string, peers []string, role transport.PQProofRole) (func(net.Conn) error, error) {
	sign, err := transport.LoadPQProofSigner(keyFile, peers, role)
	if err != nil {
		return nil, err
	}
	return signerHandler(role, sign, new(signerGuard)), nil
}

// The caller already checked the Unix peer UID. Negative responses send no
// signature and close the connection. Keep routine rejections out of the
// generic accept loop's error logger because audit already samples them.
func signerHandler(role transport.PQProofRole, sign transport.PQProofSignFunc, guard *signerGuard) func(net.Conn) error {
	return func(conn net.Conn) error {
		if !guard.allow(time.Now()) {
			guard.audit(role, "rate-limited")
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), signerTimeout)
		defer cancel()
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			guard.audit(role, "deadline-rejected")
			return nil
		}
		request, err := transport.ReadPQProofRequest(conn, role)
		if err != nil {
			guard.audit(role, "frame-rejected")
			return nil
		}
		signature, err := sign(ctx, request)
		if err != nil || len(signature) != transport.PQProofSignatureSize() {
			guard.audit(role, "proof-rejected")
			return nil
		}
		if _, err := io.Copy(conn, bytes.NewReader(signature)); err != nil {
			guard.audit(role, "delivery-rejected")
			return nil
		}
		guard.audit(role, "accepted")
		return nil
	}
}

func dialProofSigner(path string, uid privsep.Peer) transport.PQProofSignFunc {
	return func(ctx context.Context, request transport.PQProofRequest) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, signerTimeout)
		defer cancel()
		conn, err := privsep.Dial(ctx, path, uid)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		deadline, _ := ctx.Deadline()
		if err = conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
		if err = transport.WritePQProofRequest(conn, request); err != nil {
			return nil, err
		}
		if err = privsep.CloseWrite(conn); err != nil {
			return nil, err
		}
		signature := make([]byte, transport.PQProofSignatureSize())
		if _, err = io.ReadFull(conn, signature); err != nil {
			return nil, fmt.Errorf("local signer rejected request or became unavailable: %w", err)
		}
		var extra [1]byte
		if n, err := conn.Read(extra[:]); n != 0 || err != io.EOF {
			return nil, errors.New("invalid signer IPC response size")
		}
		return signature, nil
	}
}
