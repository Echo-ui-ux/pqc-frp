//go:build linux || darwin || windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/fatedier/frp/pkg/transport"
	"github.com/fatedier/frp/pkg/util/wait"
)

type reconnectSample struct {
	clients, proofs, unavailable, signLimited, unexpected, firstWaveLimited int
	p95                                                                     *float64
}

// TestReconnectionSignerComponent is opt-in. It uses the real Signer handler,
// synthetic ML-DSA keys and the current inner login retry manager; it does not
// open network connections or measure actual FRP Login/proxy recovery.
func TestReconnectionSignerComponent(t *testing.T) {
	if os.Getenv("PQC_RECONNECT_COMPONENT") != "1" {
		t.Skip("set PQC_RECONNECT_COMPONENT=1 for isolated signer/retry measurements")
	}
	key, _, err := transport.GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	_, peer, err := transport.GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(peer)
	if block == nil {
		t.Fatal("synthetic peer key missing")
	}
	d := t.TempDir()
	kf, pf := filepath.Join(d, "server.pqkey"), filepath.Join(d, "client.pub")
	for path, data := range map[string][]byte{kf: key, pf: peer} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sign, err := transport.LoadPQProofSigner(kf, []string{pf}, transport.PQProofServer)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		n      int
		jitter time.Duration
	}{
		{16, 0}, {32, 0}, {64, 0}, {64, 750 * time.Millisecond},
	} {
		m := sampleReconnect(scenario.n, scenario.jitter, block.Bytes, sign)
		out := map[string]any{
			"clients": m.clients, "proofs_completed": m.proofs, "not_completed_within_12s": m.unavailable,
			"limited_attempts": m.signLimited, "limited_on_first_attempt": m.firstWaveLimited,
			"component_p95_ms": m.p95, "candidate_initial_jitter_ms": scenario.jitter.Milliseconds(),
		}
		result, _ := json.Marshal(out)
		t.Logf("component_measurement %s", result)
		if m.unexpected != 0 || m.proofs != m.clients || m.p95 == nil {
			t.Errorf("incomplete measurement: %d unexpected, %d without a proof", m.unexpected, m.unavailable)
		}
	}
}

func sampleReconnect(n int, initialJitter time.Duration, peer []byte, sign transport.PQProofSignFunc) reconnectSample {
	guard := new(signerGuard)
	h := signerHandler(transport.PQProofServer, sign, guard)
	type result struct {
		duration              time.Duration
		firstDrop, unexpected bool
	}
	out := make(chan result, n)
	barrier := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var start time.Time
	for index := range n {
		go func() {
			<-barrier
			r := result{}
			defer func() { out <- r }()
			if initialJitter > 0 {
				prng := rand.New(rand.NewPCG(uint64(index+1), 293))
				timer := time.NewTimer(time.Duration(prng.Int64N(int64(initialJitter))))
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					return
				}
			}
			req := transport.PQProofRequest{
				Role: transport.PQProofServer, ChannelBinding: make([]byte, 32),
				ClientNonce: make([]byte, 32), ServerNonce: make([]byte, 32), PeerPublicKey: peer,
			}
			req.ClientNonce[0] = byte(index)
			var attempt byte
			wait.BackoffUntil(func() (bool, error) {
				attempt++
				req.ServerNonce[0] = attempt
				var frame bytes.Buffer
				if err := transport.WritePQProofRequest(&frame, req); err != nil {
					r.unexpected = true
					return true, err
				}
				c := &memorySignerConn{input: bytes.NewReader(frame.Bytes())}
				if err := h(c); err != nil {
					r.unexpected = true
					return true, err
				}
				if c.output.Len() == transport.PQProofSignatureSize() {
					r.duration = time.Since(start)
					return true, nil
				}
				if attempt == 1 {
					r.firstDrop = true
				}
				return false, errors.New("signer supplied no proof")
			}, wait.NewFastBackoffManager(wait.FastBackoffOptions{
				Duration: time.Second, Factor: 2, Jitter: .1, MaxDuration: 20 * time.Second,
			}), true, ctx.Done())
		}()
	}
	start = time.Now()
	close(barrier)
	m := reconnectSample{clients: n}
	var delays []time.Duration
	for range n {
		r := <-out
		if r.firstDrop {
			m.firstWaveLimited++
		}
		if r.unexpected {
			m.unexpected++
		}
		if r.duration != 0 {
			delays = append(delays, r.duration)
		}
	}
	guard.mu.Lock()
	m.signLimited = int(guard.limited)
	m.unexpected += int(guard.rejected)
	guard.mu.Unlock()
	m.proofs = len(delays)
	m.unavailable = n - m.proofs
	rank := (95*n + 99) / 100
	if len(delays) >= rank {
		slices.Sort(delays)
		ms := float64(delays[rank-1]) / float64(time.Millisecond)
		m.p95 = &ms
	}
	return m
}
