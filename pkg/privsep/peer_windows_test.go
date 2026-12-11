//go:build windows

package privsep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsPipeNameAndSIDPolicy(t *testing.T) {
	if err := checkWindowsPipeName(pipePrefix + "unit-1_A"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		`\\remote.example\pipe\pqc-frp-unit`, `\\?\pipe\pqc-frp-unit`,
		pipePrefix, pipePrefix + strings.Repeat("a", 81),
		pipePrefix + `nested\path`, pipePrefix + "bad name",
	} {
		if err := checkWindowsPipeName(name); err == nil {
			t.Fatalf("accepted bad pipe name %q", name)
		}
	}
	for _, value := range []string{"S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-32-544", "BA"} {
		if _, err := ParsePeer(value); err == nil {
			t.Fatalf("accepted shared or privileged account %s", value)
		}
	}
	for _, value := range []string{"S-1-5-21-10-20-30-1001", "S-1-5-80-10-20-30-40-50"} {
		sid, err := windows.StringToSid(value)
		if err != nil {
			t.Fatal(err)
		}
		if !isDedicatedWindowsSID(sid) {
			t.Fatalf("rejected dedicated account SID %s", value)
		}
	}
}

func TestWindowsTokenElevationPolicy(t *testing.T) {
	if err := rejectWindowsElevation(0); err == nil || errors.Is(err, errWindowsElevated) {
		t.Fatalf("an invalid token must fail closed with a query error: %v", err)
	}
	token := windows.GetCurrentProcessToken()
	err := rejectWindowsElevation(token)
	if token.IsElevated() {
		if !errors.Is(err, errWindowsElevated) {
			t.Fatalf("elevated current token was not rejected: %v", err)
		}
		if _, err := localWindowsSID(); !errors.Is(err, errWindowsElevated) {
			t.Fatalf("local role accepted elevated token: %v", err)
		}
	} else if err != nil {
		t.Fatalf("unelevated current token rejected: %v", err)
	}
}

func TestWindowsNamedPipeAuthenticatesAndHalfCloses(t *testing.T) {
	self, err := localWindowsSID()
	if errors.Is(err, errWindowsElevated) {
		t.Skip("run the named-pipe fixture under an unelevated dedicated Windows account")
	}
	if err != nil {
		t.Fatal(err)
	}
	if !isDedicatedWindowsSID(self) {
		t.Skip("run under a dedicated Windows account")
	}
	t.Setenv("PQC_PRIVSEP_TEST_SAME_UID", "")
	if _, err = ParsePeer(self.String()); err == nil {
		t.Fatal("accepted same-SID endpoint without explicit fixture override")
	}
	t.Setenv("PQC_PRIVSEP_TEST_SAME_UID", "1")
	p, err := ParsePeer(self.String())
	if err != nil {
		t.Fatal(err)
	}
	path := pipePrefix + fmt.Sprintf("unit-%d-%d", os.Getpid(), time.Now().UnixNano())
	l, err := Listen(path, p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		done <- testWindowsHalfCloseServer(c, p)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Directly verify a different local SID cannot be mistaken for the
	// pipe's expected owner, even though the real (same-account test)
	// token itself is permitted to open the pipe by the ACL.
	wrong := Peer("S-1-5-21-10-20-30-1001")
	if p == wrong {
		wrong = "S-1-5-21-10-20-30-1002"
	}
	if conn, e := Dial(ctx, path, wrong); e == nil || !errors.Is(e, errWindowsPeer) {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("wrong owner: got %v", e)
	}
	var c net.Conn
	for {
		c, err = Dial(ctx, path, p)
		if err == nil || ctx.Err() != nil {
			break
		}
		var pe *os.PathError
		if !errors.As(err, &pe) || !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			break
		}
		// The listener may be between the rejected and next pipe instances.
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = Verify(c, p); err != nil {
		t.Fatal(err)
	}
	if err = Verify(c, wrong); !errors.Is(err, errWindowsPeer) {
		t.Fatalf("wrong trusted peer: %v", err)
	}
	if err = c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	if err = CloseWrite(c); err != nil {
		t.Fatal(err)
	}
	received, err := io.ReadAll(c)
	if err != nil || string(received) != "pong" {
		t.Fatalf("expected pong from peer after half-close: %q (%v)", received, err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not finish byte-stream round-trip")
	}
}

func testWindowsHalfCloseServer(c net.Conn, p Peer) error {
	if err := Verify(c, p); err != nil {
		return err
	}
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "ping" {
		return fmt.Errorf("expected client ping then EOF, got %q (%v)", b, err)
	}
	if _, err := io.WriteString(c, "pong"); err != nil {
		return err
	}
	return CloseWrite(c)
}
