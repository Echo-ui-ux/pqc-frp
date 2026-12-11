//go:build windows

package privsep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const (
	pipePrefix      = `\\.\pipe\pqc-frp-`
	pipeAuthTimeout = 2 * time.Second
	// FILE_APPEND_DATA is also FILE_CREATE_PIPE_INSTANCE; GENERIC_WRITE
	// would inadvertently allow a dialer to create a new pipe instance.
	pipePeerRights = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA |
		windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.SYNCHRONIZE
)

const (
	pipeAuthHello = "PQIPC-WIN-1\x01"
	pipeAuthAck   = "PQIPC-WIN-1\x02"
)

var (
	impersonatePipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")
	errWindowsPeer        = errors.New("unexpected IPC peer SID")
	errWindowsElevated    = errors.New("Windows IPC role must not run with an elevated token")
)

// Only local pipe paths with a bounded, unambiguous label are valid. In
// particular UNC server names, namespace aliases and nested paths are rejected.
func checkWindowsPipeName(path string) error {
	label, ok := strings.CutPrefix(path, pipePrefix)
	if !ok || len(label) < 1 || len(label) > 80 {
		return errors.New("IPC pipe must be local \\\\.\\pipe\\pqc-frp-<label> (1-80 characters)")
	}
	for i := range len(label) {
		c := label[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return errors.New("IPC pipe label must contain only ASCII letters, digits, '-' or '_'")
		}
	}
	return nil
}

// Unlike Token.IsElevated, this rejects tokens whose elevation status cannot
// be queried. TOKEN_ELEVATION contains one DWORD (TokenIsElevated).
func rejectWindowsElevation(token windows.Token) error {
	var elevated, size uint32
	n := uint32(unsafe.Sizeof(elevated))
	if err := windows.GetTokenInformation(token, windows.TokenElevation, (*byte)(unsafe.Pointer(&elevated)), n, &size); err != nil {
		return fmt.Errorf("query Windows IPC token elevation: %w", err)
	}
	if size != n {
		return errors.New("invalid Windows IPC token elevation result")
	}
	if elevated != 0 {
		return errWindowsElevated
	}
	return nil
}

func localWindowsSID() (*windows.SID, error) {
	token := windows.GetCurrentProcessToken()
	if err := rejectWindowsElevation(token); err != nil {
		return nil, err
	}
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	if user.User.Sid == nil {
		return nil, errors.New("missing IPC process SID")
	}
	return user.User.Sid, nil
}

func isDedicatedWindowsSID(s *windows.SID) bool {
	// Ordinary local/domain account SIDs, or unique Windows virtual service
	// accounts. Shared service identities, broad groups and system SIDs fail
	// closed, and a group SID could never pass the TokenUser equality check.
	v := s.String()
	return (strings.HasPrefix(v, "S-1-5-21-") && strings.Count(v, "-") == 7) ||
		(strings.HasPrefix(v, "S-1-5-80-") && strings.Count(v, "-") == 8)
}

func ParsePeer(value string) (Peer, error) {
	p, err := windows.StringToSid(value)
	if err != nil || p == nil || p.String() != value || !isDedicatedWindowsSID(p) {
		return "", errors.New("explicit canonical dedicated account peer SID required")
	}
	self, err := localWindowsSID()
	if err != nil {
		return "", err
	}
	if !isDedicatedWindowsSID(self) {
		return "", errors.New("IPC role must run under a dedicated Windows account")
	}
	if p.Equals(self) && os.Getenv("PQC_PRIVSEP_TEST_SAME_UID") != "1" {
		return "", errors.New("IPC peers must have distinct OS users")
	}
	return Peer(p.String()), nil
}

type windowsIPCConn struct {
	net.Conn
	peer           Peer
	reader, writer sync.Mutex
}

func (c *windowsIPCConn) Read(b []byte) (int, error) {
	c.reader.Lock()
	defer c.reader.Unlock()
	return c.Conn.Read(b)
}

func (c *windowsIPCConn) Write(b []byte) (int, error) {
	c.writer.Lock()
	defer c.writer.Unlock()
	return c.Conn.Write(b)
}

func (c *windowsIPCConn) CloseWrite() error {
	c.writer.Lock()
	defer c.writer.Unlock()
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}

func Verify(conn net.Conn, p Peer) error {
	c, ok := conn.(*windowsIPCConn)
	if !ok || p == "" || c.peer != p {
		return errWindowsPeer
	}
	return nil
}

func windowsPipeHandle(conn net.Conn) (windows.Handle, error) {
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("IPC requires a native pipe handle")
	}
	if _, ok := conn.(interface{ CloseWrite() error }); !ok {
		return 0, errors.New("IPC requires a message-mode named pipe")
	}
	return windows.Handle(fd.Fd()), nil
}

func verifyPipeOwner(conn net.Conn, p Peer) error {
	h, err := windowsPipeHandle(conn)
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("query IPC pipe owner: %w", err)
	}
	sid, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("query IPC pipe owner SID: %w", err)
	}
	if sid == nil || Peer(sid.String()) != p {
		return errWindowsPeer
	}
	return nil
}

// Windows binds the token to the last message read from the pipe. This must
// run after reading the fixed handshake and on the same OS thread through
// RevertToSelf. The dialer permits Identification, not Impersonation or
// Delegation; the listener needs to inspect TokenUser and TokenElevation, not use its privileges.
func verifyPipeClient(conn net.Conn, p Peer) error {
	h, err := windowsPipeHandle(conn)
	if err != nil {
		return err
	}
	if err := impersonatePipeClient.Find(); err != nil {
		return err
	}
	runtime.LockOSThread()
	ok, _, callErr := impersonatePipeClient.Call(uintptr(h))
	if ok == 0 {
		runtime.UnlockOSThread()
		return fmt.Errorf("query IPC client identity: %w", callErr)
	}
	defer func() {
		if err := windows.RevertToSelf(); err != nil {
			// Continuing could leak the impersonation state into another
			// goroutine. Fail closed before unlocking the thread.
			fmt.Fprintln(os.Stderr, "cannot revert IPC client identity")
			os.Exit(1)
		}
		runtime.UnlockOSThread()
	}()
	var token windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token); err != nil {
		return fmt.Errorf("query IPC client token: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("query IPC client SID: %w", err)
	}
	if user.User.Sid == nil || Peer(user.User.Sid.String()) != p {
		return errWindowsPeer
	}
	return rejectWindowsElevation(token)
}

func readPipeGreeting(conn net.Conn, want string) error {
	p := make([]byte, len(want))
	if _, err := io.ReadFull(conn, p); err != nil {
		return err
	}
	if string(p) != want {
		return errors.New("invalid IPC Windows greeting")
	}
	return nil
}

func writePipeGreeting(conn net.Conn, greeting string) error {
	n, err := io.WriteString(conn, greeting)
	if err == nil && n != len(greeting) {
		return io.ErrShortWrite
	}
	return err
}

func Dial(ctx context.Context, path string, p Peer) (net.Conn, error) {
	if err := checkWindowsPipeName(path); err != nil {
		return nil, err
	}
	if _, err := ParsePeer(string(p)); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, pipeAuthTimeout)
	defer cancel()
	conn, err := winio.DialPipeAccessImpLevel(ctx, path, pipePeerRights, winio.PipeImpLevelIdentification)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			_ = conn.Close()
		}
	}()
	if err := verifyPipeOwner(conn, p); err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := writePipeGreeting(conn, pipeAuthHello); err != nil {
		return nil, err
	}
	if err := readPipeGreeting(conn, pipeAuthAck); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	success = true
	return &windowsIPCConn{Conn: conn, peer: p}, nil
}

type windowsPipeListener struct {
	net.Listener
	peer Peer
}

func (l *windowsPipeListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		err = c.SetDeadline(time.Now().Add(pipeAuthTimeout))
		if err == nil {
			err = readPipeGreeting(c, pipeAuthHello)
		}
		if err == nil {
			err = verifyPipeClient(c, l.peer)
		}
		if err == nil {
			err = writePipeGreeting(c, pipeAuthAck)
		}
		if err == nil {
			err = c.SetDeadline(time.Time{})
		}
		if err != nil {
			_ = c.Close()
			continue
		}
		return &windowsIPCConn{Conn: c, peer: l.peer}, nil
	}
}

func Listen(path string, p Peer) (net.Listener, error) {
	if err := checkWindowsPipeName(path); err != nil {
		return nil, err
	}
	if _, err := ParsePeer(string(p)); err != nil {
		return nil, err
	}
	self, err := localWindowsSID()
	if err != nil {
		return nil, err
	}
	sid := self.String()
	// Explicit owner prevents different accounts from impersonating the
	// listener by squatting its pipe name; such an account can only block it.
	// go-winio also sets FILE_PIPE_REJECT_REMOTE_CLIENTS and exclusive first
	// instance creation. Preserve both when changing the dependency.
	sddl := fmt.Sprintf("O:%sD:P(A;;GA;;;%s)(A;;0x%08x;;;%s)", sid, sid, pipePeerRights, p)
	l, err := winio.ListenPipe(path, &winio.PipeConfig{
		SecurityDescriptor: sddl, MessageMode: true, InputBufferSize: 16 << 10, OutputBufferSize: 16 << 10,
	})
	if err != nil {
		return nil, err
	}
	return &windowsPipeListener{Listener: l, peer: p}, nil
}
