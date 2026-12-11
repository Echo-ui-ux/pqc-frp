//go:build windows

// This is a disposable native IPC acceptance probe, not the FRP launcher.
package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	profile              = "pqc-frp-standalone-ipc-probe"
	tokenIsAppContainer  = 29
	tokenCapabilities    = 30
	tokenAppContainerSID = 31
)

var (
	userenv       = windows.NewLazySystemDLL("userenv.dll")
	createProfile = userenv.NewProc("CreateAppContainerProfile")
	deriveSID     = userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
)

type securityCapabilities struct {
	sid          *windows.SID
	capabilities *windows.SIDAndAttributes
	count        uint32
	reserved     uint32
}

func profileSID() (*windows.SID, error) {
	name := windows.StringToUTF16Ptr(profile)
	var sid *windows.SID
	for _, p := range []*windows.LazyProc{createProfile, deriveSID} {
		if err := p.Find(); err != nil {
			return nil, err
		}
	}
	result, _, _ := createProfile.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), 0, 0, uintptr(unsafe.Pointer(&sid)))
	if uint32(result) == 0x800700b7 { // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
		result, _, _ = deriveSID.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&sid)))
	}
	runtime.KeepAlive(name)
	if uint32(result) != 0 || sid == nil {
		return nil, fmt.Errorf("AppContainer profile HRESULT 0x%08x", uint32(result))
	}
	return sid, nil
}

func tokenCheck(token windows.Token, want *windows.SID) error {
	var container, n uint32
	if err := windows.GetTokenInformation(token, tokenIsAppContainer, (*byte)(unsafe.Pointer(&container)), 4, &n); err != nil {
		return err
	}
	if container != 1 || n != 4 {
		return errors.New("missing AppContainer token")
	}
	var buf [1024]uintptr
	if err := windows.GetTokenInformation(token, tokenAppContainerSID, (*byte)(unsafe.Pointer(&buf[0])), uint32(unsafe.Sizeof(buf)), &n); err != nil {
		return err
	}
	got := *(**windows.SID)(unsafe.Pointer(&buf[0]))
	if got == nil || !got.Equals(want) {
		return errors.New("unexpected AppContainer SID")
	}
	if err := windows.GetTokenInformation(token, tokenCapabilities, (*byte)(unsafe.Pointer(&buf[0])), uint32(unsafe.Sizeof(buf)), &n); err != nil {
		return err
	}
	if n < 4 || *(*uint32)(unsafe.Pointer(&buf[0])) != 0 {
		return errors.New("test token unexpectedly has capabilities")
	}
	return nil
}

func pipe() (windows.Handle, windows.Handle, error) {
	var r, w windows.Handle
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	err := windows.CreatePipe(&r, &w, &sa, 0)
	return r, w, err
}

func run(sid *windows.SID) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	childIn, parentOut, err := pipe()
	if err != nil {
		return err
	}
	defer func() {
		if childIn != 0 {
			windows.CloseHandle(childIn)
		}
	}()
	defer windows.CloseHandle(parentOut)
	parentIn, childOut, err := pipe()
	if err != nil {
		return err
	}
	defer windows.CloseHandle(parentIn)
	defer func() {
		if childOut != 0 {
			windows.CloseHandle(childOut)
		}
	}()
	for _, h := range []windows.Handle{parentIn, parentOut} {
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
			return err
		}
	}
	attrs, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return err
	}
	defer attrs.Delete()
	caps := securityCapabilities{sid: sid}
	const attributeSecurityCapabilities = 0x00020009
	if err := attrs.Update(attributeSecurityCapabilities, unsafe.Pointer(&caps), unsafe.Sizeof(caps)); err != nil {
		return err
	}
	handles := [...]windows.Handle{childIn, childOut}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles)); err != nil {
		return err
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(job)
	var lim windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	lim.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
	lim.BasicLimitInformation.ActiveProcessLimit = 1
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&lim)), uint32(unsafe.Sizeof(lim))); err != nil {
		return err
	}
	si := windows.StartupInfoEx{
		StartupInfo: windows.StartupInfo{
			Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{})), Flags: windows.STARTF_USESTDHANDLES,
			StdInput: childIn, StdOutput: childOut, StdErr: childOut,
		},
		ProcThreadAttributeList: attrs.List(),
	}
	command, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{exe, "child", sid.String(), ln.Addr().String()}))
	if err != nil {
		return err
	}
	env, err := windows.UTF16FromString("SystemRoot=" + os.Getenv("SystemRoot"))
	if err != nil {
		return err
	}
	env = append(env, 0)
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(windows.StringToUTF16Ptr(exe), command, nil, nil, true,
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT,
		&env[0], nil, &si.StartupInfo, &pi); err != nil {
		return fmt.Errorf("create contained process: %w; check executable's read/execute ACL for %s", err, sid)
	}
	runtime.KeepAlive(caps)
	runtime.KeepAlive(handles)
	windows.CloseHandle(childIn)
	windows.CloseHandle(childOut)
	childIn, childOut = 0, 0
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)
	defer windows.TerminateProcess(pi.Process, 1)
	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		return err
	}
	var token windows.Token
	if err := windows.OpenProcessToken(pi.Process, windows.TOKEN_QUERY, &token); err != nil {
		return err
	}
	err = tokenCheck(token, sid)
	token.Close()
	if err != nil {
		return err
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		return err
	}
	var secret [32]byte
	rand.Read(secret[:])
	var n uint32
	if err := windows.WriteFile(parentOut, secret[:], &n, nil); err != nil || n != 32 {
		return fmt.Errorf("write anonymous pipe challenge: bytes=%d error=%v", n, err)
	}
	wait, err := windows.WaitForSingleObject(pi.Process, 8000)
	if err != nil || wait != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("contained probe did not exit: wait=%d error=%v", wait, err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil || code != 0 {
		return fmt.Errorf("contained probe failed: code=%d error=%v", code, err)
	}
	var response [32]byte
	// Child exited zero only after writing the full buffer. No blocking read on
	// an untrusted process is performed before checking the process exit.
	if err := windows.ReadFile(parentIn, response[:], &n, nil); err != nil || n != 32 || response != secret {
		return errors.New("anonymous pipe response mismatch")
	}
	fmt.Println("PASS: exact AppContainer SID, no capabilities, loopback denied, inherited anonymous pipes transferred data")
	return nil
}

func child(s string, endpoint string) error {
	sid, err := windows.StringToSid(s)
	if err != nil {
		return err
	}
	if err := tokenCheck(windows.GetCurrentProcessToken(), sid); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil || host != "127.0.0.1" {
		return errors.New("probe may only verify a local synthetic endpoint")
	}
	var payload [32]byte
	if _, err = io.ReadFull(os.Stdin, payload[:]); err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp4", endpoint, 2*time.Second)
	if err == nil {
		conn.Close()
		return errors.New("unexpected loopback connection in AppContainer")
	}
	if !errors.Is(err, syscall.Errno(10013)) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("loopback did not report access denied: %w", err)
	}
	_, err = os.Stdout.Write(payload[:])
	return err
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "child" {
		if err := child(os.Args[2], os.Args[3]); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 || (os.Args[1] != "--probe" && os.Args[1] != "--sid") {
		log.Fatal("usage: pqc-appcontainer-probe --sid | --probe")
	}
	sid, err := profileSID()
	if err != nil {
		log.Fatal(err)
	}
	defer windows.FreeSid(sid)
	if os.Args[1] == "--sid" {
		fmt.Println(sid)
		return
	}
	if err := run(sid); err != nil {
		log.Fatal(err)
	}
}
