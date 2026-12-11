//go:build linux || darwin || windows

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fatedier/frp/pkg/privsep"
	"github.com/fatedier/frp/pkg/rolesandbox"
	"github.com/fatedier/frp/pkg/transport"
)

type config struct {
	Role                                        string
	NetworkAddress                              string
	Input, Output, Signer                       string
	InputUID, OutputUID, SignerUID              string
	CertFile, TLSKeyFile, CAFile, ServerName    string
	PublicKey, SigningKey                       string
	TrustedKeys                                 []string
	InputPeer, OutputPeer, SignerPeer           string
	SignerRole                                  string
	MaxPending, MaxEstablished                  int
	HandshakeSeconds, IdleSeconds, DrainSeconds int
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: pqc-privsep /path/to/role.json")
	}
	f, e := os.Open(os.Args[1])
	if e != nil {
		log.Fatal(e)
	}
	d := json.NewDecoder(io.LimitReader(f, 64<<10))
	d.DisallowUnknownFields()
	var c config
	if e = d.Decode(&c); e != nil {
		log.Fatal(e)
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		log.Fatal("expected exactly one JSON config")
	}
	if e = f.Close(); e != nil {
		log.Fatal(e)
	}
	if e = rolesandbox.EnterFromEnv(c.Role); e != nil {
		log.Fatalf("role sandbox refused startup: %v", e)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if e = run(ctx, c); e != nil {
		log.Fatal(e)
	}
}

func run(serviceCtx context.Context, c config) error {
	serviceCtx, stopService := context.WithCancel(serviceCtx)
	defer stopService()
	l, err := c.lifecycleLimits()
	if err != nil {
		return err
	}
	iu, ou, su := privsep.Peer(""), privsep.Peer(""), privsep.Peer("")
	if c.Role != "wire-server" {
		iu, err = privsep.ResolvePeer(c.InputPeer, c.InputUID)
		if err != nil {
			return err
		}
	}
	if c.Role != "wire-client" && c.Role != "signer" {
		ou, err = privsep.ResolvePeer(c.OutputPeer, c.OutputUID)
		if err != nil {
			return err
		}
	}
	if strings.HasPrefix(c.Role, "tls-") || c.Role == "signer" {
		if err = restrictUnix(); err != nil {
			return fmt.Errorf("unix-only seccomp failed: %w", err)
		}
	}
	var listener net.Listener
	var handler func(context.Context, net.Conn, func() error) error
	dialUnix := func(parent context.Context, p string, u privsep.Peer) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(parent, 3*time.Second)
		defer cancel()
		return privsep.Dial(ctx, p, u)
	}
	switch c.Role {
	case "wire-server", "wire-client":
		// Only an explicitly configured IP/port; never act as a generic dial proxy.
		h, _, e := net.SplitHostPort(c.NetworkAddress)
		if e != nil || net.ParseIP(h) == nil {
			return errors.New("wire role requires a literal IP:port")
		}
		if os.Getenv("PQC_PRIVSEP_TEST_SAME_UID") == "1" && !net.ParseIP(h).IsLoopback() {
			return errors.New("same-UID fixture only supports loopback wire addresses")
		}
		if c.Role == "wire-server" {
			listener, err = net.Listen("tcp", c.NetworkAddress)
		} else {
			listener, err = privsep.Listen(c.Input, iu)
		}
		handler = func(ctx context.Context, in net.Conn, promote func() error) error {
			var out net.Conn
			var e error
			if c.Role == "wire-server" {
				out, e = dialUnix(ctx, c.Output, ou)
			} else {
				out, e = (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", c.NetworkAddress)
			}
			if e != nil {
				return e
			}
			defer out.Close()
			if e = promote(); e != nil {
				return e
			}
			return relay(serviceCtx, in, out, l)
		}
	case "signer":
		signHandler, e := newSignerHandler(c.SigningKey, c.TrustedKeys, transport.PQProofRole(c.SignerRole))
		if e != nil {
			return e
		}
		listener, err = privsep.Listen(c.Input, iu)
		handler = func(_ context.Context, conn net.Conn, _ func() error) error { return signHandler(conn) }

	case "tls-client", "tls-server":
		if c.SigningKey != "" || c.CAFile == "" || c.CertFile == "" || c.TLSKeyFile == "" {
			return errors.New("TLS requires explicit cert, TLS key and CA; it must not receive an ML-DSA private key")
		}
		su, err = privsep.ResolvePeer(c.SignerPeer, c.SignerUID)
		if err != nil {
			return err
		}
		if c.Signer == "" || c.Output == "" {
			return errors.New("signer and output IPC paths required")
		}
		tc := new(tls.Config)
		if c.Role == "tls-client" {
			if c.ServerName == "" {
				return errors.New("TLS server name required")
			}
			tc, err = transport.NewClientTLSConfig(c.CertFile, c.TLSKeyFile, c.CAFile, c.ServerName)
			if err == nil {
				err = transport.RequirePQClient(tc)
			}
		} else {
			tc, err = transport.NewServerTLSConfig(c.CertFile, c.TLSKeyFile, c.CAFile)
			if err == nil {
				err = transport.RequirePQServer(tc, true)
			}
		}
		if err != nil {
			return err
		}
		identity, e := transport.NewPQRemoteIdentity(c.PublicKey, c.TrustedKeys, dialProofSigner(c.Signer, su))
		if e != nil {
			return e
		}
		listener, err = privsep.Listen(c.Input, iu)
		handler = func(ctx context.Context, in net.Conn, promote func() error) error {
			if c.Role == "tls-client" {
				out, e := dialUnix(ctx, c.Output, ou)
				if e != nil {
					return e
				}
				defer out.Close()
				abort := context.AfterFunc(ctx, func() { out.Close() })
				defer abort()
				secure := tls.Client(out, tc)
				if _, e = identity.ClientHandshake(ctx, secure); e != nil {
					return fmt.Errorf("peer identity rejected: %w", e)
				}
				if !abort() {
					return ctx.Err()
				}
				if e = promote(); e != nil {
					return e
				}
				if e = in.SetWriteDeadline(time.Now().Add(2 * time.Second)); e != nil {
					return e
				}
				if _, e = in.Write([]byte{1}); e != nil {
					return e
				}
				if e = in.SetWriteDeadline(time.Time{}); e != nil {
					return e
				}
				return relay(serviceCtx, in, secure, l)
			}
			secure := tls.Server(in, tc)
			fingerprint, e := identity.ServerHandshake(ctx, secure)
			if e != nil {
				return fmt.Errorf("peer identity rejected: %w", e)
			}
			out, e := dialUnix(ctx, c.Output, ou)
			if e != nil {
				return e
			}
			defer out.Close()
			if e = out.SetWriteDeadline(time.Now().Add(2 * time.Second)); e != nil {
				return e
			}
			if e = privsep.WritePeerIdentity(out, fingerprint); e != nil {
				return e
			}
			if e = out.SetWriteDeadline(time.Time{}); e != nil {
				return e
			}
			if e = promote(); e != nil {
				return e
			}
			return relay(serviceCtx, secure, out, l)
		}
	default:
		return errors.New("unknown role")
	}
	if err != nil {
		return err
	}
	defer listener.Close()
	log.Printf("%s ready", c.Role)
	pending := make(chan struct{}, l.pending)
	established := make(chan struct{}, l.established)
	var workers sync.WaitGroup
	stop := context.AfterFunc(serviceCtx, func() { listener.Close() })
	defer stop()
	defer func() { stopService(); workers.Wait() }()
	for {
		conn, e := listener.Accept()
		if e != nil {
			if serviceCtx.Err() != nil {
				return nil
			}
			return e
		}
		if c.Role != "wire-server" {
			if e = privsep.Verify(conn, iu); e != nil {
				conn.Close()
				log.Print(e)
				continue
			}
		}
		select {
		case pending <- struct{}{}:
			workers.Go(func() {
				defer conn.Close()
				ctx, cancel := context.WithTimeout(serviceCtx, l.handshake)
				stopHandshake := context.AfterFunc(ctx, func() { conn.Close() })
				promoted := false
				defer func() {
					stopHandshake()
					cancel()
					if promoted {
						<-established
					} else {
						<-pending
					}
				}()
				promote := func() error {
					if !stopHandshake() {
						return ctx.Err()
					}
					if err := ctx.Err(); err != nil {
						return err
					}
					select {
					case established <- struct{}{}:
						promoted = true
						<-pending
						return nil
					default:
						return errAdmission
					}
				}
				if e := handler(ctx, conn, promote); e != nil && serviceCtx.Err() == nil {
					log.Print(e)
				}
			})
		default:
			conn.Close()
		}
	}
}
