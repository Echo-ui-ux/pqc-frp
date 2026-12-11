package rolesandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const Env = "PQC_PRIVSEP_SANDBOX_POLICY"

type Policy struct {
	Role      string
	ReadFiles []string
	ListenIPC []string // directories with socket creation and cleanup rights
	DialIPC   []string // directories with permission to resolve filesystem sockets
	BindTCP   []uint16
	DialTCP   []uint16
}

func validate(p Policy, role string) error {
	if p.Role != role {
		return fmt.Errorf("sandbox policy role %q does not match %q", p.Role, role)
	}
	switch role {
	case "tls-client", "tls-server", "signer":
		if len(p.BindTCP)+len(p.DialTCP) != 0 {
			return errors.New("TLS and signer must not have TCP grants")
		}
	case "wire-client", "forward-client":
		if len(p.BindTCP) != 0 || len(p.DialTCP) != 1 {
			return errors.New("client network role requires exactly one TCP destination port")
		}
	case "wire-server", "forward-server":
		if len(p.DialTCP) != 0 || len(p.BindTCP) != 1 {
			return errors.New("server network role requires exactly one TCP listen port")
		}
	default:
		return errors.New("unknown sandbox role")
	}
	for _, ports := range [][]uint16{p.BindTCP, p.DialTCP} {
		for _, port := range ports {
			if port == 0 {
				return errors.New("ephemeral port grants are not permitted")
			}
		}
	}
	for _, paths := range [][]string{p.ReadFiles, p.ListenIPC, p.DialIPC} {
		for _, path := range paths {
			if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) == path {
				return fmt.Errorf("sandbox path must be absolute, normalized and not the root: %q", path)
			}
		}
	}
	return nil
}

// EnterFromEnv is called before the selected role starts serving. Setting an
// empty or invalid policy is a hard error, not permission to run unsandboxed.
func EnterFromEnv(role string) error {
	path, present := os.LookupEnv(Env)
	if !present {
		return nil // Compatibility only; managed deployment always sets Env.
	}
	if !filepath.IsAbs(path) {
		return errors.New("sandbox policy path must be absolute")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return err
	}
	if !stat.Mode().IsRegular() || stat.Size() > 64<<10 {
		return errors.New("sandbox policy must be a regular file of at most 64 KiB")
	}
	d := json.NewDecoder(io.LimitReader(f, (64<<10)+1))
	d.DisallowUnknownFields()
	var p Policy
	if err := d.Decode(&p); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("expected exactly one sandbox policy")
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := validate(p, role); err != nil {
		return err
	}
	return enter(p)
}
