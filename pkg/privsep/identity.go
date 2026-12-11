package privsep

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

const (
	identityHeader    = "PQRD\x01"
	fingerprintPrefix = "sha256:"
)

// This header is local IPC metadata. Only consume it after OS peer verification.
// It is never sent to, or accepted from, a remote FRP client.
func WritePeerIdentity(w io.Writer, fingerprint string) error {
	if !strings.HasPrefix(fingerprint, fingerprintPrefix) {
		return errors.New("invalid peer identity")
	}
	b, err := hex.DecodeString(strings.TrimPrefix(fingerprint, fingerprintPrefix))
	if err != nil || len(b) != sha256.Size {
		return errors.New("invalid peer fingerprint")
	}
	frame := append([]byte(identityHeader), b...)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func ReadPeerIdentity(r io.Reader) (string, error) {
	var b [len(identityHeader) + sha256.Size]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", err
	}
	if string(b[:len(identityHeader)]) != identityHeader {
		return "", errors.New("invalid peer identity header")
	}
	return fingerprintPrefix + hex.EncodeToString(b[len(identityHeader):]), nil
}
