// Copyright 2026 The PQC-FRP Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transport

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// The ML-DSA identity layer runs inside the already established TLS 1.3
// channel. It provides post-quantum peer authentication because the classical
// X.509 certificates used by crypto/tls do not support ML-DSA signatures yet.
// Every signature is bound to both the TLS channel (through an exporter) and
// to fresh nonces from both peers, so it cannot be replayed on another
// connection.
//
// Wire format (all integers are big-endian):
//
//	magic = "PQFRPID1"
//	frame = type(1) || length(4) || payload(length)
//
//	1 client->server: nonceC(32) || publicKeyC(1952)
//	2 server->client: nonceS(32) || publicKeyS(1952) || signatureS(3309)
//	3 client->server: signatureC(3309)
//
//	transcript = SHA-512("pqc-frp identity transcript v1" || channelBinding ||
//	                     nonceC || publicKeyC || nonceS || publicKeyS)
//	signatureS = ML-DSA-65.Sign(transcript)
//	signatureC = ML-DSA-65.Sign(SHA-512(transcript || signatureS))
//
// ML-DSA signatures use the FIPS 204 context string "pqc-frp identity v1".
// The format is versioned and fixed to ML-DSA-65; unknown types, versions and
// lengths are rejected.

const (
	pqIdentityPrivatePEMType = "PQC-FRP ML-DSA-65 PRIVATE KEY"
	pqIdentityPublicPEMType  = "PQC-FRP ML-DSA-65 PUBLIC KEY"
	pqIdentityMagic          = "PQFRPID1"
	pqIdentityContext        = "pqc-frp identity v1"
	pqIdentityTranscriptTag  = "pqc-frp identity transcript v1"
	pqChannelBindingLabel    = "pqc-frp identity channel binding v1"
	pqChannelBindingLength   = 32
	pqNonceSize              = 32
	pqHandshakeTimeout       = 15 * time.Second

	pqFrameClientHello byte = 1
	pqFrameServerHello byte = 2
	pqFrameClientProof byte = 3

	pqMaxFrameSize = 16 * 1024
)

var (
	pqPublicKeySize  = mldsa.MLDSA65().PublicKeySize()
	pqSignatureSize  = mldsa.MLDSA65().SignatureSize()
	pqIdentityParams = mldsa.MLDSA65()
)

// PQIdentity holds this node's ML-DSA private key and the set of public keys
// that are allowed as the peer.
type PQIdentity struct {
	privateKey  *mldsa.PrivateKey
	publicKey   []byte
	trusted     map[string]struct{}
	fingerprint string
}

// LoadPQIdentity reads the node private key and every pinned peer public key.
// All files are read eagerly so that configuration errors fail at startup.
func LoadPQIdentity(keyFile string, trustedPeerKeys []string) (*PQIdentity, error) {
	if keyFile == "" {
		return nil, fmt.Errorf("PQC-FRP requires an ML-DSA private key file")
	}
	if len(trustedPeerKeys) == 0 {
		return nil, fmt.Errorf("PQC-FRP requires at least one trusted peer public key")
	}

	privateKey, err := loadPQPrivateKey(keyFile)
	if err != nil {
		return nil, err
	}
	id := &PQIdentity{
		privateKey:  privateKey,
		publicKey:   privateKey.PublicKey().Bytes(),
		trusted:     make(map[string]struct{}),
		fingerprint: pqFingerprint(privateKey.PublicKey().Bytes()),
	}
	for _, file := range trustedPeerKeys {
		keys, err := loadPQPublicKeys(file)
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			id.trusted[string(key)] = struct{}{}
		}
	}
	return id, nil
}

// Fingerprint returns the SHA-256 fingerprint of this node's public key.
func (id *PQIdentity) Fingerprint() string {
	return id.fingerprint
}

// GeneratePQIdentity creates a fresh ML-DSA-65 key pair and returns both keys
// encoded as PEM. The private key is a 32-byte FIPS 204 seed.
func GeneratePQIdentity() (privatePEM, publicPEM []byte, err error) {
	key, err := mldsa.GenerateKey(pqIdentityParams)
	if err != nil {
		return nil, nil, err
	}
	privatePEM = pem.EncodeToMemory(&pem.Block{
		Type:  pqIdentityPrivatePEMType,
		Bytes: key.Bytes(),
	})
	publicPEM = pem.EncodeToMemory(&pem.Block{
		Type:  pqIdentityPublicPEMType,
		Bytes: key.PublicKey().Bytes(),
	})
	return privatePEM, publicPEM, nil
}

func loadPQPrivateKey(path string) (*mldsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ML-DSA private key: %w", err)
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	if block.Type != pqIdentityPrivatePEMType {
		return nil, fmt.Errorf("%s: expected %q, got %q", path, pqIdentityPrivatePEMType, block.Type)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s: unexpected trailing data after private key", path)
	}
	if len(block.Bytes) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("%s: invalid ML-DSA private key length %d", path, len(block.Bytes))
	}
	key, err := mldsa.NewPrivateKey(pqIdentityParams, block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid ML-DSA private key: %w", path, err)
	}
	return key, nil
}

func loadPQPublicKeys(path string) ([][]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trusted peer public key: %w", err)
	}
	var keys [][]byte
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != pqIdentityPublicPEMType {
			return nil, fmt.Errorf("%s: expected %q, got %q", path, pqIdentityPublicPEMType, block.Type)
		}
		if len(block.Bytes) != pqPublicKeySize {
			return nil, fmt.Errorf("%s: invalid ML-DSA public key length %d", path, len(block.Bytes))
		}
		if _, err := mldsa.NewPublicKey(pqIdentityParams, block.Bytes); err != nil {
			return nil, fmt.Errorf("%s: invalid ML-DSA public key: %w", path, err)
		}
		keys = append(keys, block.Bytes)
		data = rest
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s: no ML-DSA public key found", path)
	}
	if len(bytes.TrimSpace(data)) != 0 {
		return nil, fmt.Errorf("%s: unexpected trailing data after public key", path)
	}
	return keys, nil
}

func pqFingerprint(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// PQPublicKeyFingerprint returns the fingerprint of an ML-DSA-65 public key
// encoded as PEM. It is the identifier logged by the handshake and can be used
// to compare pinned keys out of band.
func PQPublicKeyFingerprint(publicKeyPEM []byte) (string, error) {
	block, rest := pem.Decode(publicKeyPEM)
	if block == nil {
		return "", fmt.Errorf("no PEM block found")
	}
	if block.Type != pqIdentityPublicPEMType {
		return "", fmt.Errorf("expected %q, got %q", pqIdentityPublicPEMType, block.Type)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return "", fmt.Errorf("unexpected trailing data after public key")
	}
	if len(block.Bytes) != pqPublicKeySize {
		return "", fmt.Errorf("invalid ML-DSA public key length %d", len(block.Bytes))
	}
	return pqFingerprint(block.Bytes), nil
}

func (id *PQIdentity) trustPeer(publicKey []byte) bool {
	_, ok := id.trusted[string(publicKey)]
	return ok
}

// ClientHandshake authenticates this node to the server and verifies the
// server's ML-DSA identity. conn must be a completed TLS 1.3 connection using
// X25519MLKEM768.
func (id *PQIdentity) ClientHandshake(ctx context.Context, conn net.Conn) (string, error) {
	_, binding, err := pqTLSBinding(ctx, conn)
	if err != nil {
		return "", err
	}
	defer clearPQDeadline(conn)
	_ = conn.SetDeadline(time.Now().Add(pqHandshakeTimeout))

	nonceC := make([]byte, pqNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonceC); err != nil {
		return "", fmt.Errorf("generate client nonce: %w", err)
	}

	hello := make([]byte, 0, pqNonceSize+pqPublicKeySize)
	hello = append(hello, nonceC...)
	hello = append(hello, id.publicKey...)
	if err := pqWriteFrame(conn, pqIdentityMagic, pqFrameClientHello, hello); err != nil {
		return "", err
	}

	payload, err := pqReadFrame(conn, pqIdentityMagic, pqFrameServerHello)
	if err != nil {
		return "", err
	}
	if len(payload) != pqNonceSize+pqPublicKeySize+pqSignatureSize {
		return "", fmt.Errorf("invalid server hello length %d", len(payload))
	}
	nonceS := payload[:pqNonceSize]
	publicKeyS := payload[pqNonceSize : pqNonceSize+pqPublicKeySize]
	signatureS := payload[pqNonceSize+pqPublicKeySize:]
	if !id.trustPeer(publicKeyS) {
		return "", fmt.Errorf("server ML-DSA identity %s is not trusted", pqFingerprint(publicKeyS))
	}
	transcript := pqTranscript(binding, nonceC, id.publicKey, nonceS, publicKeyS)
	if err := pqVerify(publicKeyS, transcript[:], signatureS); err != nil {
		return "", fmt.Errorf("verify server identity signature: %w", err)
	}

	proof := sha512.Sum512(append(append([]byte{}, transcript[:]...), signatureS...))
	signatureC, err := id.sign(proof[:])
	if err != nil {
		return "", err
	}
	if err := pqWriteFrame(conn, pqIdentityMagic, pqFrameClientProof, signatureC); err != nil {
		return "", err
	}
	return pqFingerprint(publicKeyS), nil
}

// ServerHandshake verifies the client's ML-DSA identity and proves the
// server's own identity to the client.
func (id *PQIdentity) ServerHandshake(ctx context.Context, conn net.Conn) (string, error) {
	_, binding, err := pqTLSBinding(ctx, conn)
	if err != nil {
		return "", err
	}
	defer clearPQDeadline(conn)
	_ = conn.SetDeadline(time.Now().Add(pqHandshakeTimeout))

	payload, err := pqReadFrame(conn, pqIdentityMagic, pqFrameClientHello)
	if err != nil {
		return "", err
	}
	if len(payload) != pqNonceSize+pqPublicKeySize {
		return "", fmt.Errorf("invalid client hello length %d", len(payload))
	}
	nonceC := payload[:pqNonceSize]
	publicKeyC := payload[pqNonceSize:]
	peerFingerprint := pqFingerprint(publicKeyC)
	if !id.trustPeer(publicKeyC) {
		return "", fmt.Errorf("client ML-DSA identity %s is not trusted", peerFingerprint)
	}

	nonceS := make([]byte, pqNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonceS); err != nil {
		return "", fmt.Errorf("generate server nonce: %w", err)
	}
	transcript := pqTranscript(binding, nonceC, publicKeyC, nonceS, id.publicKey)
	signatureS, err := id.sign(transcript[:])
	if err != nil {
		return "", err
	}

	hello := make([]byte, 0, pqNonceSize+pqPublicKeySize+pqSignatureSize)
	hello = append(hello, nonceS...)
	hello = append(hello, id.publicKey...)
	hello = append(hello, signatureS...)
	if err := pqWriteFrame(conn, pqIdentityMagic, pqFrameServerHello, hello); err != nil {
		return "", err
	}

	proofPayload, err := pqReadFrame(conn, pqIdentityMagic, pqFrameClientProof)
	if err != nil {
		return "", err
	}
	if len(proofPayload) != pqSignatureSize {
		return "", fmt.Errorf("invalid client proof length %d", len(proofPayload))
	}
	proof := sha512.Sum512(append(append([]byte{}, transcript[:]...), signatureS...))
	if err := pqVerify(publicKeyC, proof[:], proofPayload); err != nil {
		return "", fmt.Errorf("verify client identity signature: %w", err)
	}
	return peerFingerprint, nil
}

func (id *PQIdentity) sign(message []byte) ([]byte, error) {
	signature, err := id.privateKey.Sign(rand.Reader, message, &mldsa.Options{Context: pqIdentityContext})
	if err != nil {
		return nil, fmt.Errorf("sign ML-DSA identity proof: %w", err)
	}
	if len(signature) != pqSignatureSize {
		return nil, fmt.Errorf("unexpected ML-DSA signature length %d", len(signature))
	}
	return signature, nil
}

func pqVerify(publicKey, message, signature []byte) error {
	key, err := mldsa.NewPublicKey(pqIdentityParams, publicKey)
	if err != nil {
		return err
	}
	return mldsa.Verify(key, message, signature, &mldsa.Options{Context: pqIdentityContext})
}

func pqTranscript(binding, nonceC, publicKeyC, nonceS, publicKeyS []byte) [64]byte {
	h := sha512.New()
	_, _ = h.Write([]byte(pqIdentityTranscriptTag))
	_, _ = h.Write(binding)
	_, _ = h.Write(nonceC)
	_, _ = h.Write(publicKeyC)
	_, _ = h.Write(nonceS)
	_, _ = h.Write(publicKeyS)
	var out [64]byte
	copy(out[:], h.Sum(nil))
	return out
}

type pqTLSConn interface {
	net.Conn
	HandshakeContext(context.Context) error
	ConnectionState() tls.ConnectionState
}

// pqTLSBinding forces the TLS handshake, verifies the negotiated policy, and
// derives a channel binding value from the TLS exporter.
func pqTLSBinding(ctx context.Context, conn net.Conn) (pqTLSConn, []byte, error) {
	tlsConn, ok := conn.(pqTLSConn)
	if !ok {
		return nil, nil, fmt.Errorf("PQC-FRP identity requires a TLS connection")
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, nil, fmt.Errorf("TLS handshake: %w", err)
	}
	state := tlsConn.ConnectionState()
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		return nil, nil, fmt.Errorf("PQC-FRP requires TLS 1.3 with X25519MLKEM768, got version %#x group %#x",
			state.Version, state.CurveID)
	}
	binding, err := state.ExportKeyingMaterial(pqChannelBindingLabel, []byte(pqIdentityContext), pqChannelBindingLength)
	if err != nil {
		return nil, nil, fmt.Errorf("derive TLS channel binding: %w", err)
	}
	return tlsConn, binding, nil
}

func pqWriteFrame(w io.Writer, magic string, frameType byte, payload []byte) error {
	if len(payload) > pqMaxFrameSize {
		return fmt.Errorf("PQC-FRP identity frame too large: %d", len(payload))
	}
	var header [5]byte
	header[0] = frameType
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := io.WriteString(w, magic); err != nil {
		return fmt.Errorf("write PQC-FRP identity magic: %w", err)
	}
	if _, err := w.Write(header[:]); err != nil {
		return fmt.Errorf("write PQC-FRP identity header: %w", err)
	}
	if _, err := w.Write(payload); err != nil {
		return fmt.Errorf("write PQC-FRP identity payload: %w", err)
	}
	return nil
}

func pqReadFrame(r io.Reader, magic string, wantType byte) ([]byte, error) {
	gotMagic := make([]byte, len(magic))
	if _, err := io.ReadFull(r, gotMagic); err != nil {
		return nil, fmt.Errorf("read PQC-FRP identity magic: %w", err)
	}
	if string(gotMagic) != magic {
		return nil, fmt.Errorf("peer does not speak the PQC-FRP identity protocol")
	}
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("read PQC-FRP identity header: %w", err)
	}
	if header[0] != wantType {
		return nil, fmt.Errorf("unexpected PQC-FRP identity frame type %d", header[0])
	}
	length := binary.BigEndian.Uint32(header[1:])
	if length == 0 || length > pqMaxFrameSize {
		return nil, fmt.Errorf("invalid PQC-FRP identity frame length %d", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, fmt.Errorf("read PQC-FRP identity payload: %w", err)
	}
	return payload, nil
}

func clearPQDeadline(conn net.Conn) {
	_ = conn.SetDeadline(time.Time{})
}
