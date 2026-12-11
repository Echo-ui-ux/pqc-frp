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

	"crypto/mldsa"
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
	remoteSign  PQProofSignFunc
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

// NewPQRemoteIdentity uses a dedicated signer while retaining the existing
// PQFRPID1 wire format, peer pins and TLS channel binding.
func NewPQRemoteIdentity(publicFile string, peers []string, sign PQProofSignFunc) (*PQIdentity, error) {
	if sign == nil || len(peers) == 0 {
		return nil, fmt.Errorf("remote signer and trusted peers required")
	}
	keys, err := loadPQPublicKeys(publicFile)
	if err != nil {
		return nil, err
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("exactly one local public key required")
	}
	id := &PQIdentity{publicKey: keys[0], fingerprint: pqFingerprint(keys[0]), trusted: make(map[string]struct{}), remoteSign: sign}
	for _, file := range peers {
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

// PQProofRole identifies the only permitted operation on a local signer.
type PQProofRole string

const (
	PQProofClient   PQProofRole = "client"
	PQProofServer   PQProofRole = "server"
	pqProofIPCMagic             = "PQFRPSG1"
)

// PQProofRequest contains the inputs to an existing PQFRPID1 proof, not an
// arbitrary digest. The signer supplies its own public key, recalculates the
// digest, checks the peer pin, and (in the client role) verifies ServerSignature.
// The TLS worker is still trusted to supply the exporter from its connection.
type PQProofRequest struct {
	Role                                     PQProofRole
	ChannelBinding, ClientNonce, ServerNonce []byte
	PeerPublicKey, ServerSignature           []byte
}

type PQProofSignFunc func(context.Context, PQProofRequest) ([]byte, error)

func (r PQProofRequest) check() error {
	if len(r.ChannelBinding) != pqChannelBindingLength ||
		len(r.ClientNonce) != pqNonceSize || len(r.ServerNonce) != pqNonceSize ||
		len(r.PeerPublicKey) != pqPublicKeySize {
		return fmt.Errorf("invalid signer transcript shape")
	}
	switch r.Role {
	case PQProofClient:
		if len(r.ServerSignature) == pqSignatureSize {
			return nil
		}
	case PQProofServer:
		if len(r.ServerSignature) == 0 {
			return nil
		}
	}
	return fmt.Errorf("invalid signer proof role or signature length")
}

// WritePQProofRequest writes one fixed-size, versioned request for local IPC.
// Callers must send EOF after the frame. This is NOT the external wire protocol.
func WritePQProofRequest(w io.Writer, r PQProofRequest) error {
	if err := r.check(); err != nil {
		return err
	}
	frameType := pqFrameServerHello
	if r.Role == PQProofClient {
		frameType = pqFrameClientProof
	}
	buf := bytes.NewBuffer(nil)
	buf.WriteString(pqProofIPCMagic)
	buf.WriteByte(frameType)
	buf.Write(r.ChannelBinding)
	buf.Write(r.ClientNonce)
	buf.Write(r.ServerNonce)
	buf.Write(r.PeerPublicKey)
	buf.Write(r.ServerSignature)
	_, err := io.Copy(w, buf)
	return err
}

// ReadPQProofRequest accepts only a frame for the configured signer role and
// never allocates according to an untrusted length.
func ReadPQProofRequest(r io.Reader, role PQProofRole) (PQProofRequest, error) {
	expectedType, sigSize := byte(0), 0
	switch role {
	case PQProofClient:
		expectedType, sigSize = pqFrameClientProof, pqSignatureSize
	case PQProofServer:
		expectedType = pqFrameServerHello
	default:
		return PQProofRequest{}, fmt.Errorf("invalid configured signer role")
	}
	hdr := make([]byte, len(pqProofIPCMagic)+1)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return PQProofRequest{}, err
	}
	if string(hdr[:len(pqProofIPCMagic)]) != pqProofIPCMagic || hdr[len(pqProofIPCMagic)] != expectedType {
		return PQProofRequest{}, fmt.Errorf("invalid signer IPC version or role")
	}
	input := make([]byte, pqChannelBindingLength+2*pqNonceSize+pqPublicKeySize+sigSize)
	if _, err := io.ReadFull(r, input); err != nil {
		return PQProofRequest{}, err
	}
	var extra [1]byte
	if n, err := r.Read(extra[:]); n != 0 || err != io.EOF {
		return PQProofRequest{}, fmt.Errorf("signer IPC expects exactly one request")
	}
	i, j, k, l := pqChannelBindingLength, pqChannelBindingLength+pqNonceSize,
		pqChannelBindingLength+2*pqNonceSize, pqChannelBindingLength+2*pqNonceSize+pqPublicKeySize
	return PQProofRequest{
		Role: role, ChannelBinding: input[:i], ClientNonce: input[i:j],
		ServerNonce: input[j:k], PeerPublicKey: input[k:l], ServerSignature: input[l:],
	}, nil
}

// LoadPQProofSigner restricts a dedicated signer to its configured node role
// and trusted peer keys. On the server, PQFRPID1 sends the server proof before
// the client proves possession, so the signer can check the pin but cannot
// verify the client proof at signing time. The TLS worker verifies it later.
func LoadPQProofSigner(keyFile string, peers []string, role PQProofRole) (PQProofSignFunc, error) {
	if role != PQProofClient && role != PQProofServer {
		return nil, fmt.Errorf("signer role must be client or server")
	}
	id, err := LoadPQIdentity(keyFile, peers)
	if err != nil {
		return nil, err
	}
	if id.trustPeer(id.publicKey) {
		return nil, fmt.Errorf("signer peer pins must not include the local key")
	}
	return func(ctx context.Context, r PQProofRequest) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if r.Role != role {
			return nil, fmt.Errorf("signer request role mismatch")
		}
		if err := r.check(); err != nil {
			return nil, err
		}
		if !id.trustPeer(r.PeerPublicKey) {
			return nil, fmt.Errorf("signer peer key is not trusted")
		}
		if role == PQProofServer {
			digest := pqTranscript(r.ChannelBinding, r.ClientNonce, r.PeerPublicKey, r.ServerNonce, id.publicKey)
			return id.signDigest(digest[:])
		}
		digest := pqTranscript(r.ChannelBinding, r.ClientNonce, id.publicKey, r.ServerNonce, r.PeerPublicKey)
		if err := pqVerify(r.PeerPublicKey, digest[:], r.ServerSignature); err != nil {
			return nil, fmt.Errorf("signer server proof not verified")
		}
		proof := sha512.Sum512(append(append([]byte{}, digest[:]...), r.ServerSignature...))
		return id.signDigest(proof[:])
	}, nil
}

func PQProofSignatureSize() int { return pqSignatureSize }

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
	release, err := applyPQDeadline(ctx, conn)
	if err != nil {
		return "", err
	}
	defer release()

	_, binding, err := pqTLSBinding(ctx, conn)
	if err != nil {
		return "", err
	}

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
	signatureC, err := id.sign(ctx, PQProofRequest{
		Role: PQProofClient, ChannelBinding: binding, ClientNonce: nonceC,
		ServerNonce: nonceS, PeerPublicKey: publicKeyS, ServerSignature: signatureS,
	}, proof[:])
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
	release, err := applyPQDeadline(ctx, conn)
	if err != nil {
		return "", err
	}
	defer release()

	_, binding, err := pqTLSBinding(ctx, conn)
	if err != nil {
		return "", err
	}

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
	signatureS, err := id.sign(ctx, PQProofRequest{
		Role: PQProofServer, ChannelBinding: binding, ClientNonce: nonceC,
		ServerNonce: nonceS, PeerPublicKey: publicKeyC,
	}, transcript[:])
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

func (id *PQIdentity) sign(ctx context.Context, r PQProofRequest, digest []byte) ([]byte, error) {
	if id.remoteSign == nil {
		return id.signDigest(digest)
	}
	signature, err := id.remoteSign(ctx, r)
	if err != nil {
		return nil, fmt.Errorf("sign ML-DSA identity proof: %w", err)
	}
	if len(signature) != pqSignatureSize {
		return nil, fmt.Errorf("unexpected ML-DSA signature length %d", len(signature))
	}
	return signature, nil
}

func (id *PQIdentity) signDigest(digest []byte) ([]byte, error) {
	if len(digest) != sha512.Size {
		return nil, fmt.Errorf("invalid PQ proof digest length")
	}
	signature, err := id.privateKey.Sign(rand.Reader, digest, &mldsa.Options{Context: pqIdentityContext})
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

// Use one total handshake deadline for both TLS and the identity exchange.
// Joining a running cancellation callback avoids re-installing a deadline
// after the connection has been handed off to the data path.
func applyPQDeadline(ctx context.Context, conn net.Conn) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(pqHandshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set PQ handshake deadline: %w", err)
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		close(fired)
	})
	return func() {
		if !stop() {
			<-fired
		}
		_ = conn.SetDeadline(time.Time{})
	}, nil
}
