package server

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
	"github.com/fatedier/frp/server/registry"
)

func TestPeerIdentitySession(t *testing.T) {
	m := NewControlManager(registry.NewClientRegistry())
	t.Cleanup(func() { _ = m.Close() })
	old, _ := newLifecycleTestControl(t, "same-run", "first", newCountingServerMetrics())
	different, _ := newLifecycleTestControl(t, "same-run", "other", newCountingServerMetrics())
	old.sessionCtx.PeerIdentity = "sha256:" + strings.Repeat("01", 32)
	old.sessionCtx.WireProtocol = wire.ProtocolV1
	different.sessionCtx.PeerIdentity = "sha256:" + strings.Repeat("02", 32)
	mustAddAndActivate(t, m, old)
	committed, err := m.completeLogin(old, func() error { return nil })
	require.NoError(t, err)
	require.True(t, committed)
	require.ErrorContains(t, m.Add(different), "peer identity mismatch")
	require.Same(t, old, currentControlForTest(m, "same-run"))
	svr := &Service{isolated: true, ctlManager: m}
	conn := newDeadlineReadConn()
	defer conn.Close()
	wc := msg.NewConn(conn, msg.NewV1ReadWriter(conn))
	for _, identity := range []string{"", different.sessionCtx.PeerIdentity} {
		require.ErrorContains(t, svr.registerWorkConn(wc, &msg.NewWorkConn{RunID: "same-run"}, wire.ProtocolV1, false, identity), "peer identity mismatch")
	}
	require.NoError(t, checkWorkIdentity(true, old.sessionCtx.PeerIdentity, old.sessionCtx.PeerIdentity))
	require.NoError(t, checkWorkIdentity(false, "", ""))
	require.Error(t, checkWorkIdentity(true, "", ""))
	same, _ := newLifecycleTestControl(t, "same-run", "first", newCountingServerMetrics())
	same.sessionCtx.PeerIdentity = old.sessionCtx.PeerIdentity
	require.NoError(t, m.Add(same))
	require.Same(t, same, currentControlForTest(m, "same-run"))
}
