package privsep

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestPeerIdentityFrame(t *testing.T) {
	const app = "FRP application stream"
	fingerprint := "sha256:" + strings.Repeat("ab", 32)
	var b bytes.Buffer
	if err := WritePeerIdentity(&b, fingerprint); err != nil {
		t.Fatal(err)
	}
	b.WriteString(app)
	got, err := ReadPeerIdentity(&b)
	if err != nil || got != fingerprint || b.String() != app {
		t.Fatalf("got %q %q %v", got, b.String(), err)
	}
	for _, bad := range []string{"", "FRP", "PQRD\x02" + strings.Repeat("z", 32)} {
		if fp, e := ReadPeerIdentity(strings.NewReader(bad)); e == nil || fp != "" {
			t.Fatal("accepted invalid preamble")
		}
	}
	if WritePeerIdentity(io.Discard, "unknown") == nil {
		t.Fatal("accepted invalid fingerprint")
	}
}
