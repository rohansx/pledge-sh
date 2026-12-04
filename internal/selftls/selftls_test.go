package selftls

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// server starts an HTTPS test server that offers only the given groups.
func server(t *testing.T, groups ...tls.CurveID) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	s.TLS = &tls.Config{CurvePreferences: groups}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// trusting returns a client built by c that trusts the test server's certificate.
func trusting(t *testing.T, c *Conns, s *httptest.Server) *http.Client {
	t.Helper()
	hc := c.Client(10 * time.Second)
	hc.Transport.(*http.Transport).TLSClientConfig.RootCAs = s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return hc
}

func host(s *httptest.Server) string { u, _ := url.Parse(s.URL); return u.Host }

func hostname(s *httptest.Server) string { u, _ := url.Parse(s.URL); return u.Hostname() }

func TestClientPrefersAndRecordsTheHybrid(t *testing.T) {
	s := server(t, tls.X25519MLKEM768, tls.X25519)
	c := &Conns{}
	if _, err := trusting(t, c, s).Get(s.URL); err != nil {
		t.Fatal(err)
	}
	got := c.Seen()
	if len(got) != 1 || got[0].Peer != hostname(s) || got[0].Group != "X25519MLKEM768" || !got[0].Hybrid || got[0].Direction != "outbound" {
		t.Fatalf("%+v", got)
	}
}

// A peer with no hybrid is reached in the default mode, and recorded as
// classical so the status page can say so.
func TestClassicalPeerIsRecorded(t *testing.T) {
	s := server(t, tls.X25519)
	c := &Conns{}
	if _, err := trusting(t, c, s).Get(s.URL); err != nil {
		t.Fatal(err)
	}
	if got := c.Seen(); len(got) != 1 || got[0].Group != "X25519" || got[0].Hybrid {
		t.Fatalf("%+v", got)
	}
}

// In strict mode only hybrid groups are offered, so a peer with none fails
// the handshake before any request is sent, and the failure says why.
func TestStrictRefusesClassical(t *testing.T) {
	s := server(t, tls.X25519)
	c := &Conns{Strict: true}
	_, err := trusting(t, c, s).Get(s.URL)
	if err == nil || !strings.Contains(err.Error(), "strict mode") || !strings.Contains(err.Error(), "hybrid") {
		t.Fatalf("want a refusal that names strict mode, got %v", err)
	}
	if got := c.Seen(); len(got) != 1 || got[0].Hybrid || got[0].Refused == "" {
		t.Fatalf("%+v", got)
	}
	hs := server(t, tls.X25519MLKEM768)
	if _, err := trusting(t, c, hs).Get(hs.URL); err != nil {
		t.Fatalf("strict mode must still reach a hybrid peer: %v", err)
	}
}

// The service's own listener prefers the hybrid; in the default mode it still
// accepts a classical-only client, in strict mode it refuses one.
func TestServerConfig(t *testing.T) {
	for _, strict := range []bool{false, true} {
		c := &Conns{Strict: strict}
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
		s.TLS = c.ServerConfig()
		s.StartTLS()
		roots := s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		dial := func(groups ...tls.CurveID) (tls.CurveID, error) {
			conn, err := tls.Dial("tcp", host(s), &tls.Config{RootCAs: roots, ServerName: "example.com", CurvePreferences: groups})
			if err != nil {
				return 0, err
			}
			defer conn.Close()
			return conn.ConnectionState().CurveID, nil
		}
		if g, err := dial(tls.X25519MLKEM768, tls.X25519); err != nil || g != tls.X25519MLKEM768 {
			t.Errorf("strict=%v modern client: %v %v", strict, g, err)
		}
		// A client that lists the hybrid second still ends on the hybrid.
		if g, err := dial(tls.X25519, tls.X25519MLKEM768); err != nil || g != tls.X25519MLKEM768 {
			t.Errorf("strict=%v hybrid-second client: %v %v", strict, g, err)
		}
		_, err := dial(tls.X25519)
		if strict && err == nil {
			t.Errorf("strict listener accepted a classical-only client")
		}
		if !strict && err != nil {
			t.Errorf("default listener refused a classical-only client: %v", err)
		}
		got := c.Seen()
		var inbound int
		for _, x := range got {
			if x.Direction == "inbound" {
				inbound++
			}
		}
		if inbound == 0 {
			t.Errorf("strict=%v: inbound handshakes not recorded: %+v", strict, got)
		}
		s.Close()
	}
}

func TestGodebugSwitchesTheHybridOff(t *testing.T) {
	for in, want := range map[string]bool{"": false, "http2client=0": false, "tlsmlkem=0": true, "x=1,tlsmlkem=0": true, "tlsmlkem=1": false} {
		if got := HybridDisabled(in); got != want {
			t.Errorf("GODEBUG=%q: %v", in, got)
		}
	}
}
