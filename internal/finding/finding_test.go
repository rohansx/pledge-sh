package finding

import (
	"testing"

	"github.com/pledge-dev/pledge/internal/policy"
)

func TestClassify(t *testing.T) {
	aligned, _ := policy.ProfileKX(policy.Aligned)
	base := Endpoint{Stack: "nginx", TLSLibrary: "OpenSSL", LibraryVersion: "3.5.5", Direction: Inbound, TLS13: true}
	with := func(f func(*Endpoint)) Endpoint { e := base; f(&e); return e }
	cases := []struct {
		name string
		ep   Endpoint
		want Code
	}{
		{"pinned", with(func(e *Endpoint) { e.GroupsSet = true; e.Groups = []string{"X25519", "P-256"} }), PinnedClassical},
		{"lib too old wins over pinned", with(func(e *Endpoint) {
			e.LibraryVersion = "3.0.13"
			e.GroupsSet = true
			e.Groups = []string{"X25519"}
		}), LibTooOld},
		{"pq disabled", with(func(e *Endpoint) {
			e.Stack = "go"
			e.TLSLibrary = "Go"
			e.LibraryVersion = "1.24.0"
			e.PQDisabled = "GODEBUG=tlsmlkem=0"
		}), PQDisabled},
		{"tls12 only", with(func(e *Endpoint) { e.TLS13 = false }), TLS12Only},
		{"managed", with(func(e *Endpoint) { e.Managed = "ELBSecurityPolicy-2016-08"; e.TLSLibrary = ""; e.LibraryVersion = "" }), ManagedPolicy},
		{"client pinned", with(func(e *Endpoint) { e.Direction = Outbound; e.GroupsSet = true; e.Groups = []string{"P-256"} }), ClientPinned},
		{"trap", with(func(e *Endpoint) {
			e.GroupsSet = true
			e.Groups = []string{"X25519MLKEM768", "P-384"}
			e.Tiers = [][]string{{"X25519MLKEM768", "P-384"}}
		}), FallbackTrap},
		{"ready tiered", with(func(e *Endpoint) {
			e.GroupsSet = true
			e.Groups = []string{"X25519MLKEM768", "P-384"}
			e.Tiers = [][]string{{"X25519MLKEM768"}, {"P-384"}}
		}), Ready},
		{"profile mismatch", with(func(e *Endpoint) {
			e.GroupsSet = true
			e.Groups = []string{"X25519MLKEM768", "X25519", "P-256"}
			e.Tiers = [][]string{{"X25519MLKEM768"}, {"X25519", "P-256"}}
		}), ProfileMismatch},
		{"library default", base, Ready},
	}
	for _, c := range cases {
		if got := Classify(c.ep, aligned); got.Code != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got.Code, c.want)
		}
	}
}

func TestLibrarySupport(t *testing.T) {
	for _, c := range []struct {
		lib, v       string
		supports, ok bool
	}{
		{"OpenSSL", "3.0.13", false, true}, {"OpenSSL", "3.5.0", true, true}, {"openssl", "4.0.1", true, true},
		{"Go", "1.23.4", false, true}, {"Go", "1.24", true, true}, {"rustls", "0.23.26", false, true},
		{"rustls", "0.23.27", true, true}, {"node", "22.1.0", false, true}, {"node", "24.0.0", true, true},
		{"jdk", "21", false, true}, {"jdk", "27", true, true}, {"OpenSSL", "", false, false}, {"mystery", "1.0", false, false},
	} {
		s, ok := LibrarySupportsHybrid(c.lib, c.v)
		if s != c.supports || ok != c.ok {
			t.Errorf("%s %s: got %v,%v", c.lib, c.v, s, ok)
		}
	}
}
