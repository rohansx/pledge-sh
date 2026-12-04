// Package selftls holds the TLS settings of Pledge's own connections: the
// calls it makes to GitHub, GitLab, Bitbucket and model back ends, its
// database connection, and its optional HTTPS listener. A product that sells
// the move to hybrid key exchange has to have made that move itself, so every
// connection prefers the hybrid, and the group each one actually negotiated
// is recorded for the status page. In strict mode a classical handshake is
// refused.
package selftls

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Hybrid key exchange groups, most preferred first.
var hybrid = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768}

// Classical groups kept in the default mode for peers with no hybrid yet.
var classical = []tls.CurveID{tls.X25519, tls.CurveP384, tls.CurveP256}

// IsHybrid reports whether g is a hybrid post-quantum group.
func IsHybrid(g tls.CurveID) bool {
	for _, h := range hybrid {
		if g == h {
			return true
		}
	}
	return false
}

// HybridDisabled reports whether a GODEBUG value switches the hybrid off
// for the whole process, whatever the configuration says.
func HybridDisabled(godebug string) bool {
	for _, kv := range strings.Split(godebug, ",") {
		if strings.TrimSpace(kv) == "tlsmlkem=0" {
			return true
		}
	}
	return false
}

// Conn is one kind of handshake Pledge took part in.
type Conn struct {
	Direction string    `json:"direction"` // outbound | inbound
	Peer      string    `json:"peer"`      // host name for outbound; empty for inbound
	Group     string    `json:"group"`
	Hybrid    bool      `json:"hybrid"`
	Refused   string    `json:"refused,omitempty"` // why strict mode refused it
	Count     int       `json:"count"`
	Last      time.Time `json:"last"`
}

// Conns records handshakes and builds TLS configurations. The zero value
// prefers the hybrid and keeps classical groups for peers that lack it.
type Conns struct {
	Strict bool

	mu   sync.Mutex
	seen map[string]*Conn
}

// Default is the process-wide recorder used by clients built without one.
var Default = &Conns{}

func (c *Conns) groups() []tls.CurveID {
	if c.Strict {
		return append([]tls.CurveID{}, hybrid...)
	}
	return append(append([]tls.CurveID{}, hybrid...), classical...)
}

func (c *Conns) note(dir, peer string, g tls.CurveID, refused string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]*Conn{}
	}
	key := dir + "\x00" + peer + "\x00" + g.String() + "\x00" + refused
	x := c.seen[key]
	if x == nil {
		x = &Conn{Direction: dir, Peer: peer, Group: g.String(), Hybrid: IsHybrid(g), Refused: refused}
		c.seen[key] = x
	}
	x.Count++
	x.Last = time.Now().UTC()
}

// Seen returns what was recorded, outbound first, then by peer and group.
func (c *Conns) Seen() []Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Conn, 0, len(c.seen))
	for _, x := range c.seen {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Direction != b.Direction {
			return a.Direction > b.Direction
		}
		if a.Peer != b.Peer {
			return a.Peer < b.Peer
		}
		return a.Group < b.Group
	})
	return out
}

func (c *Conns) check(dir, peer string, cs tls.ConnectionState) error {
	g := cs.CurveID
	if c.Strict && !IsHybrid(g) {
		why := fmt.Sprintf("negotiated %s, not a hybrid group", g)
		c.note(dir, peer, g, why)
		return fmt.Errorf("selftls: %s handshake with %q %s; strict mode accepts only a hybrid key exchange", dir, peer, why)
	}
	c.note(dir, peer, g, "")
	return nil
}

// ClientConfig returns a client configuration for connections to host.
func (c *Conns) ClientConfig(host string) *tls.Config {
	min := uint16(tls.VersionTLS12)
	if c.Strict {
		min = tls.VersionTLS13
	}
	return &tls.Config{MinVersion: min, CurvePreferences: c.groups(),
		VerifyConnection: func(cs tls.ConnectionState) error {
			peer := cs.ServerName
			if peer == "" {
				peer = host
			}
			return c.check("outbound", peer, cs)
		}}
}

// ServerConfig returns the configuration for Pledge's own HTTPS listener.
// The hybrid comes first, so a client that offers it negotiates it even when
// its first key share is classical.
func (c *Conns) ServerConfig() *tls.Config {
	min := uint16(tls.VersionTLS12)
	if c.Strict {
		min = tls.VersionTLS13
	}
	return &tls.Config{MinVersion: min, CurvePreferences: c.groups(),
		VerifyConnection: func(cs tls.ConnectionState) error { return c.check("inbound", "", cs) }}
}

// Client returns an HTTP client whose connections use ClientConfig. Each
// connection is dialled here, so it is recorded under the host it was made
// to even when no server name is sent (an IP address).
func (c *Conns) Client(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = c.ClientConfig("")
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		cfg := tr.TLSClientConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		cfg.VerifyConnection = func(cs tls.ConnectionState) error { return c.check("outbound", host, cs) }
		raw, err := (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			if c.Strict && !strings.Contains(err.Error(), "selftls:") {
				c.note("outbound", host, 0, "no hybrid group in common")
				return nil, fmt.Errorf("selftls: handshake with %q failed in strict mode, which offers only hybrid groups: %w", host, err)
			}
			return nil, err
		}
		return conn, nil
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

// NewRecorded returns a recorder holding the given connections, for tests
// and for showing a saved snapshot.
func NewRecorded(cs []Conn) *Conns {
	c := &Conns{seen: map[string]*Conn{}}
	for i := range cs {
		x := cs[i]
		c.seen[x.Direction+"\x00"+x.Peer+"\x00"+x.Group+"\x00"+x.Refused] = &x
	}
	return c
}
