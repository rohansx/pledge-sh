// Package probe speaks just enough TLS to observe key exchange negotiation.
//
// Hello sends a hand-built ClientHello whose supported_groups and key_share
// lists are controlled independently, then reads the server's first flight.
// ServerHello, HelloRetryRequest and alerts are all sent in the clear, so the
// negotiated group is read from the wire, never from configuration.
//
// Handshake completes a real handshake with crypto/tls as an independent
// second implementation and captures the certificate chain.
package probe

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Group is a TLS NamedGroup code point.
type Group uint16

const (
	P256               Group = 23
	P384               Group = 24
	P521               Group = 25
	X25519             Group = 29
	X448               Group = 30
	FFDHE2048          Group = 256
	FFDHE3072          Group = 257
	MLKEM768           Group = 513
	MLKEM1024          Group = 514
	SecP256r1MLKEM768  Group = 4587
	X25519MLKEM768     Group = 4588
	SecP384r1MLKEM1024 Group = 4589
)

var groupNames = map[Group]string{
	P256: "P-256", P384: "P-384", P521: "P-521", X25519: "X25519", X448: "X448",
	FFDHE2048: "ffdhe2048", FFDHE3072: "ffdhe3072",
	MLKEM768: "MLKEM768", MLKEM1024: "MLKEM1024",
	SecP256r1MLKEM768: "SecP256r1MLKEM768", X25519MLKEM768: "X25519MLKEM768",
	SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
}

var groupAliases = map[string]Group{
	"p-256": P256, "p256": P256, "prime256v1": P256, "secp256r1": P256,
	"p-384": P384, "p384": P384, "secp384r1": P384,
	"p-521": P521, "p521": P521, "secp521r1": P521,
	"x25519": X25519, "x448": X448, "ffdhe2048": FFDHE2048, "ffdhe3072": FFDHE3072,
	"mlkem768": MLKEM768, "ml-kem-768": MLKEM768, "mlkem1024": MLKEM1024, "ml-kem-1024": MLKEM1024,
	"secp256r1mlkem768": SecP256r1MLKEM768, "x25519mlkem768": X25519MLKEM768,
	"secp384r1mlkem1024": SecP384r1MLKEM1024,
	"curvep256":          P256, "curvep384": P384, "curvep521": P521,
}

// String returns the canonical name used in pledge records and policy files.
func (g Group) String() string {
	if n, ok := groupNames[g]; ok {
		return n
	}
	if g == 0 {
		return ""
	}
	return fmt.Sprintf("group(0x%04x)", uint16(g))
}

// MarshalText makes groups readable in JSON output.
func (g Group) MarshalText() ([]byte, error) { return []byte(g.String()), nil }

// UnmarshalText parses any accepted spelling.
func (g *Group) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*g = 0
		return nil
	}
	v, ok := ParseGroup(string(b))
	if !ok {
		return fmt.Errorf("unknown group %q", b)
	}
	*g = v
	return nil
}

// ParseGroup accepts OpenSSL, Go, IANA and NIST spellings, case-insensitively.
func ParseGroup(s string) (Group, bool) {
	g, ok := groupAliases[strings.ToLower(strings.TrimSpace(s))]
	return g, ok
}

// IsHybrid reports whether the group combines a classical exchange with ML-KEM.
func (g Group) IsHybrid() bool {
	return g == X25519MLKEM768 || g == SecP256r1MLKEM768 || g == SecP384r1MLKEM1024
}

// IsPostQuantum reports whether the group resists a quantum attacker.
func (g Group) IsPostQuantum() bool {
	return g.IsHybrid() || g == MLKEM768 || g == MLKEM1024
}

// Outcome is what the server sent first.
type Outcome string

const (
	ServerHello       Outcome = "server_hello"
	HelloRetryRequest Outcome = "hello_retry_request"
	Alert             Outcome = "alert"
	Closed            Outcome = "closed"
)

// Spec describes one synthetic client.
type Spec struct {
	ServerName string
	Groups     []Group // supported_groups, in order
	KeyShares  []Group // key_share entries, in order; ignored without TLS13
	TLS13      bool
	TLS12      bool
	Timeout    time.Duration
}

// Result is the server's observable answer.
type Result struct {
	Outcome   Outcome `json:"outcome"`
	Version   string  `json:"version,omitempty"`
	Group     Group   `json:"group,omitempty"`
	AlertCode int     `json:"alert_code,omitempty"`
	AlertName string  `json:"alert,omitempty"`
	// Transcript is a hex dump of what was sent and received, for the record.
	Transcript string `json:"-"`
}

// Connected reports whether the server accepted this client: it either
// selected a group directly or asked the client to retry with one it offers.
func (r Result) Connected() bool {
	return r.Outcome == ServerHello || r.Outcome == HelloRetryRequest
}

// Summary is the short string stored in pledge records.
func (r Result) Summary() string {
	switch r.Outcome {
	case ServerHello:
		return r.Group.String()
	case HelloRetryRequest:
		return "retry:" + r.Group.String()
	default:
		return "refused"
	}
}

var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

var alertNames = map[int]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
	47: "illegal_parameter", 50: "decode_error", 70: "protocol_version", 71: "insufficient_security",
	80: "internal_error", 86: "inappropriate_fallback", 109: "missing_extension",
	110: "unsupported_extension", 112: "unrecognized_name", 120: "no_application_protocol",
}

// Hello sends one ClientHello and reports the server's first answer.
func Hello(addr string, spec Spec) (Result, error) {
	if !spec.TLS13 && !spec.TLS12 {
		return Result{}, errors.New("probe: spec offers no TLS version")
	}
	timeout := spec.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	hello, err := buildClientHello(spec)
	if err != nil {
		return Result{}, err
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return Result{}, fmt.Errorf("probe: dial %s: %w", addr, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	var transcript bytes.Buffer
	fmt.Fprintf(&transcript, ">> ClientHello groups=%v key_shares=%v tls13=%v tls12=%v\n%s\n",
		spec.Groups, effectiveShares(spec), spec.TLS13, spec.TLS12, hex.EncodeToString(hello))
	if _, err := conn.Write(hello); err != nil {
		return Result{Outcome: Closed, Transcript: transcript.String()}, nil
	}

	res := readFirstFlight(conn, &transcript)
	res.Transcript = transcript.String()
	return res, nil
}

func effectiveShares(spec Spec) []Group {
	if !spec.TLS13 {
		return nil
	}
	return spec.KeyShares
}

// readFirstFlight parses records until the negotiated group is known.
func readFirstFlight(r io.Reader, transcript *bytes.Buffer) Result {
	var hs []byte // reassembled handshake bytes
	res := Result{Outcome: Closed}
	gotHello := false
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(r, hdr); err != nil {
			return res
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<14+2048 {
			return res
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return res
		}
		fmt.Fprintf(transcript, "<< record type=%d len=%d\n%s\n", hdr[0], n, hex.EncodeToString(body))
		switch hdr[0] {
		case 21: // alert
			if gotHello {
				// e.g. TLS 1.2 server aborted after ServerHello.
				res.Outcome = Alert
			}
			if len(body) >= 2 {
				res.Outcome = Alert
				res.AlertCode = int(body[1])
				res.AlertName = alertNames[int(body[1])]
				res.Group = 0
			}
			return res
		case 22:
			hs = append(hs, body...)
		case 20, 23:
			// ChangeCipherSpec or encrypted data: the clear part is over.
			return res
		default:
			return res
		}
		for len(hs) >= 4 {
			mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+mlen {
				break
			}
			typ, msg := hs[0], hs[4:4+mlen]
			hs = hs[4+mlen:]
			switch typ {
			case 2:
				if !parseServerHello(msg, &res) {
					return Result{Outcome: Closed}
				}
				gotHello = true
				if res.Version == "TLS1.3" || res.Outcome == HelloRetryRequest {
					return res
				}
			case 12: // ServerKeyExchange (TLS 1.2)
				if len(msg) >= 3 && msg[0] == 3 {
					res.Group = Group(binary.BigEndian.Uint16(msg[1:3]))
				}
				return res
			case 14: // ServerHelloDone without ECDHE (static RSA)
				return res
			}
		}
	}
}

func parseServerHello(msg []byte, res *Result) bool {
	// legacy_version(2) random(32) session_id(1+n) cipher(2) compression(1) extensions(2+n)
	if len(msg) < 35 {
		return false
	}
	legacy := binary.BigEndian.Uint16(msg[0:2])
	random := msg[2:34]
	p := 34
	sidLen := int(msg[p])
	p += 1 + sidLen
	if len(msg) < p+3 {
		return false
	}
	p += 3
	version := legacy
	var group Group
	if len(msg) >= p+2 {
		extLen := int(binary.BigEndian.Uint16(msg[p:]))
		p += 2
		if len(msg) < p+extLen {
			return false
		}
		exts := msg[p : p+extLen]
		for len(exts) >= 4 {
			et := binary.BigEndian.Uint16(exts[0:2])
			el := int(binary.BigEndian.Uint16(exts[2:4]))
			if len(exts) < 4+el {
				return false
			}
			data := exts[4 : 4+el]
			exts = exts[4+el:]
			switch et {
			case 43:
				if len(data) >= 2 {
					version = binary.BigEndian.Uint16(data)
				}
			case 51:
				if len(data) >= 2 {
					group = Group(binary.BigEndian.Uint16(data))
				}
			}
		}
	}
	res.Version = versionName(version)
	res.Group = group
	if bytes.Equal(random, hrrRandom) {
		res.Outcome = HelloRetryRequest
	} else {
		res.Outcome = ServerHello
	}
	return true
}

func versionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS1.3"
	case 0x0303:
		return "TLS1.2"
	case 0x0302:
		return "TLS1.1"
	case 0x0301:
		return "TLS1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

// keyShare returns a well-formed public share for the group. Servers validate
// encodings (curve points, ML-KEM encapsulation keys), so shares are real keys.
func keyShare(g Group) ([]byte, error) {
	ec := func(c ecdh.Curve) ([]byte, error) {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil
	}
	ek768 := func() ([]byte, error) {
		k, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		return k.EncapsulationKey().Bytes(), nil
	}
	ek1024 := func() ([]byte, error) {
		k, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		return k.EncapsulationKey().Bytes(), nil
	}
	cat := func(parts ...func() ([]byte, error)) ([]byte, error) {
		var out []byte
		for _, f := range parts {
			b, err := f()
			if err != nil {
				return nil, err
			}
			out = append(out, b...)
		}
		return out, nil
	}
	switch g {
	case X25519:
		return ec(ecdh.X25519())
	case P256:
		return ec(ecdh.P256())
	case P384:
		return ec(ecdh.P384())
	case P521:
		return ec(ecdh.P521())
	case MLKEM768:
		return ek768()
	case MLKEM1024:
		return ek1024()
	case X25519MLKEM768: // ML-KEM share first, then X25519
		return cat(ek768, func() ([]byte, error) { return ec(ecdh.X25519()) })
	case SecP256r1MLKEM768: // ECDH share first
		return cat(func() ([]byte, error) { return ec(ecdh.P256()) }, ek768)
	case SecP384r1MLKEM1024:
		return cat(func() ([]byte, error) { return ec(ecdh.P384()) }, ek1024)
	}
	return nil, fmt.Errorf("probe: cannot build a key share for %v", g)
}

type builder struct{ b []byte }

func (w *builder) u8(v uint8)   { w.b = append(w.b, v) }
func (w *builder) u16(v uint16) { w.b = append(w.b, byte(v>>8), byte(v)) }
func (w *builder) raw(v []byte) { w.b = append(w.b, v...) }
func (w *builder) vec16(f func(*builder)) {
	inner := &builder{}
	f(inner)
	w.u16(uint16(len(inner.b)))
	w.raw(inner.b)
}
func (w *builder) vec8(f func(*builder)) {
	inner := &builder{}
	f(inner)
	w.u8(uint8(len(inner.b)))
	w.raw(inner.b)
}
func (w *builder) ext(typ uint16, f func(*builder)) {
	w.u16(typ)
	w.vec16(f)
}

func buildClientHello(spec Spec) ([]byte, error) {
	random := make([]byte, 32)
	sessionID := make([]byte, 32)
	rand.Read(random)
	rand.Read(sessionID)

	body := &builder{}
	body.u16(0x0303)
	body.raw(random)
	body.vec8(func(b *builder) { b.raw(sessionID) })
	body.vec16(func(b *builder) {
		if spec.TLS13 {
			for _, c := range []uint16{0x1301, 0x1302, 0x1303} {
				b.u16(c)
			}
		}
		if spec.TLS12 {
			for _, c := range []uint16{0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d} {
				b.u16(c)
			}
		}
		b.u16(0x00ff) // renegotiation SCSV
	})
	body.vec8(func(b *builder) { b.u8(0) })

	var shareErr error
	body.vec16(func(e *builder) {
		if spec.ServerName != "" && net.ParseIP(spec.ServerName) == nil {
			e.ext(0, func(b *builder) {
				b.vec16(func(b *builder) {
					b.u8(0)
					b.vec16(func(b *builder) { b.raw([]byte(spec.ServerName)) })
				})
			})
		}
		e.ext(11, func(b *builder) { b.vec8(func(b *builder) { b.u8(0) }) }) // ec_point_formats
		e.ext(10, func(b *builder) {
			b.vec16(func(b *builder) {
				for _, g := range spec.Groups {
					b.u16(uint16(g))
				}
			})
		})
		e.ext(13, func(b *builder) { // signature_algorithms
			b.vec16(func(b *builder) {
				for _, s := range []uint16{0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601} {
					b.u16(s)
				}
			})
		})
		e.ext(23, func(b *builder) {}) // extended_master_secret
		if spec.TLS13 {
			e.ext(43, func(b *builder) {
				b.vec8(func(b *builder) {
					b.u16(0x0304)
					if spec.TLS12 {
						b.u16(0x0303)
					}
				})
			})
			e.ext(45, func(b *builder) { b.vec8(func(b *builder) { b.u8(1) }) }) // psk_dhe_ke
			e.ext(51, func(b *builder) {
				b.vec16(func(b *builder) {
					for _, g := range spec.KeyShares {
						share, err := keyShare(g)
						if err != nil {
							shareErr = err
							return
						}
						b.u16(uint16(g))
						b.vec16(func(b *builder) { b.raw(share) })
					}
				})
			})
		}
	})
	if shareErr != nil {
		return nil, shareErr
	}

	msg := &builder{}
	msg.u8(1)
	msg.u8(uint8(len(body.b) >> 16))
	msg.u16(uint16(len(body.b)))
	msg.raw(body.b)

	// Split across records if a large ML-KEM share pushes past one record.
	var out []byte
	rest := msg.b
	for len(rest) > 0 {
		n := min(len(rest), 16384)
		out = append(out, 22, 0x03, 0x01, byte(n>>8), byte(n))
		out = append(out, rest[:n]...)
		rest = rest[n:]
	}
	return out, nil
}

// HandshakeResult is the outcome of a complete crypto/tls handshake.
type HandshakeResult struct {
	Connected   bool     `json:"connected"`
	Version     string   `json:"version,omitempty"`
	Group       Group    `json:"group,omitempty"`
	Retried     bool     `json:"hello_retry_request"`
	ChainSHA256 []string `json:"chain_sha256,omitempty"`
	LeafKeyType string   `json:"leaf_key_type,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// Handshake completes a handshake with Go's crypto/tls, restricted to groups.
// maxVersion of 0 means TLS 1.3. Certificates are not verified: test services
// use throwaway certificates and only the key exchange is under test.
func Handshake(addr, serverName string, groups []Group, maxVersion uint16) (HandshakeResult, error) {
	ids := make([]tls.CurveID, len(groups))
	for i, g := range groups {
		ids[i] = tls.CurveID(g)
	}
	if maxVersion == 0 {
		maxVersion = tls.VersionTLS13
	}
	cfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		CurvePreferences:   ids,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         maxVersion,
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		var nerr *net.OpError
		if errors.As(err, &nerr) && nerr.Op == "dial" {
			return HandshakeResult{}, fmt.Errorf("probe: dial %s: %w", addr, err)
		}
		return HandshakeResult{Error: err.Error()}, nil
	}
	defer conn.Close()
	st := conn.ConnectionState()
	res := HandshakeResult{
		Connected: true,
		Version:   versionName(st.Version),
		Group:     Group(st.CurveID),
		Retried:   st.HelloRetryRequest,
	}
	for i, c := range st.PeerCertificates {
		sum := sha256.Sum256(c.Raw)
		res.ChainSHA256 = append(res.ChainSHA256, hex.EncodeToString(sum[:]))
		if i == 0 {
			res.LeafKeyType = c.PublicKeyAlgorithm.String()
		}
	}
	return res, nil
}
