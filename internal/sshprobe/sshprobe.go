// Package sshprobe is a wire-level SSH probe. It reads what a server offers
// from the first, unencrypted flight of the protocol (RFC 4253): the version
// banner and SSH_MSG_KEXINIT. Nothing here trusts configuration files.
//
// The probe sends its own banner and a KEXINIT with a caller-chosen key
// exchange list and host key list, reads the server's KEXINIT and computes
// the negotiated algorithms as RFC 4253 section 7.1 defines them. For key
// exchange methods it can drive with the standard library
// (mlkem768x25519-sha256, curve25519-sha256, ecdh-sha2-nistp*) it also sends
// the key exchange init message and reads the server's reply, which is still
// in the clear: that confirms the server accepted the negotiation, yields
// the host key, and lets the probe verify the host's signature over the
// exchange hash. It never authenticates as a user and never reads a shell.
//
// The package uses the standard library only.
package sshprobe

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"crypto/mlkem"
)

// Algorithm names used across Pledge.
const (
	KexMLKEM768X25519   = "mlkem768x25519-sha256"
	KexSNTRUP761X25519  = "sntrup761x25519-sha512"
	KexSNTRUP761X25519O = "sntrup761x25519-sha512@openssh.com"
	KexCurve25519       = "curve25519-sha256"
	KexCurve25519LibSSH = "curve25519-sha256@libssh.org"

	HostKeyMLDSA44Ed25519 = "ssh-mldsa44-ed25519"
	HostKeyEd25519        = "ssh-ed25519"
)

// Message numbers (RFC 4253 section 12, RFC 5656).
const (
	msgDisconnect   = 1
	msgIgnore       = 2
	msgUnimplmented = 3
	msgDebug        = 4
	msgKexInit      = 20
	msgNewKeys      = 21
	msgKexECDHInit  = 30
	msgKexECDHReply = 31
)

// IsPseudoKex reports whether a name in a kex list is a signalling value
// rather than a key exchange method (RFC 8308 ext-info, OpenSSH strict KEX).
func IsPseudoKex(name string) bool {
	switch name {
	case "ext-info-c", "ext-info-s", "kex-strict-c-v00@openssh.com", "kex-strict-s-v00@openssh.com":
		return true
	}
	return false
}

// IsHybridKex reports whether a key exchange method is a post-quantum hybrid.
func IsHybridKex(name string) bool {
	return strings.HasPrefix(name, "mlkem") || strings.HasPrefix(name, "sntrup")
}

// IsHybridHostKey reports whether a host key algorithm is a post-quantum
// hybrid signature. Only the final name counts: OpenSSH 10.4 and 10.5 shipped
// an experimental variant with an @openssh.com suffix whose keys are not
// compatible and must be regenerated.
func IsHybridHostKey(name string) bool {
	return name == HostKeyMLDSA44Ed25519 || name == HostKeyMLDSA44Ed25519+"-cert"
}

// IsExperimentalHostKey reports the pre-standard names of OpenSSH 10.4/10.5.
func IsExperimentalHostKey(name string) bool {
	return strings.Contains(name, "mldsa") && strings.HasSuffix(name, "@openssh.com")
}

// Outcome is how the first flight ended.
type Outcome string

const (
	// Negotiated: both sides share a key exchange method, a host key
	// algorithm and transport algorithms. When Exchanged is also set the
	// server went on to answer the key exchange.
	Negotiated Outcome = "negotiated"
	// NoMatch: the lists have nothing in common, so a real client is refused.
	NoMatch Outcome = "refused"
	// Disconnected: the lists match, yet the server ended the connection.
	Disconnected Outcome = "disconnected"
)

// Spec is the client the probe pretends to be.
type Spec struct {
	Kex     []string // key exchange methods, most preferred first
	HostKey []string // host key algorithms, most preferred first
	// Software is the software part of the banner; default "Pledge_probe".
	Software string
	Timeout  time.Duration
	// NoExchange stops after the server's KEXINIT, without sending the key
	// exchange init message.
	NoExchange bool
}

// Result is what one probe observed.
type Result struct {
	Banner   string // the server's identification string, without CR LF
	Software string // e.g. "OpenSSH_10.6p2"
	Version  string // e.g. "10.6p2" when the software is OpenSSH

	ServerKex     []string // as sent, pseudo-algorithms included
	ServerHostKey []string
	ServerCiphers []string // server to client
	ServerMACs    []string
	StrictKex     bool // the server announced kex-strict-s-v00@openssh.com

	Outcome Outcome
	Reason  string // why not negotiated
	Kex     string // negotiated key exchange method
	HostKey string // negotiated host key algorithm

	// Exchanged is set when the probe drove the key exchange and the server
	// answered with its host key and signature.
	Exchanged   bool
	HostKeyType string // key type inside the host key blob, e.g. "ssh-rsa"
	HostKeyBlob []byte
	Fingerprint string // SHA256:... as ssh-keygen -l prints it
	// SignatureChecked is set when the probe knows how to verify the
	// signature algorithm; SignatureOK is the result.
	SignatureChecked bool
	SignatureOK      bool
	NewKeys          bool // the server sent SSH_MSG_NEWKEYS after its reply

	Transcript string
}

// Summary is a one-word description for reports.
func (r Result) Summary() string {
	switch r.Outcome {
	case Negotiated:
		return r.Kex
	case NoMatch:
		return "refused"
	}
	return string(r.Outcome)
}

// OffersKex reports whether the server's list holds the method.
func (r Result) OffersKex(name string) bool { return contains(r.ServerKex, name) }

// OffersHostKey reports whether the server's list holds the algorithm.
func (r Result) OffersHostKey(name string) bool { return contains(r.ServerHostKey, name) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// CanExchange reports whether the probe can drive a key exchange method
// itself, and so confirm that the server accepts it.
func CanExchange(kex string) bool {
	switch kex {
	case KexMLKEM768X25519, KexCurve25519, KexCurve25519LibSSH, "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521":
		return true
	}
	return false
}

// Negotiate applies RFC 4253 section 7.1 to one name-list pair: the first
// algorithm on the client's list that is also on the server's. Signalling
// names never match.
func Negotiate(client, server []string) (string, bool) {
	for _, c := range client {
		if IsPseudoKex(c) {
			continue
		}
		if contains(server, c) {
			return c, true
		}
	}
	return "", false
}

var (
	defaultCiphers = []string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"}
	defaultMACs    = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"}
	defaultComp    = []string{"none", "zlib@openssh.com"}
)

var opensshRE = regexp.MustCompile(`^OpenSSH_(\d+\.\d+(?:\.\d+)?(?:p\d+)?)`)

// ParseBanner splits "SSH-2.0-OpenSSH_10.6p2 Ubuntu-1" into software and,
// for OpenSSH, version.
func ParseBanner(banner string) (software, version string) {
	rest := strings.TrimPrefix(banner, "SSH-2.0-")
	rest = strings.TrimPrefix(rest, "SSH-1.99-")
	software = strings.SplitN(rest, " ", 2)[0]
	if m := opensshRE.FindStringSubmatch(software); m != nil {
		version = m[1]
	}
	return software, version
}

// OpenSSHVersion parses "10.6p2", "OpenSSH_9.6p1" or "9.9" into numbers.
func OpenSSHVersion(v string) (major, minor int, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "OpenSSH_")
	m := regexp.MustCompile(`^(\d+)\.(\d+)`).FindStringSubmatch(v)
	if m == nil {
		return 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return major, minor, true
}

// AtLeast reports whether an OpenSSH version string is at least major.minor.
// ok is false when the version cannot be parsed.
func AtLeast(v string, major, minor int) (atLeast, ok bool) {
	a, b, ok := OpenSSHVersion(v)
	if !ok {
		return false, false
	}
	return a > major || (a == major && b >= minor), true
}

// Probe connects to addr and runs the first flight.
func Probe(addr string, spec Spec) (Result, error) {
	timeout := spec.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return Result{}, fmt.Errorf("sshprobe: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	return Run(conn, spec)
}

// Run performs the probe over an established connection.
func Run(conn io.ReadWriter, spec Spec) (res Result, err error) {
	var tr strings.Builder
	defer func() { res.Transcript = tr.String() }()
	if len(spec.Kex) == 0 || len(spec.HostKey) == 0 {
		return res, errors.New("sshprobe: the client needs at least one key exchange method and one host key algorithm")
	}
	software := spec.Software
	if software == "" {
		software = "Pledge_probe"
	}
	clientBanner := "SSH-2.0-" + software
	if _, err := io.WriteString(conn, clientBanner+"\r\n"); err != nil {
		return res, fmt.Errorf("sshprobe: send banner: %w", err)
	}
	fmt.Fprintf(&tr, "> %s\n", clientBanner)

	br := bufio.NewReader(conn)
	banner, err := readBanner(br)
	if err != nil {
		return res, err
	}
	res.Banner = banner
	res.Software, res.Version = ParseBanner(banner)
	fmt.Fprintf(&tr, "< %s\n", banner)

	clientInit := buildKexInit(spec)
	if err := writePacket(conn, clientInit); err != nil {
		return res, fmt.Errorf("sshprobe: send KEXINIT: %w", err)
	}
	fmt.Fprintf(&tr, "> KEXINIT kex=%s hostkey=%s\n", strings.Join(spec.Kex, ","), strings.Join(spec.HostKey, ","))

	serverInit, err := readMessage(br, &tr)
	if err != nil {
		return res, fmt.Errorf("sshprobe: reading the server's KEXINIT: %w", err)
	}
	if serverInit[0] != msgKexInit {
		return res, fmt.Errorf("sshprobe: expected KEXINIT, got message %d", serverInit[0])
	}
	lists, err := parseKexInit(serverInit)
	if err != nil {
		return res, err
	}
	res.ServerKex, res.ServerHostKey = lists[0], lists[1]
	res.ServerCiphers, res.ServerMACs = lists[3], lists[5]
	res.StrictKex = contains(res.ServerKex, "kex-strict-s-v00@openssh.com")
	fmt.Fprintf(&tr, "< KEXINIT kex=%s hostkey=%s\n", strings.Join(res.ServerKex, ","), strings.Join(res.ServerHostKey, ","))

	// RFC 4253 section 7.1.
	var ok bool
	if res.Kex, ok = Negotiate(spec.Kex, res.ServerKex); !ok {
		res.Outcome, res.Reason = NoMatch, "no matching key exchange method"
	} else if res.HostKey, ok = Negotiate(spec.HostKey, res.ServerHostKey); !ok {
		res.Outcome, res.Reason = NoMatch, "no matching host key algorithm"
	} else if _, ok = Negotiate(defaultCiphers, lists[2]); !ok {
		res.Outcome, res.Reason = NoMatch, "no matching cipher"
	} else if _, ok = Negotiate(defaultCiphers, lists[3]); !ok {
		res.Outcome, res.Reason = NoMatch, "no matching cipher"
	} else {
		res.Outcome = Negotiated
	}
	if res.Outcome == NoMatch {
		res.Kex, res.HostKey = "", ""
		fmt.Fprintf(&tr, "= %s\n", res.Reason)
		// The server reaches the same conclusion and ends the connection.
		if msg, err := readMessage(br, &tr); err == nil && msg[0] == msgDisconnect {
			fmt.Fprintf(&tr, "< DISCONNECT %s\n", disconnectText(msg))
		} else if err != nil {
			fmt.Fprintf(&tr, "< connection closed\n")
		}
		return res, nil
	}
	fmt.Fprintf(&tr, "= kex %s, host key %s\n", res.Kex, res.HostKey)
	if spec.NoExchange || !CanExchange(res.Kex) {
		return res, nil
	}

	// Drive the key exchange far enough to read the host key and signature.
	kx, err := newExchange(res.Kex)
	if err != nil {
		return res, err
	}
	b := &builder{}
	b.u8(msgKexECDHInit)
	b.str(kx.init)
	if err := writePacket(conn, b.b); err != nil {
		return res, fmt.Errorf("sshprobe: send key exchange init: %w", err)
	}
	fmt.Fprintf(&tr, "> KEX_ECDH_INIT %d bytes\n", len(kx.init))
	reply, err := readMessage(br, &tr)
	if err != nil {
		res.Outcome, res.Reason = Disconnected, "the server closed the connection after the key exchange init"
		fmt.Fprintf(&tr, "< connection closed: %v\n", err)
		return res, nil
	}
	if reply[0] == msgDisconnect {
		res.Outcome, res.Reason = Disconnected, disconnectText(reply)
		fmt.Fprintf(&tr, "< DISCONNECT %s\n", res.Reason)
		return res, nil
	}
	if reply[0] != msgKexECDHReply {
		res.Outcome, res.Reason = Disconnected, fmt.Sprintf("unexpected message %d in reply to the key exchange init", reply[0])
		return res, nil
	}
	p := &parser{b: reply[1:]}
	hostKey, serverPub, sig := p.str(), p.str(), p.str()
	if p.err != nil {
		return res, fmt.Errorf("sshprobe: malformed key exchange reply: %w", p.err)
	}
	res.Exchanged = true
	res.HostKeyBlob = hostKey
	res.HostKeyType = string((&parser{b: hostKey}).str())
	res.Fingerprint = Fingerprint(hostKey)
	fmt.Fprintf(&tr, "< KEX_ECDH_REPLY host key %s %s\n", res.HostKeyType, res.Fingerprint)

	secret, err := kx.finish(serverPub)
	if err != nil {
		res.Reason = "the server's key exchange reply is not valid: " + err.Error()
		fmt.Fprintf(&tr, "= %s\n", res.Reason)
	} else {
		h := kx.hash()
		hb := &builder{}
		hb.str([]byte(clientBanner))
		hb.str([]byte(banner))
		hb.str(clientInit)
		hb.str(serverInit)
		hb.str(hostKey)
		hb.str(kx.init)
		hb.str(serverPub)
		hb.raw(secret)
		h.Write(hb.b)
		checked, verr := verifySignature(res.HostKey, hostKey, h.Sum(nil), sig)
		res.SignatureChecked = checked
		res.SignatureOK = checked && verr == nil
		switch {
		case !checked:
			fmt.Fprintf(&tr, "= signature algorithm %s not verified by the probe\n", res.HostKey)
		case verr != nil:
			res.Reason = "host signature did not verify: " + verr.Error()
			fmt.Fprintf(&tr, "= %s\n", res.Reason)
		default:
			fmt.Fprintf(&tr, "= host signature (%s) verifies over the exchange hash\n", res.HostKey)
		}
	}
	if msg, err := readMessage(br, &tr); err == nil && msg[0] == msgNewKeys {
		res.NewKeys = true
		fmt.Fprintf(&tr, "< NEWKEYS\n")
	}
	return res, nil
}

// Fingerprint renders a host key blob the way ssh-keygen -l does.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func readBanner(br *bufio.Reader) (string, error) {
	// RFC 4253 section 4.2: the server may send other lines first.
	for i := 0; i < 64; i++ {
		line, err := readLine(br, 1024)
		if err != nil {
			return "", fmt.Errorf("sshprobe: reading the server banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return "", fmt.Errorf("sshprobe: server speaks %q, not SSH 2", line)
			}
			return line, nil
		}
	}
	return "", errors.New("sshprobe: no SSH banner in the first 64 lines")
}

func readLine(br *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for sb.Len() <= max {
		c, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimRight(sb.String(), "\r"), nil
		}
		sb.WriteByte(c)
	}
	return "", errors.New("line too long")
}

// writePacket frames a payload as an unencrypted binary packet (RFC 4253
// section 6): length, padding length, payload, random padding, no MAC.
func writePacket(w io.Writer, payload []byte) error {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	pkt := make([]byte, 5+len(payload)+pad)
	binary.BigEndian.PutUint32(pkt, uint32(1+len(payload)+pad))
	pkt[4] = byte(pad)
	copy(pkt[5:], payload)
	rand.Read(pkt[5+len(payload):])
	_, err := w.Write(pkt)
	return err
}

func readPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	pad := int(hdr[4])
	if n < 2 || n > 256*1024 || pad+1 >= int(n)+1 || int(n)-1-pad < 1 {
		return nil, fmt.Errorf("bad packet length %d (padding %d)", n, pad)
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:len(body)-pad], nil
}

// readMessage returns the next message that is not IGNORE or DEBUG.
func readMessage(r io.Reader, tr *strings.Builder) ([]byte, error) {
	for i := 0; i < 16; i++ {
		msg, err := readPacket(r)
		if err != nil {
			return nil, err
		}
		switch msg[0] {
		case msgIgnore, msgDebug, msgUnimplmented:
			fmt.Fprintf(tr, "< message %d (skipped)\n", msg[0])
			continue
		}
		return msg, nil
	}
	return nil, errors.New("too many ignorable messages")
}

func disconnectText(msg []byte) string {
	p := &parser{b: msg[1:]}
	code := p.u32()
	desc := string(p.str())
	if p.err != nil {
		return "disconnect"
	}
	return fmt.Sprintf("disconnect %d: %s", code, desc)
}

func buildKexInit(spec Spec) []byte {
	b := &builder{}
	b.u8(msgKexInit)
	cookie := make([]byte, 16)
	rand.Read(cookie)
	b.raw(cookie)
	b.nameList(spec.Kex)
	b.nameList(spec.HostKey)
	b.nameList(defaultCiphers)
	b.nameList(defaultCiphers)
	b.nameList(defaultMACs)
	b.nameList(defaultMACs)
	b.nameList(defaultComp)
	b.nameList(defaultComp)
	b.nameList(nil) // languages
	b.nameList(nil)
	b.u8(0)  // first_kex_packet_follows
	b.u32(0) // reserved
	return b.b
}

// parseKexInit returns the ten name-lists of a KEXINIT payload.
func parseKexInit(msg []byte) ([10][]string, error) {
	var lists [10][]string
	if len(msg) < 17 || msg[0] != msgKexInit {
		return lists, errors.New("sshprobe: not a KEXINIT message")
	}
	p := &parser{b: msg[17:]}
	for i := range lists {
		s := string(p.str())
		if s != "" {
			lists[i] = strings.Split(s, ",")
		}
	}
	if p.err != nil {
		return lists, fmt.Errorf("sshprobe: malformed KEXINIT: %w", p.err)
	}
	return lists, nil
}

// exchange is one client-side key exchange.
type exchange struct {
	init   []byte
	finish func(serverPub []byte) (encodedSecret []byte, err error)
	hash   func() hash.Hash
}

func newExchange(kex string) (*exchange, error) {
	switch kex {
	case KexCurve25519, KexCurve25519LibSSH:
		return ecdhExchange(ecdh.X25519(), sha256.New)
	case "ecdh-sha2-nistp256":
		return ecdhExchange(ecdh.P256(), sha256.New)
	case "ecdh-sha2-nistp384":
		return ecdhExchange(ecdh.P384(), sha512.New384)
	case "ecdh-sha2-nistp521":
		return ecdhExchange(ecdh.P521(), sha512.New)
	case KexMLKEM768X25519:
		// draft-ietf-sshm-mlkem-hybrid-kex: C_INIT = ML-KEM-768 encapsulation
		// key || X25519 public key; S_REPLY = ciphertext || X25519 public key;
		// K = SHA-256(K_PQ || K_CL), encoded as a string.
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		x, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		init := append(append([]byte{}, dk.EncapsulationKey().Bytes()...), x.PublicKey().Bytes()...)
		return &exchange{init: init, hash: sha256.New, finish: func(reply []byte) ([]byte, error) {
			if len(reply) != mlkem.CiphertextSize768+32 {
				return nil, fmt.Errorf("reply is %d bytes, want %d", len(reply), mlkem.CiphertextSize768+32)
			}
			kpq, err := dk.Decapsulate(reply[:mlkem.CiphertextSize768])
			if err != nil {
				return nil, err
			}
			peer, err := ecdh.X25519().NewPublicKey(reply[mlkem.CiphertextSize768:])
			if err != nil {
				return nil, err
			}
			kcl, err := x.ECDH(peer)
			if err != nil {
				return nil, err
			}
			k := sha256.Sum256(append(kpq, kcl...))
			b := &builder{}
			b.str(k[:])
			return b.b, nil
		}}, nil
	}
	return nil, fmt.Errorf("sshprobe: cannot drive key exchange %s", kex)
}

func ecdhExchange(curve ecdh.Curve, h func() hash.Hash) (*exchange, error) {
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &exchange{init: priv.PublicKey().Bytes(), hash: h, finish: func(reply []byte) ([]byte, error) {
		peer, err := curve.NewPublicKey(reply)
		if err != nil {
			return nil, err
		}
		k, err := priv.ECDH(peer)
		if err != nil {
			return nil, err
		}
		b := &builder{}
		b.mpint(k)
		return b.b, nil
	}}, nil
}

type builder struct{ b []byte }

func (w *builder) u8(v uint8)   { w.b = append(w.b, v) }
func (w *builder) u32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *builder) raw(v []byte) { w.b = append(w.b, v...) }
func (w *builder) str(v []byte) {
	w.u32(uint32(len(v)))
	w.raw(v)
}
func (w *builder) nameList(names []string) { w.str([]byte(strings.Join(names, ","))) }

// mpint writes an unsigned big-endian integer (RFC 4251 section 5).
func (w *builder) mpint(v []byte) {
	v = bytes.TrimLeft(v, "\x00")
	if len(v) > 0 && v[0]&0x80 != 0 {
		v = append([]byte{0}, v...)
	}
	w.str(v)
}

type parser struct {
	b   []byte
	err error
}

func (p *parser) u32() uint32 {
	if p.err != nil || len(p.b) < 4 {
		p.err = io.ErrUnexpectedEOF
		return 0
	}
	v := binary.BigEndian.Uint32(p.b)
	p.b = p.b[4:]
	return v
}

func (p *parser) str() []byte {
	n := p.u32()
	if p.err != nil || uint32(len(p.b)) < n {
		p.err = io.ErrUnexpectedEOF
		return nil
	}
	v := p.b[:n]
	p.b = p.b[n:]
	return v
}
