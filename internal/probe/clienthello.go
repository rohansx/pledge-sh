package probe

import (
	"encoding/binary"
	"errors"
)

// ClientHello is what a TLS client put on the wire: the groups it supports,
// in order, and the groups it sent key shares for. It is read from the
// bytes the client sent, never from the client's configuration.
type ClientHello struct {
	LegacyVersion uint16   `json:"legacy_version"`
	Versions      []uint16 `json:"supported_versions,omitempty"` // empty when the extension is absent
	Groups        []Group  `json:"supported_groups"`
	KeyShares     []Group  `json:"key_shares,omitempty"`
	ServerName    string   `json:"server_name,omitempty"`
}

// OffersTLS13 reports whether the hello lists TLS 1.3 in supported_versions.
func (h ClientHello) OffersTLS13() bool {
	for _, v := range h.Versions {
		if v == 0x0304 {
			return true
		}
	}
	return false
}

// Offers reports whether g is in supported_groups.
func (h ClientHello) Offers(g Group) bool {
	for _, x := range h.Groups {
		if x == g {
			return true
		}
	}
	return false
}

// Shares reports whether the hello carries a key share for g.
func (h ClientHello) Shares(g Group) bool {
	for _, x := range h.KeyShares {
		if x == g {
			return true
		}
	}
	return false
}

// isGREASE reports whether v is one of the reserved values of RFC 8701 that
// clients send to keep servers tolerant of unknown code points.
func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

type reader struct {
	b   []byte
	err bool
}

func (r *reader) take(n int) []byte {
	if r.err || n < 0 || len(r.b) < n {
		r.err = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() int {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return int(b[0])
}

func (r *reader) u16() int {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(b))
}

var errBadClientHello = errors.New("probe: malformed ClientHello")

// ParseClientHello parses the body of a ClientHello handshake message (the
// bytes after the four-byte handshake header). It is strict: every length
// must add up, so random bytes do not parse.
func ParseClientHello(body []byte) (ClientHello, error) {
	var h ClientHello
	r := &reader{b: body}
	h.LegacyVersion = uint16(r.u16())
	r.take(32)     // random
	r.take(r.u8()) // legacy_session_id
	suites := r.take(r.u16())
	comp := r.take(r.u8()) // compression methods
	if r.err || h.LegacyVersion>>8 != 3 || len(suites) == 0 || len(suites)%2 != 0 || len(comp) == 0 {
		return h, errBadClientHello
	}
	if len(r.b) == 0 {
		return h, nil // no extensions
	}
	exts := &reader{b: r.take(r.u16())}
	if r.err || len(r.b) != 0 {
		return h, errBadClientHello
	}
	for len(exts.b) > 0 {
		typ := exts.u16()
		data := &reader{b: exts.take(exts.u16())}
		if exts.err {
			return h, errBadClientHello
		}
		switch typ {
		case 0: // server_name
			list := &reader{b: data.take(data.u16())}
			for len(list.b) > 0 && !list.err {
				kind := list.u8()
				name := list.take(list.u16())
				if kind == 0 && h.ServerName == "" {
					h.ServerName = string(name)
				}
			}
			data.err = data.err || list.err
		case 10: // supported_groups
			list := &reader{b: data.take(data.u16())}
			for len(list.b) > 0 && !list.err {
				if g := uint16(list.u16()); !isGREASE(g) {
					h.Groups = append(h.Groups, Group(g))
				}
			}
			data.err = data.err || list.err
		case 43: // supported_versions
			list := &reader{b: data.take(data.u8())}
			for len(list.b) > 0 && !list.err {
				if v := uint16(list.u16()); !isGREASE(v) {
					h.Versions = append(h.Versions, v)
				}
			}
			data.err = data.err || list.err
		case 51: // key_share
			list := &reader{b: data.take(data.u16())}
			for len(list.b) > 0 && !list.err {
				g := uint16(list.u16())
				list.take(list.u16())
				if !isGREASE(g) {
					h.KeyShares = append(h.KeyShares, Group(g))
				}
			}
			data.err = data.err || list.err
		}
		if data.err {
			return h, errBadClientHello
		}
	}
	return h, nil
}

// ClientHellos extracts every ClientHello from the bytes one client sent on
// one connection. A second hello means the server asked the client to retry
// (HelloRetryRequest). Records after the client's ChangeCipherSpec may be
// encrypted, so from then on only a record that holds exactly one
// well-formed ClientHello counts.
func ClientHellos(raw []byte) []ClientHello {
	var out []ClientHello
	var pending []byte // reassembled plaintext handshake bytes
	afterCCS := false
	for len(raw) >= 5 {
		typ := raw[0]
		n := int(binary.BigEndian.Uint16(raw[3:5]))
		if raw[1] != 3 || len(raw) < 5+n {
			break
		}
		payload := raw[5 : 5+n]
		raw = raw[5+n:]
		switch typ {
		case 20: // change_cipher_spec
			afterCCS = true
			pending = nil
		case 22: // handshake
			if afterCCS {
				if len(payload) >= 4 && payload[0] == 1 && int(payload[1])<<16|int(payload[2])<<8|int(payload[3]) == len(payload)-4 {
					if h, err := ParseClientHello(payload[4:]); err == nil {
						out = append(out, h)
					}
				}
				continue
			}
			pending = append(pending, payload...)
			for len(pending) >= 4 {
				size := int(pending[1])<<16 | int(pending[2])<<8 | int(pending[3])
				if len(pending) < 4+size {
					break
				}
				if pending[0] == 1 {
					if h, err := ParseClientHello(pending[4 : 4+size]); err == nil {
						out = append(out, h)
					}
				}
				pending = pending[4+size:]
			}
		}
	}
	return out
}
