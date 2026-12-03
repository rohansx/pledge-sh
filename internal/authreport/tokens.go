package authreport

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
)

// Transport limits a signed token must fit in.
const (
	// CookieLimit is the size browsers guarantee for one cookie, name and
	// attributes included (RFC 6265 section 6.1).
	CookieLimit = 4096
	// HeaderLimit is the default request header budget of common servers
	// and proxies (nginx large_client_header_buffers, Apache
	// LimitRequestFieldSize, many load balancers).
	HeaderLimit = 8192
)

// KeyID is the key identifier placed in the header of measured tokens.
const KeyID = "2026-12-pledge-measure"

// TokenSize is one measured token. Nothing in it is estimated: the token
// was built, signed with a throwaway key, verified, and its length taken.
type TokenSize struct {
	Alg            string `json:"alg"`
	KeyBits        int    `json:"key_bits,omitempty"` // RSA only
	Class          string `json:"class"`              // urgent | stopgap | target under the default baseline
	SignatureBytes int    `json:"signature_bytes"`
	HeaderBytes    int    `json:"header_bytes"`  // JSON, before encoding
	PayloadBytes   int    `json:"payload_bytes"` // JSON, before encoding
	TokenBytes     int    `json:"token_bytes"`   // base64url(header).base64url(payload).base64url(signature)
	FitsCookie     bool   `json:"fits_cookie_4096"`
	FitsHeader     bool   `json:"fits_header_8192"`
	Verified       bool   `json:"verified"`
}

// MeasuredAlgs are the algorithms Measure reports, in report order.
var MeasuredAlgs = []string{"ES256", "EdDSA", "ES384", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}

// RepresentativeClaims is a session token of ordinary size: the registered
// claims plus the identity and authorisation claims an OpenID Connect ID
// token usually carries.
func RepresentativeClaims() map[string]any {
	return map[string]any{
		"iss":            "https://login.example.com/realms/main",
		"sub":            "f3b1c9de-7a52-4f0e-9c1d-2f6f1a8f0b77",
		"aud":            "https://api.example.com",
		"azp":            "web-frontend",
		"exp":            1796256000,
		"iat":            1796252400,
		"nbf":            1796252400,
		"jti":            "0a7d3f52-6c1e-4b8a-9d2f-5e7c8b9a0f11",
		"sid":            "7c9e6679-7425-40de-944b-e07fc1f90ae7",
		"scope":          "openid profile email offline_access",
		"email":          "alex.morgan@example.com",
		"email_verified": true,
		"name":           "Alex Morgan",
		"roles":          []string{"user", "billing-admin", "support"},
	}
}

type signer struct {
	bits   int
	sign   func(msg []byte) ([]byte, error)
	verify func(msg, sig []byte) bool
}

var (
	signersOnce sync.Once
	signers     map[string]signer
	signersErr  error
)

func ecdsaSigner(curve elliptic.Curve, hash func([]byte) []byte) (signer, error) {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return signer{}, err
	}
	n := (curve.Params().BitSize + 7) / 8
	return signer{
		sign: func(msg []byte) ([]byte, error) {
			r, s, err := ecdsa.Sign(rand.Reader, key, hash(msg))
			if err != nil {
				return nil, err
			}
			// JWS uses the fixed-width R || S form, not DER (RFC 7518 3.4).
			out := make([]byte, 2*n)
			r.FillBytes(out[:n])
			s.FillBytes(out[n:])
			return out, nil
		},
		verify: func(msg, sig []byte) bool {
			if len(sig) != 2*n {
				return false
			}
			der, err := encodeECDSA(sig[:n], sig[n:])
			return err == nil && ecdsa.VerifyASN1(&key.PublicKey, hash(msg), der)
		},
	}, nil
}

func mldsaSigner(params mldsa.Parameters) (signer, error) {
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return signer{}, err
	}
	return signer{
		sign:   func(msg []byte) ([]byte, error) { return key.Sign(rand.Reader, msg, crypto.Hash(0)) },
		verify: func(msg, sig []byte) bool { return mldsa.Verify(key.PublicKey(), msg, sig, nil) == nil },
	}, nil
}

func buildSigners() {
	signers = map[string]signer{}
	add := func(alg string, s signer, err error) {
		if err != nil && signersErr == nil {
			signersErr = fmt.Errorf("authreport: throwaway %s key: %w", alg, err)
		}
		signers[alg] = s
	}
	h256 := func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
	h384 := func(b []byte) []byte { s := sha512.Sum384(b); return s[:] }
	s, err := ecdsaSigner(elliptic.P256(), h256)
	add("ES256", s, err)
	s, err = ecdsaSigner(elliptic.P384(), h384)
	add("ES384", s, err)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	add("EdDSA", signer{
		sign:   func(msg []byte) ([]byte, error) { return ed25519.Sign(priv, msg), nil },
		verify: func(msg, sig []byte) bool { return ed25519.Verify(pub, msg, sig) },
	}, err)

	rk, err := rsa.GenerateKey(rand.Reader, 3072)
	add("RS256", signer{
		bits: 3072,
		sign: func(msg []byte) ([]byte, error) { return rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, h256(msg)) },
		verify: func(msg, sig []byte) bool {
			return rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, h256(msg), sig) == nil
		},
	}, err)

	for alg, p := range map[string]mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()} {
		s, err := mldsaSigner(p)
		add(alg, s, err)
	}
}

func signerFor(alg string) (signer, error) {
	signersOnce.Do(buildSigners)
	if signersErr != nil {
		return signer{}, signersErr
	}
	s, ok := signers[alg]
	if !ok {
		return signer{}, fmt.Errorf("authreport: %s is not a measured algorithm", alg)
	}
	return s, nil
}

func tokenParts(alg string, claims map[string]any) (header, payload []byte, err error) {
	if claims == nil {
		claims = RepresentativeClaims()
	}
	// encoding/json sorts map keys, so the same claims always give the
	// same bytes.
	if header, err = json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": KeyID}); err != nil {
		return nil, nil, err
	}
	payload, err = json.Marshal(claims)
	return header, payload, err
}

// BuildToken signs a compact JWS over the claims with a throwaway key of
// the named algorithm and returns it with the raw signature length. A nil
// claim set means RepresentativeClaims. The key never leaves the process.
func BuildToken(alg string, claims map[string]any) (token string, signatureBytes int, err error) {
	t, _, _, sig, _, err := build(alg, claims)
	return t, sig, err
}

func build(alg string, claims map[string]any) (token string, headerLen, payloadLen, sigLen int, verified bool, err error) {
	s, err := signerFor(alg)
	if err != nil {
		return "", 0, 0, 0, false, err
	}
	header, payload, err := tokenParts(alg, claims)
	if err != nil {
		return "", 0, 0, 0, false, err
	}
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	sig, err := s.sign([]byte(signingInput))
	if err != nil {
		return "", 0, 0, 0, false, fmt.Errorf("authreport: sign %s: %w", alg, err)
	}
	return signingInput + "." + enc.EncodeToString(sig), len(header), len(payload), len(sig), s.verify([]byte(signingInput), sig), nil
}

var algClass = map[string]string{"ES256": "urgent", "EdDSA": "urgent", "ES384": "stopgap", "RS256": "stopgap",
	"ML-DSA-44": "target", "ML-DSA-65": "target", "ML-DSA-87": "target"}

// Measure builds one token per measured algorithm over the claims (nil
// means RepresentativeClaims) and reports its real length.
func Measure(claims map[string]any) ([]TokenSize, error) {
	var out []TokenSize
	for _, alg := range MeasuredAlgs {
		tok, h, p, sig, ok, err := build(alg, claims)
		if err != nil {
			return nil, err
		}
		s, _ := signerFor(alg)
		out = append(out, TokenSize{Alg: alg, KeyBits: s.bits, Class: algClass[alg], SignatureBytes: sig, HeaderBytes: h, PayloadBytes: p,
			TokenBytes: len(tok), FitsCookie: len(tok) <= CookieLimit, FitsHeader: len(tok) <= HeaderLimit, Verified: ok})
	}
	return out, nil
}

// encodeECDSA renders R and S as the DER structure crypto/ecdsa verifies.
func encodeECDSA(r, s []byte) ([]byte, error) {
	integer := func(b []byte) []byte {
		for len(b) > 1 && b[0] == 0 {
			b = b[1:]
		}
		if b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return append([]byte{0x02, byte(len(b))}, b...)
	}
	body := append(integer(r), integer(s)...)
	if len(body) > 127 {
		return nil, fmt.Errorf("authreport: signature too long")
	}
	return append([]byte{0x30, byte(len(body))}, body...), nil
}
