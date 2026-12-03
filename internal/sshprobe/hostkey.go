package sshprobe

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// PublicKey is what can be read from a public key blob without any secret.
type PublicKey struct {
	Type        string // key type name, e.g. "ssh-ed25519"
	Bits        int    // RSA modulus size; curve size for ECDSA; 0 otherwise
	Fingerprint string
}

// Algorithm is the policy name of the key's algorithm ("RSA-2048",
// "Ed25519", "P-256", "ML-DSA-44+Ed25519").
func (k PublicKey) Algorithm() string {
	t := strings.TrimSuffix(strings.TrimSuffix(k.Type, "-cert-v01@openssh.com"), "-cert")
	switch {
	case t == "ssh-rsa":
		if k.Bits > 0 {
			return fmt.Sprintf("RSA-%d", k.Bits)
		}
		return "RSA"
	case t == "ssh-ed25519" || t == "sk-ssh-ed25519@openssh.com":
		return "Ed25519"
	case t == "ssh-dss":
		return "DSA"
	case strings.Contains(t, "nistp256"):
		return "P-256"
	case strings.Contains(t, "nistp384"):
		return "P-384"
	case strings.Contains(t, "nistp521"):
		return "P-521"
	case t == HostKeyMLDSA44Ed25519:
		return "ML-DSA-44+Ed25519"
	case IsExperimentalHostKey(t):
		return "ML-DSA-44+Ed25519 (experimental encoding)"
	}
	return t
}

// PostQuantum reports whether the key is the hybrid signature type.
func (k PublicKey) PostQuantum() bool { return IsHybridHostKey(k.Type) }

// ParsePublicKeyBlob reads the type and size of a public key blob.
func ParsePublicKeyBlob(blob []byte) (PublicKey, error) {
	p := &parser{b: blob}
	k := PublicKey{Type: string(p.str()), Fingerprint: Fingerprint(blob)}
	if p.err != nil || k.Type == "" {
		return k, errors.New("sshprobe: not a public key blob")
	}
	switch k.Type {
	case "ssh-rsa":
		p.str() // e
		n := p.str()
		if p.err != nil {
			return k, errors.New("sshprobe: malformed RSA public key")
		}
		k.Bits = new(big.Int).SetBytes(n).BitLen()
	case "ecdsa-sha2-nistp256":
		k.Bits = 256
	case "ecdsa-sha2-nistp384":
		k.Bits = 384
	case "ecdsa-sha2-nistp521":
		k.Bits = 521
	}
	return k, nil
}

// ParseAuthorizedKey reads one line in authorized_keys or .pub format:
// optional options, key type, base64 blob, optional comment. Only public
// material is ever parsed.
func ParseAuthorizedKey(line string) (key PublicKey, comment string, err error) {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		blob, derr := base64.StdEncoding.DecodeString(fields[i+1])
		if derr != nil || len(blob) < 8 {
			continue
		}
		k, perr := ParsePublicKeyBlob(blob)
		if perr != nil || k.Type != fields[i] {
			continue
		}
		return k, strings.Join(fields[i+2:], " "), nil
	}
	return PublicKey{}, "", errors.New("sshprobe: no public key on this line")
}

const (
	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "COMPSIG-MLDSA44-Ed25519-SHA512"
	mldsa44PubSize  = 1312
	mldsa44SigSize  = 2420
)

// verifySignature checks the host's signature over the exchange hash.
// checked is false when the algorithm is one the probe cannot verify.
func verifySignature(alg string, keyBlob, h, sigBlob []byte) (checked bool, err error) {
	sp := &parser{b: sigBlob}
	sigAlg, sig := string(sp.str()), sp.str()
	if sp.err != nil {
		return true, errors.New("malformed signature")
	}
	if sigAlg != alg {
		return true, fmt.Errorf("signature is %s, negotiated %s", sigAlg, alg)
	}
	kp := &parser{b: keyBlob}
	keyType := string(kp.str())
	switch alg {
	case "ssh-ed25519":
		pk := kp.str()
		if kp.err != nil || keyType != alg || len(pk) != ed25519.PublicKeySize {
			return true, errors.New("malformed Ed25519 host key")
		}
		if !ed25519.Verify(pk, h, sig) {
			return true, errors.New("Ed25519 signature is wrong")
		}
		return true, nil
	case "rsa-sha2-256", "rsa-sha2-512":
		e, n := kp.str(), kp.str()
		if kp.err != nil || keyType != "ssh-rsa" {
			return true, errors.New("malformed RSA host key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if alg == "rsa-sha2-256" {
			d := sha256.Sum256(h)
			return true, rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig)
		}
		d := sha512.Sum512(h)
		return true, rsa.VerifyPKCS1v15(pub, crypto.SHA512, d[:], sig)
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		kp.str() // curve name
		q := kp.str()
		if kp.err != nil || keyType != alg {
			return true, errors.New("malformed ECDSA host key")
		}
		var curve elliptic.Curve
		var digest []byte
		switch alg {
		case "ecdsa-sha2-nistp256":
			d := sha256.Sum256(h)
			curve, digest = elliptic.P256(), d[:]
		case "ecdsa-sha2-nistp384":
			d := sha512.Sum384(h)
			curve, digest = elliptic.P384(), d[:]
		default:
			d := sha512.Sum512(h)
			curve, digest = elliptic.P521(), d[:]
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, q)
		if err != nil {
			return true, err
		}
		rs := &parser{b: sig}
		r, s := rs.str(), rs.str()
		if rs.err != nil {
			return true, errors.New("malformed ECDSA signature")
		}
		if !ecdsa.Verify(pub, digest, new(big.Int).SetBytes(r), new(big.Int).SetBytes(s)) {
			return true, errors.New("ECDSA signature is wrong")
		}
		return true, nil
	case HostKeyMLDSA44Ed25519:
		// draft-miller-sshm-mldsa44-ed25519-composite-sigs: the key is the
		// ML-DSA-44 public key followed by the Ed25519 public key, the
		// signature is the ML-DSA-44 signature followed by the Ed25519 one,
		// both over M' = prefix || label || len(ctx) || ctx || SHA-512(M).
		// Both halves must verify.
		pk := kp.str()
		if kp.err != nil || keyType != alg || len(pk) != mldsa44PubSize+ed25519.PublicKeySize {
			return true, errors.New("malformed ML-DSA-44+Ed25519 host key")
		}
		if len(sig) != mldsa44SigSize+ed25519.SignatureSize {
			return true, fmt.Errorf("composite signature is %d bytes, want %d", len(sig), mldsa44SigSize+ed25519.SignatureSize)
		}
		d := sha512.Sum512(h)
		mprime := append([]byte(compositePrefix+compositeLabel), 0)
		mprime = append(mprime, d[:]...)
		mpk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pk[:mldsa44PubSize])
		if err != nil {
			return true, err
		}
		if err := mldsa.Verify(mpk, mprime, sig[:mldsa44SigSize], &mldsa.Options{Context: compositeLabel}); err != nil {
			return true, fmt.Errorf("ML-DSA-44 half is wrong: %w", err)
		}
		if !ed25519.Verify(pk[mldsa44PubSize:], mprime, sig[mldsa44SigSize:]) {
			return true, errors.New("Ed25519 half is wrong")
		}
		return true, nil
	}
	return false, nil
}
