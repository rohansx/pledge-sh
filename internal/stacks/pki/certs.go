package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/repo"
)

// keyNameRE matches file names that say "private key". repo.Repo already
// refuses the usual key paths; this catches names such as vault.key.pem
// before the file is opened.
var keyNameRE = regexp.MustCompile(`(?i)(^|[._-])(key|priv|private|privkey|secret)([._-]|$)`)

// publicCAs are issuer organisations of public certificate authorities.
var publicCAs = []string{"Let's Encrypt", "Internet Security Research Group", "DigiCert", "Sectigo", "GlobalSign", "Google Trust Services",
	"Amazon", "ZeroSSL", "GoDaddy", "Entrust", "Buypass", "IdenTrust", "Microsoft Corporation", "SSL Corporation", "Certum", "Actalis"}

// pubKeySpec names the key type of a parsed public key.
func pubKeySpec(pub any) (keySpec, string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return keySpec{"RSA", k.N.BitLen()}, ""
	case *ecdsa.PublicKey:
		return keySpec{"ECDSA", k.Curve.Params().BitSize}, ""
	case ed25519.PublicKey:
		return keySpec{Algo: "Ed25519"}, ""
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return keySpec{"ML-DSA", 44}, ""
		case mldsa.MLDSA65():
			return keySpec{"ML-DSA", 65}, ""
		case mldsa.MLDSA87():
			return keySpec{"ML-DSA", 87}, ""
		}
	}
	return keySpec{}, fmt.Sprintf("public key type %T is not one the policy names", pub)
}

// certificatesIn returns the certificates in a file. A file that holds a
// private key is dropped whole and nothing in it is parsed.
func certificatesIn(data []byte) []*x509.Certificate {
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		return nil
	}
	var out []*x509.Certificate
	if !bytes.Contains(data, []byte("-----BEGIN ")) {
		if c, err := x509.ParseCertificate(bytes.TrimSpace(data)); err == nil {
			out = append(out, c)
		}
		return out
	}
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// detectCertificates inventories certificates committed to the repository.
// They are public material; nothing here can be edited, only reported.
func detectCertificates(r *repo.Repo) []*site {
	var sites []*site
	for _, rel := range r.Files() {
		switch strings.ToLower(path.Ext(rel)) {
		case ".crt", ".pem", ".cer":
		default:
			continue
		}
		if keyNameRE.MatchString(path.Base(rel)) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		for _, c := range certificatesIn(data) {
			s := &site{tool: toolX509, kind: authreport.KindLeaf}
			if c.IsCA {
				s.kind = authreport.KindCA
			}
			s.key, s.unknown = pubKeySpec(c.PublicKey)
			sum := sha256.Sum256(c.Raw)
			s.ep.Attrs = map[string]string{
				"subject": c.Subject.String(), "cert_issuer": c.Issuer.String(), "signature_algorithm": c.SignatureAlgorithm.String(),
				"not_after": c.NotAfter.UTC().Format("2006-01-02"), "sha256": hex.EncodeToString(sum[:]),
				"self_signed":             fmt.Sprint(bytes.Equal(c.RawSubject, c.RawIssuer)),
				authreport.AttrReportOnly: "A committed certificate cannot be changed by an edit: it has to be issued again with a new key by its CA (" + c.Issuer.String() + "), and the key type is set where that CA or its request is configured. Reported only.",
			}
			for _, org := range c.Issuer.Organization {
				for _, pub := range publicCAs {
					if strings.Contains(org, pub) {
						s.ep.Attrs[authreport.AttrPublic] = "issuer organisation " + org
					}
				}
			}
			name := c.Subject.CommonName
			if name == "" {
				name = c.Subject.String()
			}
			if name == "" {
				name = path.Base(rel)
			}
			off := bytes.Index(data, []byte("-----BEGIN CERTIFICATE-----"))
			line := 1
			if off >= 0 {
				line = repo.LineOf(data, off)
			}
			s.finish(rel, line, "certificate/"+hex.EncodeToString(sum[:]), name)
			sites = append(sites, s)
		}
	}
	return sites
}
