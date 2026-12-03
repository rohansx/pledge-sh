// Package record builds, signs and verifies pledge records: the evidence for
// one fix. A record is reproducible (image digest, recipe version and policy
// baseline are all in it) and tamper-evident (signed with ML-DSA-65).
package record

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
)

// Version is the record schema version.
const Version = "1"

// signContext separates record signatures from any other use of the key.
const signContext = "pledge-record-v1"

// Endpoint identifies what was fixed.
type Endpoint struct {
	ID         string `json:"id,omitempty"`
	Layer      string `json:"layer,omitempty"`
	Stack      string `json:"stack"`
	Version    string `json:"version,omitempty"`
	TLSLibrary string `json:"tls_library,omitempty"`
	File       string `json:"file"`
	Line       int    `json:"line"`
}

// Policy is the rule set the fix was judged against.
type Policy struct {
	Baseline string `json:"baseline"`
	Profile  string `json:"profile"`
	TLS12    string `json:"tls12,omitempty"`
}

// Test is one harness result, before and after the change.
type Test struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Before  string `json:"before"`
	After   string `json:"after"`
	Pass    bool   `json:"pass"`
	Skipped bool   `json:"skipped,omitempty"`
}

// Signature is a detached signature over the canonical record.
type Signature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Value string `json:"value"`
}

// Record is the evidence for one fix.
type Record struct {
	PledgeVersion     string     `json:"pledge_version"`
	ID                string     `json:"id"`
	Repo              string     `json:"repo"`
	CommitBefore      string     `json:"commit_before"`
	CommitAfter       string     `json:"commit_after"`
	Endpoint          Endpoint   `json:"endpoint"`
	Finding           string     `json:"finding"`
	Status            string     `json:"status"`
	Policy            Policy     `json:"policy"`
	Recipe            string     `json:"recipe"`
	ImageDigest       string     `json:"image_digest"`
	HarnessVersion    string     `json:"harness_version"`
	Rig               string     `json:"rig,omitempty"`
	Tests             []Test     `json:"tests"`
	TranscriptsSHA256 string     `json:"transcripts_sha256"`
	BaselineSHA256    string     `json:"baseline_transcripts_sha256,omitempty"`
	Model             string     `json:"model,omitempty"`
	CreatedAt         string     `json:"created_at"`
	Signature         *Signature `json:"signature,omitempty"`
}

var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// NewID returns a time-sortable identifier: "plg_" plus a 26-character ULID.
func NewID(now time.Time) string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(now.UnixMilli())<<16)
	rand.Read(b[6:])
	return "plg_" + crockford.EncodeToString(b[:])[:26]
}

// FromOutcome builds the record for a finished fix job.
func FromOutcome(out *fix.Outcome, repoName, commitBefore, commitAfter string, now time.Time) *Record {
	ep := out.Finding.Endpoint
	lib := strings.TrimSpace(ep.TLSLibrary + " " + ep.LibraryVersion)
	if out.Live.LibraryVersion != "" && ep.TLSLibrary != "" {
		lib = ep.TLSLibrary + " " + out.Live.LibraryVersion
	}
	version := ep.StackVersion
	if out.Live.StackVersion != "" {
		version = out.Live.StackVersion
	}
	rec := &Record{
		PledgeVersion: Version, ID: NewID(now), Repo: repoName, CommitBefore: commitBefore, CommitAfter: commitAfter,
		Endpoint: Endpoint{ID: ep.ID, Layer: ep.Layer, Stack: ep.Stack, Version: version, TLSLibrary: lib, File: ep.File, Line: ep.Line},
		Finding:  string(out.Finding.Code), Status: string(out.Status),
		Policy:      Policy{Baseline: out.Baseline, Profile: string(out.Policy.Profile), TLS12: out.Policy.TLS12},
		Recipe:      out.Recipe,
		ImageDigest: out.ImageID,
		Model:       out.Model,
		CreatedAt:   now.UTC().Format(time.RFC3339),
		Tests:       []Test{},
	}
	if len(out.RigNotes) > 0 {
		rec.Rig = out.RigNotes[0]
	}
	final := out.After
	if final == nil {
		final = out.Before
	}
	if final != nil {
		rec.HarnessVersion = final.HarnessVersion
		rec.TranscriptsSHA256 = final.TranscriptsSHA256
	}
	if out.Before != nil && out.After != nil {
		rec.BaselineSHA256 = out.Before.TranscriptsSHA256
	}
	rec.Tests = Tests(out.Before, out.After)
	return rec
}

// Tests pairs each test's baseline observation with its final one. With no
// "after" report (a ready or blocked endpoint) the baseline fills both sides.
func Tests(before, after *harness.Report) []Test {
	out := []Test{}
	if after == nil {
		if before == nil {
			return out
		}
		for _, t := range before.Tests {
			out = append(out, Test{ID: t.ID, Name: t.Name, Before: t.Observed, After: t.Observed, Pass: t.Pass, Skipped: t.Skipped})
		}
		return out
	}
	for _, t := range after.Tests {
		b := t.Before
		if b == "" {
			if bt, ok := before.Test(t.ID); ok {
				b = bt.Observed
			}
		}
		out = append(out, Test{ID: t.ID, Name: t.Name, Before: b, After: t.Observed, Pass: t.Pass, Skipped: t.Skipped})
	}
	return out
}

// Canonical returns the bytes a signature covers: the record without its
// signature member, as compact JSON with object keys sorted and no HTML
// escaping. Any JSON implementation can reproduce this form.
func (r *Record) Canonical() ([]byte, error) {
	cp := *r
	cp.Signature = nil
	raw, err := json.Marshal(&cp)
	if err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Signer signs records. In production the key lives in a managed key service
// and this interface is implemented by a client for it; LocalSigner keeps the
// key in a file for development and self-hosted installs.
type Signer interface {
	KeyID() string
	Alg() string
	PublicKey() []byte
	Sign(message []byte) ([]byte, error)
}

// LocalSigner holds an ML-DSA-65 key in memory.
type LocalSigner struct {
	id  string
	key *mldsa.PrivateKey
}

// GenerateSigner creates a fresh ML-DSA-65 key.
func GenerateSigner(keyID string) (*LocalSigner, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return &LocalSigner{id: keyID, key: key}, nil
}

// LoadOrCreateSigner reads the 32-byte seed at path, creating it (mode 0600)
// on first use.
func LoadOrCreateSigner(path, keyID string) (*LocalSigner, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		s, err := GenerateSigner(keyID)
		if err != nil {
			return nil, err
		}
		enc := base64.StdEncoding.EncodeToString(s.key.Bytes()) + "\n"
		if err := os.WriteFile(path, []byte(enc), 0o600); err != nil {
			return nil, err
		}
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("record: %s is not a signing key: %w", path, err)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("record: %s is not a signing key: %w", path, err)
	}
	return &LocalSigner{id: keyID, key: key}, nil
}

// KeyID implements Signer.
func (s *LocalSigner) KeyID() string { return s.id }

// Alg implements Signer.
func (s *LocalSigner) Alg() string { return "ML-DSA-65" }

// PublicKey implements Signer.
func (s *LocalSigner) PublicKey() []byte { return s.key.PublicKey().Bytes() }

// Sign implements Signer.
func (s *LocalSigner) Sign(message []byte) ([]byte, error) {
	return s.key.Sign(rand.Reader, message, &mldsa.Options{Context: signContext})
}

// Sign attaches a signature to the record.
func (r *Record) Sign(s Signer) error {
	msg, err := r.Canonical()
	if err != nil {
		return err
	}
	sig, err := s.Sign(msg)
	if err != nil {
		return err
	}
	r.Signature = &Signature{Alg: s.Alg(), KeyID: s.KeyID(), Value: base64.StdEncoding.EncodeToString(sig)}
	return nil
}

// Keyring maps key IDs to ML-DSA-65 public keys. It is published so anyone
// can check a record.
type Keyring map[string][]byte

// Verify checks the record's signature against the keyring.
func (r *Record) Verify(ring Keyring) error {
	if r.Signature == nil {
		return errors.New("record: not signed")
	}
	if r.Signature.Alg != "ML-DSA-65" {
		return fmt.Errorf("record: unsupported signature algorithm %q", r.Signature.Alg)
	}
	raw, ok := ring[r.Signature.KeyID]
	if !ok {
		return fmt.Errorf("record: unknown key %q", r.Signature.KeyID)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return fmt.Errorf("record: bad public key %q: %w", r.Signature.KeyID, err)
	}
	sig, err := base64.StdEncoding.DecodeString(r.Signature.Value)
	if err != nil {
		return fmt.Errorf("record: bad signature encoding: %w", err)
	}
	msg, err := r.Canonical()
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: signContext}); err != nil {
		return errors.New("record: signature does not match; the record was altered or signed by another key")
	}
	return nil
}
