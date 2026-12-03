package record

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
)

func sampleOutcome() *fix.Outcome {
	kx, _ := policy.ProfileKX(policy.Aligned)
	before := &harness.Report{HarnessVersion: "1.0.0", Tests: []harness.Test{
		{ID: "T1", Observed: "X25519"}, {ID: "T4", Observed: "connected"}}}
	after := &harness.Report{HarnessVersion: "1.0.0", Pass: true, TranscriptsSHA256: strings.Repeat("ab", 32), Tests: []harness.Test{
		{ID: "T1", Before: "X25519", Observed: "X25519MLKEM768", Pass: true},
		{ID: "T4", Before: "connected", Observed: "refused", Pass: true},
		{ID: "T9", Observed: "skipped", Pass: true, Skipped: true}}}
	return &fix.Outcome{
		Status: fix.Fixed, Policy: kx, Baseline: "nsa-2026-12", Recipe: "nginx-kx@1.0.0", ImageID: "sha256:9c1f",
		Finding: finding.Finding{Code: finding.PinnedClassical, Endpoint: finding.Endpoint{ID: "ep_1", Stack: "nginx", StackVersion: "1.29.8",
			TLSLibrary: "OpenSSL", LibraryVersion: "3.5.5", File: "deploy/nginx/site.conf", Line: 14}},
		Before: before, After: after, RigNotes: []string{"full: tested the whole tree."},
	}
}

func TestBuildMatchesSpecShape(t *testing.T) {
	now := time.Date(2026, 12, 18, 9, 41, 7, 0, time.UTC)
	rec := FromOutcome(sampleOutcome(), "acme/edge-proxy", "a1b2c3d", "e4f5a6b", now)
	if !strings.HasPrefix(rec.ID, "plg_") || len(rec.ID) != 30 {
		t.Fatalf("id %q", rec.ID)
	}
	b, _ := json.Marshal(rec)
	var m map[string]any
	json.Unmarshal(b, &m)
	for _, k := range []string{"pledge_version", "id", "repo", "commit_before", "commit_after", "endpoint", "finding",
		"policy", "recipe", "image_digest", "tests", "transcripts_sha256", "created_at"} {
		if _, ok := m[k]; !ok {
			t.Errorf("record lacks %q", k)
		}
	}
	ep := m["endpoint"].(map[string]any)
	if ep["tls_library"] != "OpenSSL 3.5.5" || ep["file"] != "deploy/nginx/site.conf" || ep["line"].(float64) != 14 {
		t.Fatalf("endpoint %v", ep)
	}
	if m["created_at"] != "2026-12-18T09:41:07Z" || m["finding"] != "KX-PINNED-CLASSICAL" {
		t.Fatalf("%v %v", m["created_at"], m["finding"])
	}
	tests := m["tests"].([]any)
	t1 := tests[0].(map[string]any)
	if t1["id"] != "T1" || t1["before"] != "X25519" || t1["after"] != "X25519MLKEM768" || t1["pass"] != true {
		t.Fatalf("%v", t1)
	}
	if len(tests) != 3 {
		t.Fatalf("skipped tests stay in the record, marked: %v", tests)
	}
}

func TestSignAndVerify(t *testing.T) {
	signer, err := GenerateSigner("pledge-2026-01")
	if err != nil {
		t.Fatal(err)
	}
	rec := FromOutcome(sampleOutcome(), "acme/edge-proxy", "a", "b", time.Now())
	if err := rec.Sign(signer); err != nil {
		t.Fatal(err)
	}
	if rec.Signature.Alg != "ML-DSA-65" || rec.Signature.KeyID != "pledge-2026-01" || rec.Signature.Value == "" {
		t.Fatalf("%+v", rec.Signature)
	}
	ring := Keyring{signer.KeyID(): signer.PublicKey()}
	if err := rec.Verify(ring); err != nil {
		t.Fatal(err)
	}
	// Survives a JSON round trip, including reordered keys and whitespace.
	b, _ := json.MarshalIndent(rec, "", "    ")
	var back Record
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Verify(ring); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	// Any alteration is detected.
	back.Tests[0].After = "X25519"
	if err := back.Verify(ring); err == nil {
		t.Fatal("altered record verified")
	}
	// Unknown key and missing signature are errors.
	if err := rec.Verify(Keyring{}); err == nil {
		t.Fatal("verified with an unknown key")
	}
	unsigned := FromOutcome(sampleOutcome(), "r", "a", "b", time.Now())
	if err := unsigned.Verify(ring); err == nil {
		t.Fatal("unsigned record verified")
	}
	other, _ := GenerateSigner("pledge-2026-01")
	if err := rec.Verify(Keyring{"pledge-2026-01": other.PublicKey()}); err == nil {
		t.Fatal("verified under a different key with the same id")
	}
}

func TestSignerPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "signing.key")
	s1, err := LoadOrCreateSigner(path, "k1")
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", st.Mode().Perm())
	}
	s2, err := LoadOrCreateSigner(path, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if string(s1.PublicKey()) != string(s2.PublicKey()) {
		t.Fatal("key not persisted")
	}
	ring := Keyring{"k1": s1.PublicKey()}
	b, _ := json.Marshal(ring)
	var back Keyring
	if err := json.Unmarshal(b, &back); err != nil || string(back["k1"]) != string(s1.PublicKey()) {
		t.Fatal("keyring round trip")
	}
}
