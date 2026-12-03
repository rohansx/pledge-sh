package authreport

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
)

// Site is one place a token signing algorithm is chosen.
type Site struct {
	ID       string         `json:"id"`
	File     string         `json:"file"`
	Line     int            `json:"line"`
	Language string         `json:"language"`
	Library  string         `json:"library"`
	Role     string         `json:"role"`
	Alg      string         `json:"alg"`
	Key      string         `json:"key,omitempty"`
	Class    string         `json:"class"` // urgent | stopgap | target | unknown | not-in-scope
	Code     string         `json:"finding,omitempty"`
	Note     string         `json:"note,omitempty"`
	Support  LibrarySupport `json:"ml_dsa_support"`
}

// Report is the blocker report for token signing in one repository. Token
// signing is not changed automatically: the report says what stands in the
// way of ML-DSA and what can be done today.
type Report struct {
	Repository string `json:"repository"`
	Baseline   string `json:"policy_baseline"`
	Target     string `json:"target"`

	Sites      []Site `json:"sites"`
	OutOfScope []Site `json:"not_in_scope,omitempty"`

	CookieLimit int `json:"cookie_limit_bytes"`
	HeaderLimit int `json:"header_limit_bytes"`
	// Sizes are measured over RepresentativeClaims; CallerSizes over the
	// claim set the caller passed, when one was.
	Sizes       []TokenSize `json:"measured_sizes"`
	CallerSizes []TokenSize `json:"measured_sizes_caller_claims,omitempty"`

	Libraries []LibrarySupport `json:"libraries"`
	Blockers  []string         `json:"blockers"`
	Stopgap   []string         `json:"stopgap_available_today"`
	Transport []string         `json:"transport_changes"`
}

func site(ep finding.Endpoint, pol *policy.Policy, inScope bool) Site {
	a := ep.Attrs
	s := Site{ID: ep.ID, File: ep.File, Line: ep.Line, Language: a[AttrLanguage], Library: a[AttrLibrary], Role: a[AttrRole],
		Alg: a[AttrAlg], Key: a[AttrKey], Support: Lookup(a[AttrLibrary])}
	if !inScope {
		s.Class = "not-in-scope"
		s.Note = "Symmetric (HMAC). Not affected by the advisory; recorded, not flagged."
		return s
	}
	f := Classify(ep, pol, policy.KX{})
	s.Code = string(f.Code)
	s.Class = string(policy.Unknown)
	if s.Key != "" {
		s.Class = string(pol.Classify(s.Key))
	}
	if s.Key == "" && IsRSAAlg(s.Alg) {
		s.Note = "Key size not visible in the code: urgent at 2048 bits, stopgap at 3072 or more."
	}
	return s
}

func sizeBy(sizes []TokenSize, alg string) TokenSize {
	for _, s := range sizes {
		if s.Alg == alg {
			return s
		}
	}
	return TokenSize{Alg: alg}
}

func comma(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func stopgapToday() []string {
	return []string{
		"ES384 (ECDSA on P-384): supported by every library in the matrix; a token over the representative claims is under 1 KB.",
		"RS256 or PS256 with a 3072-bit key: no code change where RS256 is already used, only a new key; the signature grows from 256 to 384 bytes.",
		"EdDSA and ES256 are urgent under the nsa-2026-12 baseline and are not a way out.",
	}
}

func transport(sizes []TokenSize) []string {
	m44, m65, m87 := sizeBy(sizes, "ML-DSA-44"), sizeBy(sizes, "ML-DSA-65"), sizeBy(sizes, "ML-DSA-87")
	out := []string{}
	if m44.FitsCookie {
		out = append(out, fmt.Sprintf("ML-DSA-44: %s bytes. It fits a %s-byte cookie with %s bytes to spare, and the cookie's name and attributes come out of that; any growth in the claims breaks it.",
			comma(m44.TokenBytes), comma(CookieLimit), comma(CookieLimit-m44.TokenBytes)))
	} else {
		out = append(out, fmt.Sprintf("ML-DSA-44: %s bytes, over the %s-byte cookie limit.", comma(m44.TokenBytes), comma(CookieLimit)))
	}
	for _, s := range []TokenSize{m65, m87} {
		line := fmt.Sprintf("%s: %s bytes", s.Alg, comma(s.TokenBytes))
		switch {
		case s.FitsCookie:
			line += fmt.Sprintf(", inside the %s-byte cookie limit.", comma(CookieLimit))
		case s.FitsHeader:
			line += fmt.Sprintf(", over the %s-byte cookie limit by %s bytes. It cannot be carried in a cookie; it fits the common %s-byte request header limit with %s bytes left for every other header.",
				comma(CookieLimit), comma(s.TokenBytes-CookieLimit), comma(HeaderLimit), comma(HeaderLimit-s.TokenBytes))
		default:
			line += fmt.Sprintf(", over both the cookie limit and the common %s-byte header limit.", comma(HeaderLimit))
		}
		out = append(out, line)
	}
	out = append(out,
		"Where the token travels in a cookie: move it to the Authorization header, or keep the token server-side and put only a session reference in the cookie.",
		"Where the token travels in the Authorization header: raise the header limit on every proxy and server in the path before ML-DSA-87, and measure with your own claims.")
	return out
}

// Build assembles the blocker report. sites are the token endpoints the
// detector found; outOfScope are the symmetric ones it recorded. claims is
// an optional claim set of the caller's own to measure next to the
// representative one.
func Build(repository string, sites, outOfScope []finding.Endpoint, pol *policy.Policy, claims map[string]any) (*Report, error) {
	if pol == nil {
		pol = policy.Default()
	}
	sizes, err := Measure(nil)
	if err != nil {
		return nil, err
	}
	r := &Report{Repository: repository, Baseline: pol.Baseline, Target: pol.Auth.Target, CookieLimit: CookieLimit, HeaderLimit: HeaderLimit,
		Sizes: sizes, Sites: []Site{}, Stopgap: stopgapToday()}
	if claims != nil {
		if r.CallerSizes, err = Measure(claims); err != nil {
			return nil, err
		}
	}
	libs := map[string]string{}
	for _, ep := range sites {
		if ep.Attrs[AttrKind] != KindToken {
			continue
		}
		s := site(ep, pol, true)
		r.Sites = append(r.Sites, s)
		libs[s.Library] = s.Language
	}
	for _, ep := range outOfScope {
		r.OutOfScope = append(r.OutOfScope, site(ep, pol, false))
	}
	names := make([]string, 0, len(libs))
	for l := range libs {
		names = append(names, l)
	}
	sort.Strings(names)
	r.Libraries = []LibrarySupport{}
	for _, l := range names {
		ls := Lookup(l)
		if ls.Language == "" {
			ls.Language = libs[l]
		}
		r.Libraries = append(r.Libraries, ls)
		switch ls.MLDSA {
		case No:
			r.Blockers = append(r.Blockers, fmt.Sprintf("%s (%s) cannot sign or verify ML-DSA tokens. %s", ls.Library, ls.Language, ls.Note))
		case Unknown:
			r.Blockers = append(r.Blockers, fmt.Sprintf("%s (%s): ML-DSA support is unknown. %s", ls.Library, ls.Language, ls.Note))
		}
	}
	measured := r.Sizes
	if r.CallerSizes != nil {
		measured = r.CallerSizes
	}
	if t := sizeBy(measured, pol.Auth.Target); !t.FitsCookie {
		r.Blockers = append(r.Blockers, fmt.Sprintf("A %s token is %s bytes, over the %s-byte cookie limit: any token carried in a cookie needs a transport change first.",
			pol.Auth.Target, comma(t.TokenBytes), comma(CookieLimit)))
	}
	r.Blockers = append(r.Blockers, "Every party that verifies the token must accept ML-DSA before the signer switches; verifiers outside this repository are not visible from here.")
	r.Transport = transport(measured)
	return r, nil
}

// JSON renders the report for machines.
func (r *Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func sizeTable(sb *strings.Builder, sizes []TokenSize) {
	sb.WriteString("| Algorithm | Class | Signature | Token | 4,096-byte cookie | 8 KB header |\n|---|---|---:|---:|---|---|\n")
	fit := map[bool]string{true: "fits", false: "does not fit"}
	for _, s := range sizes {
		name := s.Alg
		if s.KeyBits > 0 {
			name += fmt.Sprintf(" (%d-bit key)", s.KeyBits)
		}
		fmt.Fprintf(sb, "| %s | %s | %s | %s | %s | %s |\n", name, s.Class, comma(s.SignatureBytes), comma(s.TokenBytes), fit[s.FitsCookie], fit[s.FitsHeader])
	}
}

func siteTable(sb *strings.Builder, sites []Site) {
	sb.WriteString("| Where | Library | Algorithm | Class | Library signs ML-DSA today |\n|---|---|---|---|---|\n")
	for _, s := range sites {
		class := s.Class
		if s.Note != "" {
			class += ". " + s.Note
		}
		fmt.Fprintf(sb, "| `%s:%d` (%s) | %s (%s) | %s | %s | %s |\n", s.File, s.Line, s.Role, s.Library, s.Language, s.Alg, class, s.Support.MLDSA)
	}
}

// Markdown renders the report for people.
func (r *Report) Markdown() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Token signing: blocker report for %s\n\n", r.Repository)
	if len(r.Sites) == 0 {
		sb.WriteString("No token signing algorithm in scope was found in this repository.\n\n")
	} else {
		fmt.Fprintf(&sb, "Pledge found %d place(s) where a token signing algorithm is chosen and changed none of them. "+
			"Moving login tokens to %s is blocked for the reasons below. A stopgap is available today.\n\n", len(r.Sites), r.Target)
	}
	sb.WriteString("## What blocks ML-DSA\n\n")
	for _, b := range r.Blockers {
		sb.WriteString("- " + b + "\n")
	}
	if len(r.Sites) > 0 {
		sb.WriteString("\n## Signing sites\n\n")
		siteTable(&sb, r.Sites)
	}
	if len(r.OutOfScope) > 0 {
		sb.WriteString("\n## Recorded, not in scope\n\nSymmetric algorithms (HMAC) are not affected by the advisory.\n\n")
		siteTable(&sb, r.OutOfScope)
	}
	if len(r.Libraries) > 0 {
		sb.WriteString("\n## Library support\n\n| Library | ML-DSA | Detail | Source | Checked |\n|---|---|---|---|---|\n")
		for _, l := range r.Libraries {
			fmt.Fprintf(&sb, "| %s (%s) | %s | %s | %s | %s |\n", l.Library, l.Language, l.MLDSA, l.Note, l.Source, l.Checked)
		}
	}
	sb.WriteString("\n## Measured token sizes\n\nEach token was built and signed with a throwaway key, then measured: " +
		"`base64url(header).base64url(payload).base64url(signature)`.\n\n")
	fmt.Fprintf(&sb, "Representative claim set (%s bytes of JSON):\n\n", comma(r.Sizes[0].PayloadBytes))
	sizeTable(&sb, r.Sizes)
	if r.CallerSizes != nil {
		fmt.Fprintf(&sb, "\nYour claim set (%s bytes of JSON):\n\n", comma(r.CallerSizes[0].PayloadBytes))
		sizeTable(&sb, r.CallerSizes)
	}
	sb.WriteString("\n## Stopgap available today\n\n")
	for _, s := range r.Stopgap {
		sb.WriteString("- " + s + "\n")
	}
	sb.WriteString("\n## Where token transport would have to change\n\n")
	for _, s := range r.Transport {
		sb.WriteString("- " + s + "\n")
	}
	return sb.String()
}

// SiteBlocker is the blocker text for one signing site: why it is not
// changed, what its library can do, and what the sizes are.
func SiteBlocker(ep finding.Endpoint, pol *policy.Policy) string {
	if pol == nil {
		pol = policy.Default()
	}
	ls := Lookup(ep.Attrs[AttrLibrary])
	var sb strings.Builder
	sb.WriteString("Token signing is reported, not changed automatically. ")
	switch ls.MLDSA {
	case Yes:
		fmt.Fprintf(&sb, "%s can sign ML-DSA (%s Checked %s.) ", ls.Library, ls.Note, ls.Checked)
	case No:
		fmt.Fprintf(&sb, "%s cannot sign ML-DSA today (%s Checked %s.) ", ls.Library, ls.Note, ls.Checked)
	default:
		fmt.Fprintf(&sb, "Whether %s can sign ML-DSA is unknown (%s) ", ls.Library, ls.Note)
	}
	sizes, err := Measure(nil)
	if err != nil {
		sb.WriteString("Token sizes could not be measured: " + err.Error() + ". ")
	} else {
		t := sizeBy(sizes, pol.Auth.Target)
		fmt.Fprintf(&sb, "Measured over a representative claim set, a %s token is %s bytes", t.Alg, comma(t.TokenBytes))
		switch {
		case t.FitsCookie:
			fmt.Fprintf(&sb, ", %s bytes under the %s-byte cookie limit. ", comma(CookieLimit-t.TokenBytes), comma(CookieLimit))
		case t.FitsHeader:
			fmt.Fprintf(&sb, ", over the %s-byte cookie limit; it would have to travel in the Authorization header or stay server-side behind a session reference. ", comma(CookieLimit))
		default:
			fmt.Fprintf(&sb, ", over the cookie limit and the common %s-byte header limit. ", comma(HeaderLimit))
		}
		fmt.Fprintf(&sb, "For comparison: ES256 %s, ES384 %s, RS256 with a 3072-bit key %s bytes. ",
			comma(sizeBy(sizes, "ES256").TokenBytes), comma(sizeBy(sizes, "ES384").TokenBytes), comma(sizeBy(sizes, "RS256").TokenBytes))
	}
	sb.WriteString("Stopgap available today: ES384, or RS256/PS256 with a 3072-bit key. Every verifier of this token must change with the signer.")
	return sb.String()
}
