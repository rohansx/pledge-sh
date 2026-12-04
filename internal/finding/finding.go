// Package finding defines what detection produces: endpoints, the facts
// collected about each, and the finding code derived from those facts.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/probe"
)

// Code is a finding type.
type Code string

const (
	PinnedClassical Code = "KX-PINNED-CLASSICAL"
	LibTooOld       Code = "KX-LIB-TOO-OLD"
	PQDisabled      Code = "KX-PQ-DISABLED"
	TLS12Only       Code = "KX-TLS12-ONLY"
	ManagedPolicy   Code = "KX-MANAGED-POLICY"
	ClientPinned    Code = "KX-CLIENT-PINNED"
	FallbackTrap    Code = "KX-FALLBACK-TRAP"
	ProfileMismatch Code = "KX-PROFILE-MISMATCH" // hybrid present, but kept classical groups differ from the profile
	Ready           Code = "KX-READY"
	OverrideExpired Code = "POLICY-OVERRIDE-EXPIRED"

	// Version 2: SSH.
	SSHKexClassical     Code = "SSH-KEX-CLASSICAL"
	SSHHostKeyClassical Code = "SSH-HOSTKEY-CLASSICAL"
	SSHUserKeyClassical Code = "SSH-USERKEY-CLASSICAL"
	SSHTooOld           Code = "SSH-TOO-OLD"
	SSHReady            Code = "SSH-READY"

	// Version 3: authentication.
	CAKeyClassical   Code = "AUTH-CA-CLASSICAL"
	CertKeyClassical Code = "AUTH-CERT-CLASSICAL"
	JWTAlgClassical  Code = "AUTH-JWT-CLASSICAL"
	PublicCert       Code = "AUTH-PUBLIC-CERT"
	AuthStopgap      Code = "AUTH-STOPGAP"
	AuthReady        Code = "AUTH-READY"
)

// Status is where a finding stands.
type Status string

const (
	StatusReady      Status = "ready"      // nothing to do
	StatusFixable    Status = "fixable"    // a recipe applies
	StatusBlocked    Status = "blocked"    // cannot be fixed from this repository
	StatusUnverified Status = "unverified" // could not be reproduced in a test container
	StatusRecorded   Status = "recorded"   // inventoried for a later version; not fixed
)

// Direction is which side of the connection the endpoint is.
type Direction string

const (
	Inbound  Direction = "inbound"
	Outbound Direction = "outbound"
)

// Source is one link in the chain from a setting to where it is controlled.
type Source struct {
	Role string `json:"role"` // groups | tls_versions | base_image | library | value | template | flag | policy
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text,omitempty"`
	Via  string `json:"via,omitempty"` // how this link was followed, e.g. "helm value .Values.tls.curves"
}

// Endpoint is one place TLS (or SSH, or signing) is configured.
type Endpoint struct {
	ID             string    `json:"id"`
	Layer          string    `json:"layer"` // tls | ssh | auth
	Stack          string    `json:"stack"`
	StackVersion   string    `json:"version,omitempty"`
	TLSLibrary     string    `json:"tls_library,omitempty"`
	LibraryVersion string    `json:"tls_library_version,omitempty"`
	Direction      Direction `json:"direction"`

	// File and Line are where a change must be made.
	File string `json:"file"`
	Line int    `json:"line"`
	Name string `json:"name,omitempty"` // human label, e.g. server_name or listener name

	GroupsSet bool     `json:"groups_set"`
	Groups    []string `json:"groups,omitempty"` // canonical names, in configured order
	GroupsRaw string   `json:"groups_raw,omitempty"`
	// Tiers is the group list split into preference tiers where the stack has
	// them (OpenSSL 3.5 "/"). A classical group sharing a tier with a hybrid
	// is the silent fallback trap.
	Tiers [][]string `json:"tiers,omitempty"`

	MinTLS     string `json:"min_tls,omitempty"`
	TLS13      bool   `json:"tls13"`                 // whether TLS 1.3 can be negotiated
	PQDisabled string `json:"pq_disabled,omitempty"` // the flag that switches the hybrid off, if any
	Managed    string `json:"managed_policy,omitempty"`

	Templated bool     `json:"templated,omitempty"` // value comes from a template variable
	Sources   []Source `json:"sources,omitempty"`
	// Attrs holds stack-specific facts (algorithms, key types, image names).
	Attrs map[string]string `json:"attrs,omitempty"`
}

// AttrPQDisabledBy is the Attrs key under which a stack names a flag set
// elsewhere (for Go, a GODEBUG setting in go.mod or the environment) that
// switches the hybrid off for an endpoint that pins nothing itself. The flag
// has its own endpoint, carrying PQDisabled, where it is set.
const AttrPQDisabledBy = "pq_disabled_by"

// MakeID derives a stable endpoint ID from its identity, not its content.
func MakeID(stack, file, discriminator string) string {
	sum := sha256.Sum256([]byte(stack + "\x00" + file + "\x00" + discriminator))
	return "ep_" + hex.EncodeToString(sum[:8])
}

// Finding is an endpoint judged against a policy.
type Finding struct {
	Code     Code     `json:"code"`
	Status   Status   `json:"status"`
	Endpoint Endpoint `json:"endpoint"`
	Message  string   `json:"message"`
	Fix      string   `json:"typical_fix,omitempty"`
	Blocker  string   `json:"blocker,omitempty"`
	// Confirmed is set once a live handshake reproduced the finding.
	Confirmed bool `json:"confirmed"`
}

// LibrarySupportsHybrid reports whether a TLS library version can negotiate
// X25519MLKEM768. ok is false when the library or version is not recognised,
// in which case only a live handshake can tell.
func LibrarySupportsHybrid(lib, version string) (supports, ok bool) {
	major, minor, patch, parsed := parseVersion(version)
	if !parsed {
		return false, false
	}
	atLeast := func(a, b, c int) bool {
		if major != a {
			return major > a
		}
		if minor != b {
			return minor > b
		}
		return patch >= c
	}
	switch strings.ToLower(lib) {
	case "openssl":
		return atLeast(3, 5, 0), true
	case "go":
		return atLeast(1, 24, 0), true
	case "rustls":
		return atLeast(0, 23, 27), true
	case "node", "node.js", "nodejs":
		return atLeast(24, 0, 0), true
	case "jdk", "java", "openjdk":
		return atLeast(27, 0, 0), true
	case "ring":
		// The ring crate has no ML-KEM in any release; rustls built on it
		// cannot negotiate a hybrid whatever its own version.
		return false, true
	case "boringssl", "aws-lc":
		return true, true
	case "libressl", "gnutls", "schannel":
		return false, false
	}
	return false, false
}

func parseVersion(v string) (major, minor, patch int, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" {
		return 0, 0, 0, false
	}
	n, _ := fmt.Sscanf(v, "%d.%d.%d", &major, &minor, &patch)
	return major, minor, patch, n >= 1
}

// Classify derives the finding for a TLS endpoint from its facts. It is pure:
// a policy change re-evaluates stored endpoints without touching the code.
func Classify(ep Endpoint, kx policy.KX) Finding {
	f := Finding{Endpoint: ep, Status: StatusFixable}
	lib := strings.TrimSpace(ep.TLSLibrary + " " + ep.LibraryVersion)
	hybridListed := false
	for _, g := range ep.Groups {
		if pg, ok := probe.ParseGroup(g); ok && pg.IsPostQuantum() {
			hybridListed = true
		}
	}
	supports, known := LibrarySupportsHybrid(ep.TLSLibrary, ep.LibraryVersion)
	switch {
	case ep.Managed != "":
		f.Code = ManagedPolicy
		f.Message = fmt.Sprintf("Managed policy %q has no post-quantum key exchange groups.", ep.Managed)
		f.Fix = "Switch to the provider's post-quantum policy."
	case known && !supports:
		f.Code = LibTooOld
		f.Message = fmt.Sprintf("%s has no ML-KEM, so the hybrid cannot be negotiated whatever the config says.", lib)
		f.Fix = "Upgrade the base image or library, then set groups."
	case ep.PQDisabled != "":
		f.Code = PQDisabled
		f.Message = fmt.Sprintf("The hybrid is switched off on purpose by %s.", ep.PQDisabled)
		f.Fix = "Remove the flag; note the reason it was added."
	case !ep.TLS13:
		f.Code = TLS12Only
		f.Message = "TLS 1.3 is disabled, so no hybrid key exchange is possible."
		f.Fix = "Enable TLS 1.3 alongside 1.2."
	case ep.GroupsSet && !hybridListed && ep.Direction == Outbound:
		f.Code = ClientPinned
		f.Message = fmt.Sprintf("Outbound client pins classical groups (%s).", strings.Join(ep.Groups, ", "))
		f.Fix = "Remove the pin or add the hybrid."
	case ep.GroupsSet && !hybridListed:
		f.Code = PinnedClassical
		f.Message = fmt.Sprintf("Group list is set (%s) and contains no hybrid.", strings.Join(ep.Groups, ", "))
		f.Fix = "Add the hybrid ahead of the classical groups."
	case ep.GroupsSet && trapSuspected(ep):
		f.Code = FallbackTrap
		f.Message = "The hybrid is listed, but a classical group shares its preference tier, so a classical key share wins silently."
		f.Fix = "Regroup so the server asks the client to retry with the hybrid."
	case ep.GroupsSet && !matchesProfile(ep, kx):
		f.Code = ProfileMismatch
		f.Message = fmt.Sprintf("The hybrid is listed, but the group list (%s) does not match the %s profile.", strings.Join(ep.Groups, ", "), kx.Profile)
		f.Fix = "Set the group list the profile calls for."
	case !ep.GroupsSet && !known:
		// Nothing in the repository says which library version runs, and the
		// library's defaults decide. Calling this ready would be a guess.
		f.Code = Ready
		f.Status = StatusUnverified
		f.Message = "No group list is set, so the TLS library's defaults apply, and the library version is not known from the repository. A library with ML-KEM negotiates the hybrid by default; an older one cannot. A handshake test settles it."
		f.Fix = "Run the fix job: it builds the service and tests the handshake."
	default:
		f.Code = Ready
		f.Status = StatusReady
		f.Message = "The configuration calls for the hybrid. A static scan cannot confirm it; the handshake test does."
		if !ep.GroupsSet {
			f.Message = "No group list is set and " + lib + " negotiates the hybrid by default. A static scan cannot confirm it; the handshake test does."
		}
	}
	return f
}

// trapSuspected reports whether any tier mixes a hybrid with a classical group.
func trapSuspected(ep Endpoint) bool {
	for _, tier := range ep.Tiers {
		pq, classical := false, false
		for _, g := range tier {
			if pg, ok := probe.ParseGroup(g); ok && pg.IsPostQuantum() {
				pq = true
			} else {
				classical = true
			}
		}
		if pq && classical {
			return true
		}
	}
	return false
}

func matchesProfile(ep Endpoint, kx policy.KX) bool {
	want := map[probe.Group]bool{}
	for _, g := range kx.Groups() {
		want[g] = true
	}
	got := map[probe.Group]bool{}
	for _, g := range ep.Groups {
		pg, ok := probe.ParseGroup(g)
		if !ok || !want[pg] {
			return false
		}
		got[pg] = true
	}
	for g := range want {
		if !got[g] {
			return false
		}
	}
	return true
}

// Classifier judges endpoints of one layer against the whole policy.
type Classifier func(ep Endpoint, pol *policy.Policy, kx policy.KX) Finding

var classifiers = map[string]Classifier{}

// RegisterClassifier installs the classifier for a layer ("ssh", "auth").
// TLS endpoints use Classify.
func RegisterClassifier(layer string, c Classifier) { classifiers[layer] = c }

var stackClassifiers = map[string]Classifier{}

// RegisterStackClassifier installs the classifier for one stack's endpoints.
// It takes precedence over the layer's. Managed services use it where the
// facts a finding rests on are the provider's documentation, not a group
// list or a library version.
func RegisterStackClassifier(stack string, c Classifier) { stackClassifiers[stack] = c }

// ClassifyAny dispatches on the endpoint's stack, then its layer.
func ClassifyAny(ep Endpoint, pol *policy.Policy, kx policy.KX) Finding {
	if c, ok := stackClassifiers[ep.Stack]; ok {
		return c(ep, pol, kx)
	}
	if c, ok := classifiers[ep.Layer]; ok {
		return c(ep, pol, kx)
	}
	return Classify(ep, kx)
}
