package envoy

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/probe"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "envoy-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// Curves renders a key exchange policy as an ecdh_curves list. BoringSSL has
// no tier syntax: the list is a strict preference order, and Envoy 1.37.11
// was measured to send a HelloRetryRequest for a hybrid listed first when the
// client supports it but sent only a classical key share.
func Curves(kx policy.KX) []string {
	var out []string
	for _, g := range kx.Groups() {
		out = append(out, g.String())
	}
	return out
}

// edit applies one structured change to the endpoint's file: it re-reads and
// re-parses the working copy, runs fn, checks that the result still parses,
// and writes it. It reports whether anything changed.
func edit(r *repo.Repo, id string, fn func(s *site) ([]byte, error)) (bool, error) {
	s, err := findSite(r, id)
	if err != nil {
		return false, err
	}
	out, err := fn(s)
	if err != nil {
		return false, fmt.Errorf("envoy: %s: %w", s.rel, err)
	}
	if out == nil || string(out) == string(s.doc.data) {
		return false, nil
	}
	if _, err := parseYAML(out); err != nil {
		return false, fmt.Errorf("envoy: edit to %s produced invalid YAML: %w", s.rel, err)
	}
	return true, r.Write(s.rel, out)
}

// setParam sets one scalar key of tls_params, adding it when absent.
func setParam(s *site, node *yaml.Node, key, value string) ([]byte, error) {
	if node != nil {
		if node.Value == value {
			return nil, nil
		}
		return s.doc.setScalar(node, value)
	}
	if s.params == nil {
		return nil, fmt.Errorf("tls_params is missing")
	}
	return s.doc.addKey(s.params, key, ys(value))
}

// Fix implements stack.Fixer.
//
// Preconditions: the Envoy build recognises every group in the profile; this
// is only known once Envoy has tried to start, so a start-up failure that
// names the group list ends the job as blocked. The edit: set ecdh_curves to
// the profile's groups in preference order, raise a maximum protocol version
// below TLS 1.3, and raise the minimum to TLS 1.3 when the policy disables
// TLS 1.2. Observability: none, see the note the recipe attaches.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	want := Curves(kx)
	if strings.Contains(fc.LastLog, "Failed to initialize ECDH curves") {
		version := fc.Live.StackVersion
		if version == "" {
			version = "this build"
		}
		return nil, &stack.Blocked{
			Reason: fmt.Sprintf("Envoy %s refuses to start with ecdh_curves %s: it does not recognise every group the %s profile requires. A newer Envoy build is needed, and no change to this configuration can supply one.",
				version, strings.Join(want, ", "), kx.Profile),
			Tried: []string{"set ecdh_curves to " + strings.Join(want, ", ") + " and started Envoy"},
		}
	}
	ch := &stack.Change{}
	where := "`" + s.rel + "`"
	shared := ""
	if s.anchor != "" {
		shared = fmt.Sprintf(" The setting is defined once at the YAML anchor `&%s` and every context that reads `*%s` changes with it.", s.anchor, s.anchor)
	}
	old := s.ep.GroupsRaw

	did, err := edit(r, ep.ID, func(s *site) ([]byte, error) {
		list := yl(want...)
		switch {
		case s.curves != nil:
			if strings.Join(curveList(s.curves), ",") == strings.Join(want, ",") {
				return nil, nil
			}
			return s.doc.setList(s.curves, want)
		case s.params != nil && s.params.Kind == yaml.MappingNode:
			return s.doc.addKey(s.params, "ecdh_curves", list)
		case s.common != nil && s.common.Kind == yaml.MappingNode:
			return s.doc.addKey(s.common, "tls_params", ym("ecdh_curves", list))
		}
		return s.doc.addKey(s.ctx, "common_tls_context", ym("tls_params", ym("ecdh_curves", list)))
	})
	if err != nil {
		return nil, err
	}
	if did {
		ch.Steps = append(ch.Steps, fmt.Sprintf("Set `ecdh_curves` to `%s` in %s (was %s).%s", strings.Join(want, ", "), where, old, shared))
	}

	// TLS versions: the hybrid exists only in TLS 1.3.
	did, err = edit(r, ep.ID, func(s *site) ([]byte, error) {
		if s.maxV == nil && s.ep.Direction == finding.Outbound {
			// Envoy's upstream default maximum is TLS 1.2.
			return setParam(s, nil, "tls_maximum_protocol_version", "TLSv1_3")
		}
		if s.maxV == nil || s.maxV.Value == "TLSv1_3" || s.maxV.Value == "TLS_AUTO" {
			return nil, nil
		}
		return s.doc.setScalar(s.maxV, "TLSv1_3")
	})
	if err != nil {
		return nil, err
	}
	if did {
		was := scalarText(s.maxV)
		if s.maxV == nil {
			was = "not set, which for an upstream context means TLS 1.2"
		}
		ch.Steps = append(ch.Steps, fmt.Sprintf("Set `tls_maximum_protocol_version: TLSv1_3` in %s (was %s).%s", where, was, shared))
	}
	if kx.TLS12 == "disable" {
		did, err = edit(r, ep.ID, func(s *site) ([]byte, error) {
			return setParam(s, s.minV, "tls_minimum_protocol_version", "TLSv1_3")
		})
		if err != nil {
			return nil, err
		}
		if did {
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `tls_minimum_protocol_version: TLSv1_3` in %s, because the policy disables TLS 1.2.%s", where, shared))
		}
	}

	if len(ch.Steps) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	ch.Files = []string{s.rel}
	ch.Summary = fmt.Sprintf("Sets Envoy key exchange to %s under the %s profile.", strings.Join(want, ", "), kx.Profile)
	if kx.LogGroup {
		ch.Notes = append(ch.Notes, "No logging was added: Envoy 1.37 has no access log field for the negotiated key exchange group, so which clients still connect classically cannot be measured from Envoy's own logs.")
	}
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	if s.ep.Direction == finding.Outbound {
		ch.Notes = append(ch.Notes, stack.OutboundNote)
		ch.Affected = affectedServers(fc.Baseline, kx)
	}
	return ch, nil
}

// affectedServers names the servers an edited upstream context stops
// reaching. Measured on Envoy 1.37.11: with P-256 gone from ecdh_curves,
// BoringSSL refuses a TLS 1.2 server's P-256 ECDSA certificate (test C7).
func affectedServers(baseline *harness.Report, kx policy.KX) []string {
	t, ok := baseline.Test("C7")
	if !ok || t.Observed != "connected" || kx.Allows(probe.P256) || kx.TLS12 == "disable" || len(kx.Classical)+len(kx.Exceptions) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("This cluster can no longer reach upstreams that speak only TLS 1.2 and present a P-256 ECDSA certificate: the %s profile drops P-256 from ecdh_curves, and Envoy (BoringSSL) then rejects that certificate under TLS 1.2 (test C7). TLS 1.3 upstreams and TLS 1.2 upstreams with RSA or P-384 certificates are still reached.", kx.Profile)}
}
