package gcp

import (
	"fmt"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/tfhcl"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "gcp-lb-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// RenderGroups implements stack.GroupSyntax. An SSL policy has no group
// list, only the post-quantum setting; the engine calls this when the
// setting comes from an expression that has to be traced.
func (Stack) RenderGroups(policy.KX) string { return Enabled }

// ParseGroups implements stack.GroupSyntax. The setting is not a group list,
// so nothing a tracer proposes is accepted as one.
func (Stack) ParseGroups(string) ([]string, [][]string) { return nil, nil }

func reparse(rel string, out []byte) error {
	if strings.HasSuffix(rel, ".tf") {
		_, err := tfhcl.Parse(out)
		return err
	}
	if strings.HasSuffix(rel, ".tfvars") {
		_, err := tfhcl.ParseAttrs(out)
		return err
	}
	return nil
}

// Fix implements stack.Fixer.
//
// Preconditions: the setting can be traced to text in this repository.
// The edit, in order:
//
//   - DEFERRED is replaced with ENABLED where it is written. Google documents
//     DEFERRED as disallowing the hybrid, so this needs no measurement.
//   - A policy with no setting (or DEFAULT) is given ENABLED only when the
//     staging baseline shows the hybrid was not negotiated. Google documents
//     the default as allowing the hybrid since October 2026; where the
//     measurement agrees, there is nothing to change.
//   - Everything else is a blocker, with the reason.
//
// Observability: none in the repository; the negotiated group appears in the
// load balancer's logs if the customer enables them.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if s.unresolved != "" {
		return nil, &stack.Unresolved{File: s.rel, Line: s.ep.Line, Expr: s.expr, Reason: s.unresolved}
	}
	pq := s.ep.Attrs["pq"]
	t1, measured := fc.Baseline.Test("T1")
	hybrid := measured && t1.Pass

	switch {
	case pq == Deferred:
		// Edited below.
	case !measured:
		return nil, &stack.NoChange{Reason: "the files do not switch post-quantum key exchange off, and no handshake was measured that calls for a change"}
	case hybrid:
		return nil, &stack.Blocked{Reason: fmt.Sprintf("The staging endpoint negotiates X25519MLKEM768 with a client that offers it, and it still fails the %s profile. "+
			"Google's SSL policies have one post-quantum setting, which allows the hybrid; nothing Google documents lets a load balancer refuse clients that offer only classical groups, "+
			"so no change in this repository can make it pass.", kx.Profile),
			Tried: []string{"read the SSL policy's profile, minimum TLS version and post-quantum setting"}}
	case pq == Enabled:
		return nil, &stack.Blocked{Reason: fmt.Sprintf("%s already sets post-quantum key exchange to ENABLED, yet the staging endpoint negotiated %s. "+
			"Either the staging endpoint is not served by this SSL policy, the change has not been applied, or this kind of load balancer does not honour the setting; Pledge cannot tell which from the repository.", s.ep.Name, t1.Observed)}
	case s.ep.Attrs["policy"] == "none":
		return nil, &stack.Blocked{Reason: fmt.Sprintf("%s has no SSL policy, and the staging endpoint negotiated %s although Google documents the default as allowing X25519MLKEM768 since October 2026. "+
			"The setting that allows it lives on an SSL policy; attaching one also fixes a profile and a minimum TLS version, which is a decision Pledge does not make for you. "+
			"Create a policy with %s = \"%s\" and reference it from this proxy.", s.ep.Name, t1.Observed, PQField, Enabled)}
	case s.ep.Attrs["format"] == "config-connector":
		return nil, &stack.Blocked{Reason: fmt.Sprintf("The staging endpoint negotiated %s, and Config Connector's ComputeSSLPolicy has no post-quantum field to set (its schema lists customFeatures, description, minTlsVersion, profile and resourceID). "+
			"The setting has to be made with gcloud (%s=%s), Terraform or the API until Config Connector exposes it.", t1.Observed, PQFlag, Enabled)}
	case pq != "" && pq != Default:
		return nil, &stack.Blocked{Reason: fmt.Sprintf("post-quantum key exchange is set to %q, which is not a value Google documents; Pledge does not rewrite what it does not recognise.", pq)}
	}

	ch := &stack.Change{}
	var file string
	var out []byte
	switch {
	case s.lit != nil:
		// The value is written somewhere: replace exactly those bytes.
		l := s.lit
		data, err := r.Read(l.File)
		if err != nil {
			return nil, err
		}
		if l.End > len(data) || string(data[l.Start:l.End]) != l.Value {
			return nil, fmt.Errorf("gcp-lb: %s changed while it was being edited", l.File)
		}
		file = l.File
		out = append(append(append([]byte{}, data[:l.Start]...), Enabled...), data[l.End:]...)
		step := fmt.Sprintf("Set post-quantum key exchange to `%s` in `%s` line %d (was `%s`).", Enabled, l.File, l.Line, l.Value)
		if l.Via != "" {
			step += fmt.Sprintf(" `%s` in `%s` reads it through %s; every other policy that reads it changes too.", s.ep.Name, s.rel, l.Via)
		}
		ch.Steps = append(ch.Steps, step)
	case s.tf != nil:
		if pin := readPin(r, s.rel); pin.constraint != "" {
			if yes, ok := admits(pin.constraint, TFProviderWithPQ); ok && !yes {
				reason := fmt.Sprintf("This module pins the hashicorp/google provider to `%s` (%s:%d), and `%s` exists only from provider %s on: terraform validate (Terraform 1.14, run on 5 December 2026) rejects the argument with provider 7.33.0 and accepts it with 7.34.0, so adding it here would stop the module from planning.",
					pin.constraint, pin.file, pin.line, PQField, TFProviderWithPQ)
				if pin.locked != "" {
					reason += fmt.Sprintf(" The lock file `%s` holds %s.", pin.lockFile, pin.locked)
				}
				reason += fmt.Sprintf(" Moving the provider is an upgrade with breaking changes of its own, which Pledge does not make; once the pin allows %s, the change is the one line `%s = \"%s\"` in %s.", TFProviderWithPQ, PQField, Enabled, s.ep.Name)
				return nil, &stack.Blocked{Reason: reason, Tried: []string{"read the module's required_providers and lock file", "ran terraform validate on the argument with providers 7.33.0 and 7.34.0"}}
			}
		}
		for _, c := range callerPins(r, s.rel) {
			if c.constraint == "" {
				continue
			}
			if yes, ok := admits(c.constraint, TFProviderWithPQ); ok && !yes {
				reason := fmt.Sprintf("This module is called from %s, whose module pins the hashicorp/google provider to `%s` (%s:%d). Terraform plans every module of a configuration with one provider version, so this policy would be planned with that one, and `%s` exists only from provider %s on: terraform validate (Terraform 1.14, run on 5 December 2026) rejects the argument with provider 7.33.0 and accepts it with 7.34.0, so adding it here would stop the configuration from planning.",
					c.call, c.constraint, c.file, c.line, PQField, TFProviderWithPQ)
				if c.locked != "" {
					reason += fmt.Sprintf(" The lock file `%s` holds %s.", c.lockFile, c.locked)
				}
				reason += fmt.Sprintf(" Moving the provider is an upgrade with breaking changes of its own, which Pledge does not make; once that pin allows %s, the change is the one line `%s = \"%s\"` in %s.", TFProviderWithPQ, PQField, Enabled, s.ep.Name)
				return nil, &stack.Blocked{Reason: reason, Tried: []string{"read the required_providers of this module and of the modules that call it", "ran terraform validate on the argument with providers 7.33.0 and 7.34.0"}}
			}
		}
		file = s.rel
		out = tfhcl.InsertAttr(s.tfData, s.tf, PQField, Enabled, "min_tls_version", "profile", "name")
		ch.Steps = append(ch.Steps, fmt.Sprintf("Added `%s = \"%s\"` to `%s` in `%s`. The policy did not set it, so Google's default applied.", PQField, Enabled, s.ep.Name, s.rel))
	case s.sh != nil:
		data, err := r.Read(s.rel)
		if err != nil {
			return nil, err
		}
		file = s.rel
		at := s.sh.nameEnd
		out = append(append(append([]byte{}, data[:at]...), " "+PQFlag+"="+Enabled...), data[at:]...)
		ch.Steps = append(ch.Steps, fmt.Sprintf("Added `%s=%s` to the `gcloud compute ssl-policies %s` command in `%s` line %d.", PQFlag, Enabled, s.sh.verb, s.rel, s.sh.name.line))
	default:
		return nil, &stack.Blocked{Reason: "the post-quantum setting of " + s.ep.Name + " is written in a form Pledge does not rewrite"}
	}
	if err := reparse(file, out); err != nil {
		return nil, fmt.Errorf("gcp-lb: edit to %s produced an invalid file: %w", file, err)
	}
	if err := r.Write(file, out); err != nil {
		return nil, err
	}
	ch.Files = []string{file}
	ch.Summary = fmt.Sprintf("Sets post-quantum key exchange to %s on %s.", Enabled, s.ep.Name)
	ch.Notes = []string{
		fmt.Sprintf("Google documents %s as allowing X25519MLKEM768 \"when clients advertise support for it\". Clients that offer only classical P-256 or X25519 keep connecting, so the load balancer can never pass tests T4 and T5 of the %s profile, which expect them to be refused.", Enabled, kx.Profile),
		"The setting name and its values come from Google's published API definition, the Terraform provider reference and gcloud's own help, read on 3 December 2026. Pledge has not tested the change against Google Cloud.",
	}
	switch s.ep.Attrs["format"] {
	case "terraform":
		ch.Notes = append(ch.Notes, providerNote(readPin(r, file)))
	case "gcloud":
		ch.Notes = append(ch.Notes, "The script creates or updates the policy when someone runs it; changing the script changes no load balancer by itself. An old Google Cloud SDK rejects the flag (it is present in 570.0.0).")
	}
	// Nobody is listed as affected: classical clients keep connecting.
	return ch, nil
}

// providerNote says what the module's provider pin means for the change.
func providerNote(pin providerPin) string {
	need := fmt.Sprintf("`%s` needs version %s or later of the hashicorp/google provider (measured: terraform validate rejects it with 7.33.0 and accepts it with 7.34.0).", PQField, TFProviderWithPQ)
	var b strings.Builder
	b.WriteString(need)
	switch yes, ok := admits(pin.constraint, TFProviderWithPQ); {
	case pin.constraint == "":
		b.WriteString(" This module's own files pin no hashicorp/google version; the root module that calls it decides, and was not checked.")
	case !ok:
		fmt.Fprintf(&b, " This module pins `%s` (%s:%d), which Pledge could not read.", pin.constraint, pin.file, pin.line)
	case yes:
		fmt.Fprintf(&b, " This module pins `%s` (%s:%d), which allows it.", pin.constraint, pin.file, pin.line)
	}
	if pin.locked != "" {
		if lv, _, ok := parseVersion(pin.locked); ok {
			if min, _, _ := parseVersion(TFProviderWithPQ); lv.cmp(min) < 0 {
				fmt.Fprintf(&b, " The lock file `%s` holds %s, older than that: run `terraform init -upgrade` so it moves before this is applied.", pin.lockFile, pin.locked)
			}
		}
	}
	return b.String()
}
