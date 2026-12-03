package traefik

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/probe"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "traefik-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// Names verified on traefik:v3 (3.8.0). Groups without a verified name are
// not written.
var traefikName = map[probe.Group]string{probe.X25519MLKEM768: "X25519MLKEM768", probe.X25519: "X25519",
	probe.P256: "CurveP256", probe.P384: "CurveP384", probe.P521: "CurveP521"}

type edit struct {
	start, end int
	text       string
}

func applyEdits(data []byte, edits []edit) []byte {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	out := append([]byte{}, data...)
	for _, e := range edits {
		out = append(out[:e.start], append([]byte(e.text), out[e.end:]...)...)
	}
	return out
}

// Fix implements stack.Fixer.
//
// Preconditions: Traefik is built with Go 1.24 or newer (read live). The
// edit: set curvePreferences to the profile's groups, remove a maxVersion
// below TLS 1.3, and raise minVersion only when the policy disables TLS 1.2.
// Observability: a note only.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if supports, known := finding.LibrarySupportsHybrid("Go", fc.Live.LibraryVersion); known && !supports {
		return nil, &stack.Blocked{Reason: fmt.Sprintf("This Traefik is built with Go %s (read from the running container), which has no X25519MLKEM768. Pledge has not verified an upgrade path for the image, so the Traefik version must be raised by hand first.", fc.Live.LibraryVersion),
			Tried: []string{"read the Go version Traefik was built with"}}
	}
	var names []string
	for _, g := range kx.Groups() {
		n, ok := traefikName[g]
		if !ok {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("No Traefik curve name has been verified for %s, so this profile cannot be written for Traefik yet.", g)}
		}
		names = append(names, n)
	}
	data, err := r.Read(s.rel)
	if err != nil {
		return nil, err
	}
	o := s.opt
	ch := &stack.Change{}
	var edits []edit
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = `"` + n + `"`
	}
	flow := "[" + strings.Join(quoted, ", ") + "]"
	shown := "[" + strings.Join(names, ", ") + "]"
	switch c := o.curves; {
	case c != nil && strings.Join(c.items, " ") == strings.Join(names, " "):
	case c != nil && (c.flow || o.format == "toml"):
		edits = append(edits, edit{c.start, c.end, flow})
	case c != nil:
		var sb strings.Builder
		for _, n := range names {
			sb.WriteString(c.itemPrefix + n + "\n")
		}
		edits = append(edits, edit{c.start, c.end, sb.String()})
	case o.insertAt < 0:
		return nil, &stack.Blocked{Reason: fmt.Sprintf("TLS option %q in %s is written as an empty or inline mapping, which this recipe does not rewrite.", o.name, s.rel)}
	case o.format == "toml":
		edits = append(edits, edit{o.insertAt, o.insertAt, o.indent + "curvePreferences = " + flow + "\n"})
	default:
		var sb strings.Builder
		sb.WriteString(o.indent + "curvePreferences:\n")
		for _, n := range names {
			sb.WriteString(o.indent + "  - " + n + "\n")
		}
		edits = append(edits, edit{o.insertAt, o.insertAt, sb.String()})
	}
	if len(edits) > 0 {
		was := "unset, so Traefik used crypto/tls defaults"
		if o.curves != nil {
			was = "[" + strings.Join(o.curves.items, ", ") + "]"
		}
		ch.Steps = append(ch.Steps, fmt.Sprintf("Set `curvePreferences` of TLS option `%s` to `%s` in `%s` (was %s).", o.name, shown, s.rel, was))
	}
	if v := o.maxV; v != nil {
		if n, ok := versionName[v.text]; ok && n != "TLSv1.3" {
			edits = append(edits, edit{v.lineStart, v.lineEnd, ""})
			ch.Steps = append(ch.Steps, fmt.Sprintf("Removed `maxVersion %s` from TLS option `%s` in `%s`, because the hybrid exists only in TLS 1.3.", v.text, o.name, s.rel))
		}
	}
	if kx.TLS12 == "disable" {
		q := "VersionTLS13"
		if o.format == "toml" {
			q = `"VersionTLS13"`
		}
		switch v := o.minV; {
		case v != nil && v.text != "VersionTLS13":
			edits = append(edits, edit{v.start, v.end, q})
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `minVersion VersionTLS13` for TLS option `%s` in `%s` (was `%s`), because the policy disables TLS 1.2.", o.name, s.rel, v.text))
		case v == nil && o.insertAt >= 0:
			sep := ": "
			if o.format == "toml" {
				sep = " = "
			}
			edits = append(edits, edit{o.insertAt, o.insertAt, o.indent + "minVersion" + sep + q + "\n"})
			ch.Steps = append(ch.Steps, fmt.Sprintf("Added `minVersion VersionTLS13` to TLS option `%s` in `%s`, because the policy disables TLS 1.2.", o.name, s.rel))
		}
	}
	if len(edits) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	out := applyEdits(data, edits)
	// Re-parse: the option must still be there, with the list that was written.
	ok := false
	reparsed := parseYAML(out)
	if o.format == "toml" {
		reparsed = parseTOML(out)
	}
	for _, n := range reparsed {
		if n.id == o.id && n.curves != nil && strings.Join(n.curves.items, " ") == strings.Join(names, " ") {
			ok = true
		}
	}
	if !ok {
		return nil, fmt.Errorf("traefik: edit to %s did not produce the intended configuration", s.rel)
	}
	if err := r.Write(s.rel, out); err != nil {
		return nil, err
	}
	ch.Files = []string{s.rel}
	ch.Summary = fmt.Sprintf("Sets Traefik TLS option %s to curves %s under the %s profile.", o.name, shown, kx.Profile)
	if o.name != "default" && !strings.HasPrefix(o.id, "tlsoption:") {
		ch.Notes = append(ch.Notes, fmt.Sprintf("Only routers that select TLS option `%s` are affected. Routers on the default option keep crypto/tls defaults.", o.name))
	}
	if kx.LogGroup {
		ch.Notes = append(ch.Notes, "No log change was made: Pledge knows no Traefik access-log field that records the negotiated key exchange group.")
	}
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	return ch, nil
}
