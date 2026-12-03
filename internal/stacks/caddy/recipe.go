package caddy

import (
	"bytes"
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
const RecipeVersion = "caddy-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// Names verified on caddy:2 (v2.11.9). Groups without a verified name are
// not written.
var caddyName = map[probe.Group]string{probe.X25519MLKEM768: "x25519mlkem768", probe.X25519: "x25519",
	probe.P256: "secp256r1", probe.P384: "secp384r1", probe.P521: "secp521r1"}

func curveNames(kx policy.KX) ([]string, error) {
	var out []string
	for _, g := range kx.Groups() {
		n, ok := caddyName[g]
		if !ok {
			return nil, fmt.Errorf("no Caddy curve name has been verified for %s", g)
		}
		out = append(out, n)
	}
	return out, nil
}

// RenderGroups implements stack.GroupSyntax.
func (Stack) RenderGroups(kx policy.KX) string {
	names, _ := curveNames(kx)
	return strings.Join(names, " ")
}

// ParseGroups implements stack.GroupSyntax.
func (Stack) ParseGroups(raw string) ([]string, [][]string) {
	var out []string
	for _, f := range strings.Fields(strings.NewReplacer(",", " ", "[", " ", "]", " ", `"`, " ").Replace(raw)) {
		out = append(out, stack.CanonicalGroup(f))
	}
	return out, nil
}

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

// indentOf returns the whitespace that starts the line holding an offset.
func indentOf(data []byte, off int) string {
	ls := bytes.LastIndexByte(data[:off], '\n') + 1
	i := ls
	for i < len(data) && (data[i] == ' ' || data[i] == '\t') {
		i++
	}
	return string(data[ls:i])
}

func lineEnd(data []byte, off int) int {
	if i := bytes.IndexByte(data[off:], '\n'); i >= 0 {
		return off + i + 1
	}
	return len(data)
}

// childIndent is the indentation used inside a block.
func childIndent(data []byte, n *node) string {
	if len(n.block) > 0 && len(n.block[0].toks) > 0 {
		return indentOf(data, n.block[0].toks[0].start)
	}
	own := indentOf(data, n.open)
	if strings.Contains(own, " ") && !strings.Contains(own, "\t") {
		return own + "    "
	}
	return own + "\t"
}

// Fix implements stack.Fixer.
//
// Preconditions: Caddy is built with Go 1.24 or newer (read live). The
// edit: set "curves" to the profile's groups, and make sure "protocols" does
// not stop at TLS 1.2. Sites with no curves get a tls block (or a curves line
// in the one they have). Observability: a note only.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if s.ep.Templated {
		return nil, &stack.Unresolved{File: s.rel, Line: s.ep.Line, Expr: s.ep.GroupsRaw, Reason: "the curve list comes from a placeholder"}
	}
	if supports, known := finding.LibrarySupportsHybrid("Go", fc.Live.LibraryVersion); known && !supports {
		return nil, &stack.Blocked{Reason: fmt.Sprintf("This Caddy is built with Go %s (read from the running container), which has no X25519MLKEM768. Pledge has not verified an upgrade path for the image, so the Caddy version must be raised by hand first.", fc.Live.LibraryVersion),
			Tried: []string{"read the Go version Caddy was built with"}}
	}
	names, err := curveNames(kx)
	if err != nil {
		return nil, &stack.Blocked{Reason: err.Error() + ", so this profile cannot be written for Caddy yet."}
	}
	want := strings.Join(names, " ")
	data, err := r.Read(s.rel)
	if err != nil {
		return nil, err
	}
	ch := &stack.Change{}
	var edits []edit
	protocols := func(tls *node) {
		p := tls.child("protocols")
		switch {
		case p != nil && len(p.toks) > 1 && !templated(p.args()):
			a := p.args()
			next := append([]string{}, a...)
			if len(next) > 1 && next[1] != "tls1.3" {
				next = next[:1]
			}
			if kx.TLS12 == "disable" {
				next = []string{"tls1.3"}
			}
			if strings.Join(next, " ") != strings.Join(a, " ") {
				edits = append(edits, edit{p.toks[1].start, p.toks[len(p.toks)-1].end, strings.Join(next, " ")})
				ch.Steps = append(ch.Steps, fmt.Sprintf("Set `protocols %s` in `%s` line %d (was `%s`), because the hybrid exists only in TLS 1.3.", strings.Join(next, " "), s.rel, p.line(), strings.Join(a, " ")))
			}
		case p == nil && kx.TLS12 == "disable":
			if cv := tls.child("curves"); cv != nil {
				at := lineEnd(data, cv.toks[len(cv.toks)-1].end)
				edits = append(edits, edit{at, at, indentOf(data, cv.toks[0].start) + "protocols tls1.3\n"})
				ch.Steps = append(ch.Steps, fmt.Sprintf("Added `protocols tls1.3` in `%s`, because the policy disables TLS 1.2.", s.rel))
			}
		}
	}
	switch s.kind {
	case "curves":
		cv := s.tls.child("curves")
		if s.ep.GroupsRaw != want {
			edits = append(edits, edit{cv.toks[1].start, cv.toks[len(cv.toks)-1].end, want})
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `curves %s` in `%s` line %d (was `%s`).", want, s.rel, cv.line(), s.ep.GroupsRaw))
		}
		protocols(s.tls)
	case "sites":
		for _, n := range s.unset {
			tls := n.child("tls")
			switch {
			case tls != nil && tls.hasBlock:
				ind := childIndent(data, tls)
				at := lineEnd(data, tls.open)
				edits = append(edits, edit{at, at, ind + "curves " + want + "\n"})
			case tls != nil:
				ind := indentOf(data, tls.toks[0].start)
				inner := childIndent(data, n)
				unit := strings.TrimPrefix(inner, indentOf(data, n.toks[0].start))
				if unit == "" {
					unit = "\t"
				}
				at := tls.toks[len(tls.toks)-1].end
				edits = append(edits, edit{at, at, " {\n" + ind + unit + "curves " + want + "\n" + ind + "}"})
			default:
				ind := childIndent(data, n)
				unit := strings.TrimPrefix(ind, indentOf(data, n.toks[0].start))
				if unit == "" {
					unit = "\t"
				}
				at := lineEnd(data, n.open)
				edits = append(edits, edit{at, at, ind + "tls {\n" + ind + unit + "curves " + want + "\n" + ind + "}\n"})
			}
		}
		ch.Steps = append(ch.Steps, fmt.Sprintf("Added `curves %s` to the tls settings of %d site(s) in `%s`; they relied on Caddy's default, which accepts X25519 and P-256 clients.", want, len(s.unset), s.rel))
	case "json":
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = `"` + n + `"`
		}
		list := "[" + strings.Join(quoted, ", ") + "]"
		if string(data[s.pol.cStart:s.pol.cEnd]) != list {
			edits = append(edits, edit{s.pol.cStart, s.pol.cEnd, list})
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `\"curves\": %s` for server `%s` in `%s` (was `%s`).", list, s.pol.server, s.rel, s.ep.GroupsRaw))
		}
		if p := s.pol.protoMax; p.set && p.value != "tls1.3" {
			edits = append(edits, edit{p.start, p.end, `"tls1.3"`})
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `\"protocol_max\": \"tls1.3\"` for server `%s` in `%s` (was `%s`).", s.pol.server, s.rel, p.value))
		}
		if p := s.pol.protoMin; kx.TLS12 == "disable" && p.set && p.value != "tls1.3" {
			edits = append(edits, edit{p.start, p.end, `"tls1.3"`})
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `\"protocol_min\": \"tls1.3\"` for server `%s` in `%s`.", s.pol.server, s.rel))
		}
	}
	if len(edits) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	out := applyEdits(data, edits)
	if s.kind == "json" {
		if _, err := scanJSON(out); err != nil {
			return nil, fmt.Errorf("caddy: edit to %s produced invalid JSON: %w", s.rel, err)
		}
	} else if _, err := ParseCaddyfile(out); err != nil {
		return nil, fmt.Errorf("caddy: edit to %s produced an invalid Caddyfile: %w", s.rel, err)
	}
	if err := r.Write(s.rel, out); err != nil {
		return nil, err
	}
	ch.Files = []string{s.rel}
	ch.Summary = fmt.Sprintf("Sets Caddy key exchange curves to %s under the %s profile.", want, kx.Profile)
	if kx.LogGroup {
		ch.Notes = append(ch.Notes, "No log change was made: Pledge knows no Caddy access-log field that records the negotiated key exchange group.")
	}
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	return ch, nil
}
