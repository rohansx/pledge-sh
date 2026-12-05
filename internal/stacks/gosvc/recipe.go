package gosvc

import (
	"bytes"
	"fmt"
	"go/format"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/probe"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "go-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

var goCurveName = map[probe.Group]string{probe.P256: "CurveP256", probe.P384: "CurveP384", probe.P521: "CurveP521",
	probe.X25519: "X25519", probe.X25519MLKEM768: "X25519MLKEM768", probe.SecP256r1MLKEM768: "SecP256r1MLKEM768",
	probe.SecP384r1MLKEM1024: "SecP384r1MLKEM1024"}

// renderCurves writes the policy's groups as a []tls.CurveID literal. The
// order is cosmetic: crypto/tls only filters by this list.
func renderCurves(kx policy.KX, tlsName string) (string, error) {
	var names []string
	for _, g := range kx.Groups() {
		n, ok := goCurveName[g]
		if !ok {
			return "", fmt.Errorf("crypto/tls has no constant for %s", g)
		}
		names = append(names, tlsName+"."+n)
	}
	return "[]" + tlsName + ".CurveID{" + strings.Join(names, ", ") + "}", nil
}

type edit struct {
	start, end int
	text       string
}

func applyEdits(data []byte, edits []edit) []byte {
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	out := append([]byte{}, data...)
	for _, e := range edits {
		out = append(out[:e.start], append([]byte(e.text), out[e.end:]...)...)
	}
	return out
}

// wholeLine widens a range to its line when nothing else is on that line
// except a trailing comma or comment.
func wholeLine(data []byte, start, end int) (int, int) {
	ls := bytes.LastIndexByte(data[:start], '\n') + 1
	le := len(data)
	if i := bytes.IndexByte(data[end:], '\n'); i >= 0 {
		le = end + i + 1
	}
	before := strings.TrimSpace(string(data[ls:start]))
	after := strings.TrimSpace(string(data[end:le]))
	after = strings.TrimSpace(strings.TrimPrefix(after, ","))
	if before == "" && (after == "" || strings.HasPrefix(after, "//")) {
		return ls, le
	}
	// Shares the line: take the separator with it.
	if end < len(data) && data[end] == ',' {
		end++
		for end < len(data) && data[end] == ' ' {
			end++
		}
	}
	return start, end
}

// insertField adds "Name: value" to a tls.Config literal.
func insertField(data []byte, c *config, name, value string) edit {
	if c.nElts == 0 {
		return edit{c.lbrace + 1, c.lbrace + 1, name + ": " + value}
	}
	ls := bytes.LastIndexByte(data[:c.firstElt], '\n') + 1
	if ls > c.lbrace {
		// One element per line: a new line with the same indentation.
		return edit{ls, ls, string(data[ls:c.firstElt]) + name + ": " + value + ",\n"}
	}
	return edit{c.firstElt, c.firstElt, name + ": " + value + ", "}
}

// editConfig rewrites one tls.Config in place and returns the steps taken.
func editConfig(r *repo.Repo, s *site, kx policy.KX) (steps, notes []string, changed bool, err error) {
	gf, c := s.gf, s.cfg
	data := gf.data
	want, err := renderCurves(kx, gf.tlsName)
	if err != nil {
		return nil, nil, false, &stack.Blocked{Reason: err.Error() + ", so this profile cannot be written in Go."}
	}
	var edits []edit
	switch {
	case c.curves != nil && !c.curves.literal:
		return nil, nil, false, &stack.Unresolved{File: gf.rel, Line: c.curves.line, Expr: oneLine(c.curves.raw),
			Reason: "CurvePreferences is not a literal list in this file"}
	case c.curves != nil:
		if oneLine(c.curves.raw) != want {
			edits = append(edits, edit{c.curves.vstart, c.curves.vend, want})
			steps = append(steps, fmt.Sprintf("Set `CurvePreferences: %s` in `%s` (was `%s`).", want, gf.rel, oneLine(c.curves.raw)))
		}
	case c.hasLit:
		edits = append(edits, insertField(data, c, "CurvePreferences", want))
		steps = append(steps, fmt.Sprintf("Added `CurvePreferences: %s` to the tls.Config in `%s`; it relied on the library default, which accepts more classical groups than the %s profile.", want, gf.rel, kx.Profile))
	default:
		return nil, nil, false, &stack.Blocked{Reason: fmt.Sprintf("The tls.Config that %s line %d modifies is created elsewhere and sets no CurvePreferences here, so there is no single place to set the list.", gf.rel, c.line)}
	}
	// TLS 1.3 must be possible: a MaxVersion below it switches the hybrid off.
	if c.maxV != nil && c.maxV.literal && c.maxV.version != 0 && c.maxV.version < 0x0304 {
		st, en := wholeLine(data, c.maxV.start, c.maxV.end)
		edits = append(edits, edit{st, en, ""})
		steps = append(steps, fmt.Sprintf("Removed `MaxVersion: %s` from `%s`, because the hybrid exists only in TLS 1.3.", c.maxV.raw, gf.rel))
	} else if c.maxV != nil && !c.maxV.literal {
		notes = append(notes, fmt.Sprintf("MaxVersion in %s is set from `%s`, which Pledge could not evaluate. If it is below TLS 1.3 the hybrid cannot be negotiated.", gf.rel, c.maxV.raw))
	}
	if kx.TLS12 == "disable" {
		v13 := gf.tlsName + ".VersionTLS13"
		switch {
		case c.minV != nil && c.minV.raw != v13:
			edits = append(edits, edit{c.minV.vstart, c.minV.vend, v13})
			steps = append(steps, fmt.Sprintf("Set `MinVersion: %s` in `%s` (was `%s`), because the policy disables TLS 1.2.", v13, gf.rel, c.minV.raw))
		case c.minV == nil && c.hasLit && c.nElts > 0:
			edits = append(edits, insertField(data, c, "MinVersion", v13))
			steps = append(steps, fmt.Sprintf("Added `MinVersion: %s` in `%s`, because the policy disables TLS 1.2.", v13, gf.rel))
		case c.minV == nil && c.hasLit:
			// Shares the insertion point with CurvePreferences in an empty literal.
			for i := range edits {
				if edits[i].start == c.lbrace+1 && edits[i].end == c.lbrace+1 {
					edits[i].text += ", MinVersion: " + v13
				}
			}
			steps = append(steps, fmt.Sprintf("Added `MinVersion: %s` in `%s`, because the policy disables TLS 1.2.", v13, gf.rel))
		}
	}
	if len(edits) == 0 {
		return nil, notes, false, nil
	}
	out := applyEdits(data, edits)
	// Keep a gofmt-clean file gofmt-clean; leave any other file's layout alone.
	if clean, ferr := format.Source(data); ferr == nil && bytes.Equal(clean, data) {
		if formatted, ferr := format.Source(out); ferr == nil {
			out = formatted
		}
	}
	if _, ok := parseGo(gf.rel, out); !ok {
		return nil, nil, false, fmt.Errorf("go: edit to %s produced a file that does not parse", gf.rel)
	}
	if err := r.Write(gf.rel, out); err != nil {
		return nil, nil, false, err
	}
	return steps, notes, true, nil
}

func major(v string) (int, int) {
	var a, b int
	fmt.Sscanf(strings.TrimPrefix(v, "go"), "%d.%d", &a, &b)
	return a, b
}

// Fix implements stack.Fixer.
//
// Preconditions: the Go toolchain is 1.24 or newer (read live when
// possible). Prerequisite: otherwise move the golang image or the toolchain
// line. The edit: write the profile's groups into CurvePreferences, remove a
// MaxVersion below TLS 1.3, raise MinVersion only when the policy disables
// TLS 1.2, and remove tlsmlkem=0 where that is the finding. Observability:
// a note only; no logging code is injected into the program.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	t, s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	ch := &stack.Change{}
	files := map[string]bool{}

	// Prerequisite: a toolchain with ML-KEM.
	version, source := s.ep.LibraryVersion, s.ep.Attrs["go_version_source"]
	if fc.Live.LibraryVersion != "" {
		version, source = fc.Live.LibraryVersion, "the running container"
	}
	if ep.Attrs[AttrTestImage] != "" && s.ep.LibraryVersion != "" {
		// The test ran on an image named for the test, not the repository's
		// own, so the container says nothing about the toolchain the
		// repository builds with; its files do.
		version, source = s.ep.LibraryVersion, s.ep.Attrs["go_version_source"]
	}
	if supports, known := finding.LibrarySupportsHybrid("Go", version); known && !supports {
		next, ok := "", false
		if s.hasStage {
			next, ok = image.Upgrade(s.stage.Image)
		}
		switch {
		case ok:
			if err := r.Write(s.df.Path, s.df.SetImage(s.stage, next)); err != nil {
				return nil, err
			}
			files[s.df.Path] = true
			ch.Steps = append(ch.Steps, fmt.Sprintf("Moved the build image in `%s` from `%s` to `%s`, because Go %s has no X25519MLKEM768.", s.df.Path, s.stage.Image, next, version))
			ch.Notes = append(ch.Notes, fmt.Sprintf("The Go toolchain changes from %s to %s. Run the project's tests; newer toolchains change some defaults.", s.stage.Image, next))
		case s.mod != nil && s.mod.toolchain != "" && s.mod.tcEnd > s.mod.tcStart:
			out := applyEdits(s.mod.data, []edit{{s.mod.tcStart, s.mod.tcEnd, "go1.24.0"}})
			if err := r.Write(s.mod.rel, out); err != nil {
				return nil, err
			}
			files[s.mod.rel] = true
			ch.Steps = append(ch.Steps, fmt.Sprintf("Set `toolchain go1.24.0` in `%s` (was `go%s`), because Go %s has no X25519MLKEM768.", s.mod.rel, s.mod.toolchain, version))
		default:
			return nil, &stack.Blocked{Reason: fmt.Sprintf("The service is built with Go %s (read from %s), which has no X25519MLKEM768, and nothing in this repository that Pledge can change mechanically selects the Go version.", version, source),
				Tried: []string{"looked for a golang build image and a go.mod toolchain line"}}
		}
		version = "1.24"
	}
	for _, g := range kx.Hybrids {
		if a, b := major(version); g == probe.SecP384r1MLKEM1024 && version != "" && (a < 1 || (a == 1 && b < 26)) {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("The %s profile needs SecP384r1MLKEM1024, which crypto/tls supports from Go 1.26; this service is built with Go %s.", kx.Profile, version)}
		}
	}

	removeFlags := func(gs []godebugSetting) error {
		for _, want := range gs {
			// Offsets shift with every edit, so look each setting up afresh.
			for guard := 0; guard < 16; guard++ {
				var g *godebugSetting
				for _, cur := range scan(r).gds {
					if cur.file == want.file && cur.key == want.key && cur.disablesHybrid() {
						c := cur
						g = &c
					}
				}
				if g == nil {
					break
				}
				data, err := r.Read(g.file)
				if err != nil {
					return err
				}
				out, step, err := removeGodebug(data, *g)
				if err != nil {
					return err
				}
				if err := r.Write(g.file, out); err != nil {
					return err
				}
				files[g.file] = true
				ch.Steps = append(ch.Steps, step)
			}
		}
		return nil
	}

	target := s
	switch s.kind {
	case "godebug":
		if lr := fc.LastReport; s.ep.Direction == finding.Outbound && fc.Attempt > 1 && lr != nil && harness.IsClientReport(lr) {
			c1, _ := lr.Test("C1")
			c5, _ := lr.Test("C5")
			if c1.Pass && !c5.Pass {
				return nil, &stack.Blocked{
					Reason: fmt.Sprintf("Removing GODEBUG %s (%s:%d) brings the hybrid back: with it removed, Go's default client negotiated %s. But it then offers Go's own list, %s, not the %s profile's, %s. That list is set with CurvePreferences in each tls.Config the program dials with; this setting is tied to no single one, so Pledge does not write that code change automatically. Removing the flag alone is still a step towards the profile: it was set on purpose, usually as a workaround for a peer that mishandles large ClientHello messages.",
						s.gd, s.gd.file, s.gd.line, c1.Observed, c5.Observed, kx.Profile, c5.Expected),
					Tried: []string{"removed the GODEBUG setting and ran Go's default client against the client suite"},
				}
			}
		}
		if err := removeFlags([]godebugSetting{s.gd}); err != nil {
			return nil, err
		}
		ch.Notes = append(ch.Notes, fmt.Sprintf("`%s` was set in %s on purpose. Find out why before merging: it is usually a workaround for a middlebox or peer that mishandles large ClientHello messages, and that peer will now see the hybrid key share.", s.gd, s.gd.file))
		// The server this setting applies to must also match the profile.
		target = nil
		if s.ep.Direction == finding.Inbound {
			if srv := t.serverUnder(t.scope(s.gd.file, s.gd.where)); srv != nil && srv.kind == "config" {
				target = srv
			}
		}
	case "listeners":
		return nil, &stack.Blocked{Reason: fmt.Sprintf("%s serves TLS with crypto/tls defaults and no tls.Config. The defaults accept X25519 and P-256 clients, which the %s profile refuses; restricting them needs a tls.Config with CurvePreferences, a code change Pledge does not write automatically.", s.ep.File, kx.Profile),
			Tried: []string{"looked for a tls.Config literal attached to the listener"}}
	}
	if target != nil {
		// Re-scan: the prerequisite step may have rewritten files.
		if len(files) > 0 {
			t2 := scan(r)
			for _, o := range t2.sites {
				if o.ep.ID == target.ep.ID {
					target = o
				}
			}
		}
		steps, notes, _, err := editConfig(r, target, kx)
		if err != nil {
			return nil, err
		}
		if len(steps) > 0 {
			files[target.gf.rel] = true
		}
		ch.Steps = append(ch.Steps, steps...)
		ch.Notes = append(ch.Notes, notes...)
		t1, ran := fc.LastReport.Test("T1")
		if !ran {
			// An outbound config is judged by the client suite.
			t1, ran = fc.LastReport.Test("C1")
		}
		stillClassical := fc.Attempt > 1 && ran && !t1.Pass
		if s.kind == "config" && len(s.settings) > 0 {
			if stillClassical {
				// The explicit list did not bring the hybrid back: the flag wins
				// on this toolchain, so it has to go too.
				if err := removeFlags(append([]godebugSetting{}, s.settings...)); err != nil {
					return nil, err
				}
				ch.Notes = append(ch.Notes, "A GODEBUG setting that switches the hybrid off was removed as well, because the handshake test showed it overrides the list on this toolchain. Find out why it was added before merging.")
			} else {
				ch.Notes = append(ch.Notes, fmt.Sprintf("GODEBUG %s is still set (%s) and is reported as its own finding. Whether it overrides an explicit CurvePreferences list depends on the Go version; the handshake test decides.", s.settings[0], s.settings[0].file))
			}
		}
		if m := target.mod; m != nil && target.ep.Attrs["go_directive_implies"] != "" {
			if stillClassical && m.goEnd > m.goStart {
				// A go line below 1.24 selects the old GODEBUG defaults, tlsmlkem=0
				// among them, and the handshake test showed that wins.
				data, err := r.Read(m.rel)
				if err != nil {
					return nil, err
				}
				if string(data[m.goStart:m.goEnd]) != m.goVer {
					return nil, fmt.Errorf("go: go directive in %s moved", m.rel)
				}
				if err := r.Write(m.rel, applyEdits(data, []edit{{m.goStart, m.goEnd, "1.24.0"}})); err != nil {
					return nil, err
				}
				files[m.rel] = true
				ch.Steps = append(ch.Steps, fmt.Sprintf("Set `go 1.24.0` in `%s` (was `go %s`). A go line below 1.24 implies GODEBUG tlsmlkem=0, and the handshake test showed the hybrid stays off with it.", m.rel, m.goVer))
				ch.Notes = append(ch.Notes, fmt.Sprintf("The go line in %s moves from %s to 1.24.0. That also switches on the language changes and other GODEBUG defaults introduced in between (for example per-iteration loop variables from Go 1.22). Run the project's tests.", m.rel, m.goVer))
			} else if len(steps) > 0 {
				ch.Notes = append(ch.Notes, fmt.Sprintf("go.mod says `go %s`, which is only a minimum. `%s.X25519MLKEM768` needs a Go 1.24 or newer toolchain to compile.", m.goVer, target.gf.tlsName))
			}
		}
		if target.ep.Direction == finding.Outbound && len(steps) > 0 {
			ch.Notes = append(ch.Notes, stack.OutboundNote)
		} else if kx.LogGroup && len(steps) > 0 {
			ch.Notes = append(ch.Notes, "No logging code was added. To measure which clients still connect classically, record `tls.ConnectionState.CurveID` (Go 1.25 and newer), for example from `http.Request.TLS` in a handler.")
		}
	}

	if len(files) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	for f := range files {
		ch.Files = append(ch.Files, f)
	}
	sort.Strings(ch.Files)
	groups := make([]string, 0, 4)
	for _, g := range kx.Groups() {
		groups = append(groups, g.String())
	}
	ch.Summary = fmt.Sprintf("Sets Go crypto/tls key exchange to %s under the %s profile.", strings.Join(groups, ", "), kx.Profile)
	if s.kind == "godebug" {
		ch.Summary = fmt.Sprintf("Removes GODEBUG %s so Go negotiates the hybrid again.", s.gd)
	}
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	return ch, nil
}
