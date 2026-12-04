package node

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "node-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// RenderGroups implements stack.GroupSyntax. ecdhCurve is handed to OpenSSL
// as a group list; the harness showed Node.js 22.23 and 24.23 (OpenSSL 3.5.9)
// accept the "/" tier syntax, and that a ":" list lets a classical key share
// win silently.
func (Stack) RenderGroups(kx policy.KX) string { return stack.OpenSSLGroups(kx) }

// ParseGroups implements stack.GroupSyntax.
func (Stack) ParseGroups(raw string) ([]string, [][]string) { return stack.ParseOpenSSLGroups(raw) }

// edit replaces one byte range.
type edit struct {
	start, end int
	text       string
}

// editor collects exact byte-range edits per file and applies them together.
type editor struct {
	r     *repo.Repo
	edits map[string][]edit
	steps []string
}

func (e *editor) add(file string, start, end int, text, step string) {
	e.edits[file] = append(e.edits[file], edit{start, end, text})
	e.steps = append(e.steps, step)
}

func (e *editor) flush() ([]string, error) {
	var files []string
	for file, eds := range e.edits {
		data, err := e.r.Read(file)
		if err != nil {
			return nil, err
		}
		sort.Slice(eds, func(i, j int) bool { return eds[i].start > eds[j].start })
		out := append([]byte{}, data...)
		last := len(out) + 1
		for _, ed := range eds {
			if ed.end > last || ed.start > ed.end || ed.end > len(data) {
				return nil, fmt.Errorf("node: overlapping edits in %s", file)
			}
			out = append(out[:ed.start], append([]byte(ed.text), out[ed.end:]...)...)
			last = ed.start
		}
		if string(out) == string(data) {
			continue
		}
		if err := e.r.Write(file, out); err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	sort.Strings(files)
	return files, nil
}

// quoteOf returns the quote character the object's own strings use.
func quoteOf(data []byte, o *object) string {
	for _, p := range o.props {
		if p.kind == vString && p.via == "" && p.strStart > 0 {
			if q := data[p.strStart-1]; q == '"' || q == '\'' {
				return string(q)
			}
		}
	}
	return "'"
}

// insertion returns where and how to add a property at the top of an object
// literal, matching its layout.
func insertion(data []byte, o *object, text string) (pos int, out string) {
	pos = o.open + 1
	rest := string(data[pos:o.close])
	if strings.TrimSpace(rest) == "" {
		return pos, " " + text + " "
	}
	if nl := strings.Index(rest, "\n"); nl >= 0 && strings.TrimSpace(rest[:nl]) == "" {
		body := rest[nl+1:]
		indent := body[:len(body)-len(strings.TrimLeft(body, " \t"))]
		return pos + nl + 1, indent + text + ",\n"
	}
	return pos, " " + text + ","
}

// Fix implements stack.Fixer.
//
// Preconditions: the OpenSSL bundled with Node.js is 3.5 or newer (read live
// from the baseline container when available). Prerequisite: otherwise move
// the base image, or the .nvmrc pin, to Node.js 24. The edit: set ecdhCurve to
// the profile's groups with one preference tier per hybrid, and lift any
// TLS 1.2 ceiling (maxVersion, secureProtocol, --tls-max-v1.2).
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	src, obj := s.src, s.sk.obj
	if obj == nil {
		return nil, &stack.Unresolved{File: src.rel, Line: s.ep.Line, Expr: s.sk.unresolved,
			Reason: "the TLS options passed to " + s.sk.callee + " are built somewhere else"}
	}
	if s.ep.Templated {
		return nil, &stack.Unresolved{File: src.rel, Line: s.ep.Line, Expr: s.ep.GroupsRaw, Reason: "ecdhCurve is computed at run time"}
	}
	ed := &editor{r: r, edits: map[string][]edit{}}
	ch := &stack.Change{}
	groups := stack.OpenSSLGroups(kx)

	// Prerequisite: a Node.js whose bundled OpenSSL has ML-KEM.
	libVersion, libSource := s.ep.LibraryVersion, "the Node.js version this repository selects"
	if fc.Live.LibraryVersion != "" {
		libVersion, libSource = fc.Live.LibraryVersion, "the running container"
	}
	if supports, known := finding.LibrarySupportsHybrid("OpenSSL", libVersion); known && !supports {
		what := fmt.Sprintf("Node.js %s bundles OpenSSL %s (read from %s), which has no ML-KEM", strings.TrimSpace(s.ep.StackVersion), libVersion, libSource)
		switch {
		case s.df != nil:
			st, _ := s.df.Final()
			next, ok := image.Upgrade(st.Image)
			if !ok {
				return nil, &stack.Blocked{Reason: what + ", and no mechanical upgrade is known for base image " + st.Image + ".",
					Tried: []string{"looked for a Node.js 24 tag of " + st.Image}}
			}
			ed.add(s.df.Path, st.Start, st.End, next, fmt.Sprintf("Moved the base image in `%s` from `%s` to `%s`, because the OpenSSL %s bundled with that Node.js has no ML-KEM.", s.df.Path, st.Image, next, libVersion))
			ch.Notes = append(ch.Notes, fmt.Sprintf("The base image changes from %s to %s, a new Node.js major version. Run your test suite against it and review native modules.", st.Image, next))
		case s.nvmrc != "":
			data, err := r.Read(s.nvmrc)
			if err != nil {
				return nil, err
			}
			old := strings.TrimSpace(string(data))
			start := strings.Index(string(data), old)
			next := "24"
			if strings.HasPrefix(old, "v") {
				next = "v24"
			}
			ed.add(s.nvmrc, start, start+len(old), next, fmt.Sprintf("Set `%s` to `%s` (was `%s`), because the OpenSSL %s bundled with that Node.js has no ML-KEM.", s.nvmrc, next, old, libVersion))
			ch.Notes = append(ch.Notes, "The Node.js version changes to 24, a new major version. Run your test suite against it and review native modules.")
		default:
			return nil, &stack.Blocked{Reason: what + ", and nothing in this repository selects the Node.js version (no Dockerfile, no .nvmrc)."}
		}
	}

	q := quoteOf(src.data, obj)
	lit := func(v string) string { return q + v + q }

	// The edit: the group list.
	if curve, ok := obj.get("ecdhCurve"); ok {
		if curve.text != groups {
			where := ""
			if curve.via != "" {
				where = fmt.Sprintf(", through the constant `%s`", curve.via)
			}
			ed.add(src.rel, curve.strStart, curve.strEnd, groups, fmt.Sprintf("Set `ecdhCurve` to `%s` in `%s` line %d%s (was `%s`).", groups, src.rel, src.line(curve.strStart), where, curve.text))
		}
	} else {
		pos, text := insertion(src.data, obj, "ecdhCurve: "+lit(groups))
		ed.add(src.rel, pos, pos, text, fmt.Sprintf("Added `ecdhCurve: %s` to the options of `%s` in `%s` line %d.", lit(groups), s.sk.callee, src.rel, src.line(s.sk.pos)))
	}

	// TLS versions: the hybrid exists only in TLS 1.3.
	floor := "TLSv1.2"
	if kx.TLS12 == "disable" {
		floor = "TLSv1.3"
	}
	minP, hasMin := obj.get("minVersion")
	if p, ok := obj.get("secureProtocol"); ok && p.kind == vString && secureProtocols[p.text] != "" {
		if hasMin {
			ed.add(src.rel, p.strStart, p.strEnd, "TLS_method", fmt.Sprintf("Set `secureProtocol` to `TLS_method` in `%s` (was `%s`, which allows that one version only).", src.rel, p.text))
		} else {
			ed.add(src.rel, p.keyStart, p.valEnd, "minVersion: "+lit(floor), fmt.Sprintf("Replaced `secureProtocol: %s` with `minVersion: %s` in `%s`, so TLS 1.3 can be negotiated.", lit(p.text), lit(floor), src.rel))
			hasMin, minP = true, prop{kind: vString, text: floor}
		}
	}
	if p, ok := obj.get("maxVersion"); ok && p.kind == vString && tlsRank[p.text] < 3 {
		ed.add(src.rel, p.strStart, p.strEnd, "TLSv1.3", fmt.Sprintf("Set `maxVersion` to `TLSv1.3` in `%s` (was `%s`).", src.rel, p.text))
	}
	if kx.TLS12 == "disable" {
		switch {
		case hasMin && minP.kind == vString && minP.text != "TLSv1.3" && minP.strEnd > 0:
			ed.add(src.rel, minP.strStart, minP.strEnd, "TLSv1.3", fmt.Sprintf("Set `minVersion` to `TLSv1.3` in `%s` (was `%s`).", src.rel, minP.text))
		case !hasMin:
			pos, text := insertion(src.data, obj, "minVersion: "+lit("TLSv1.3"))
			ed.add(src.rel, pos, pos, text, fmt.Sprintf("Added `minVersion: %s` to the options of `%s` in `%s`.", lit("TLSv1.3"), s.sk.callee, src.rel))
		}
	}
	// Command-line ceilings apply only where the options name no maxVersion.
	if s.ep.Attrs["maxVersion"] == "" {
		for _, f := range s.flags {
			if !strings.HasPrefix(f.text, "--tls-max-v1.") || f.text == "--tls-max-v1.3" {
				continue
			}
			data, err := r.Read(f.file)
			if err != nil {
				return nil, err
			}
			start, end := f.start, f.end
			switch {
			case start > 0 && end < len(data) && data[start-1] == '"' && data[end] == '"' && image.IsDockerfile(f.file):
				// one element of an exec-form array
				start, end = start-1, end+1
				for end < len(data) && (data[end] == ',' || data[end] == ' ') {
					end++
				}
			case start > 0 && data[start-1] == ' ':
				start--
			case end < len(data) && data[end] == ' ':
				end++
			}
			ed.add(f.file, start, end, "", fmt.Sprintf("Removed `%s` from `%s` line %d, which capped every connection at TLS 1.2.", f.text, f.file, f.line))
		}
	}

	files, err := ed.flush()
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	// Re-parse: the endpoint must still exist and carry the new list.
	after, err := findSite(r, ep.ID)
	if err != nil {
		return nil, fmt.Errorf("node: the edit to %s lost the endpoint: %w", src.rel, err)
	}
	if got := after.ep.GroupsRaw; got != groups {
		return nil, fmt.Errorf("node: after the edit %s reads ecdhCurve %q, want %q", src.rel, got, groups)
	}
	if s.sk.dir == finding.Outbound {
		ch.Notes = append(ch.Notes, stack.OutboundNote)
	} else if kx.LogGroup {
		ch.Notes = append(ch.Notes, "Node.js has no API that tells a server which group a connection negotiated, so no logging was added. To measure which clients still connect classically, log the group at the proxy or load balancer in front of this service.")
	}
	ch.Files = files
	ch.Steps = ed.steps
	ch.Summary = fmt.Sprintf("Sets Node.js key exchange to %s under the %s profile.", groups, kx.Profile)
	ch.Affected = append(stack.AffectedClients(fc.Baseline, kx), stack.AffectedServersOpenSSL(fc.Baseline, kx)...)
	return ch, nil
}
