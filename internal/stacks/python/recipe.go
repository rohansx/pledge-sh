package python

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
const RecipeVersion = "python-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// RenderGroups implements stack.GroupSyntax. SSLContext.set_groups hands the
// string to OpenSSL; on Python 3.15 with OpenSSL 3.5.9 the harness showed the
// "/" tier syntax is accepted and that a ":" list lets a classical key share
// win silently.
func (Stack) RenderGroups(kx policy.KX) string { return stack.OpenSSLGroups(kx) }

// ParseGroups implements stack.GroupSyntax.
func (Stack) ParseGroups(raw string) ([]string, [][]string) { return stack.ParseOpenSSLGroups(raw) }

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
		sort.SliceStable(eds, func(i, j int) bool { return eds[i].start > eds[j].start })
		out := append([]byte{}, data...)
		last := len(out) + 1
		for _, ed := range eds {
			if ed.end > last || ed.start > ed.end || ed.end > len(data) {
				return nil, fmt.Errorf("python: overlapping edits in %s", file)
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

// lineBounds returns the byte range of the whole line holding off,
// including its newline.
func lineBounds(data []byte, off int) (start, end int) {
	start = strings.LastIndexByte(string(data[:off]), '\n') + 1
	end = len(data)
	if nl := strings.IndexByte(string(data[off:]), '\n'); nl >= 0 {
		end = off + nl + 1
	}
	return start, end
}

func indentAt(data []byte, off int) string {
	start, _ := lineBounds(data, off)
	line := string(data[start:off])
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

// needsNewPython decides whether the interpreter must change before
// set_groups can work, and describes what it found.
func (s *site) needsNewPython(fc stack.FixContext) (bool, string) {
	if raw := fc.Live.Raw; strings.Contains(raw, "set_groups=") {
		hasGroups := strings.Contains(raw, "set_groups=True")
		supports, known := finding.LibrarySupportsHybrid("OpenSSL", fc.Live.LibraryVersion)
		switch {
		case !hasGroups:
			return true, fmt.Sprintf("Python %s in the running container has no SSLContext.set_groups (it arrives in 3.15), so a hybrid group cannot be configured", fc.Live.StackVersion)
		case known && !supports:
			return true, fmt.Sprintf("Python in the running container links OpenSSL %s, which has no ML-KEM", fc.Live.LibraryVersion)
		}
		return false, ""
	}
	if _, major, minor, ok := pyVersion(s.ep.StackVersion); ok && (major < 3 || (major == 3 && minor < 15)) {
		return true, fmt.Sprintf("Python %s has no SSLContext.set_groups (it arrives in 3.15), so a hybrid group cannot be configured", s.ep.StackVersion)
	}
	if supports, known := finding.LibrarySupportsHybrid("OpenSSL", s.ep.LibraryVersion); known && !supports {
		return true, fmt.Sprintf("the base image links OpenSSL %s, which has no ML-KEM", s.ep.LibraryVersion)
	}
	return false, ""
}

// Fix implements stack.Fixer.
//
// Preconditions: Python 3.15 or newer (SSLContext.set_groups) linked against
// OpenSSL 3.5 or newer, read live when possible. Prerequisite: otherwise move
// the base image or the .python-version pin. The edit: replace
// set_ecdh_curve(...) with set_groups(...) carrying the profile's groups, one
// preference tier per hybrid, and lift any TLS 1.2 ceiling on the context.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	src := s.src
	ed := &editor{r: r, edits: map[string][]edit{}}
	ch := &stack.Change{}
	groups := stack.OpenSSLGroups(kx)

	if s.kind == kCommand {
		return s.fixCommand(r, kx, fc, ed, ch)
	}
	if s.ep.Templated {
		return nil, &stack.Unresolved{File: src.rel, Line: s.ep.Line, Expr: s.ep.GroupsRaw, Reason: "the group list is computed at run time"}
	}
	if s.kind == kContext && len(s.f.creations) != 1 {
		return nil, &stack.Unresolved{File: src.rel, Line: s.ep.Line, Expr: s.ep.Name, Reason: "the context is created on several branches"}
	}

	// Prerequisite: an interpreter with set_groups and a library with ML-KEM.
	if need, why := s.needsNewPython(fc); need {
		switch {
		case s.df != nil:
			st, _ := s.df.Final()
			next, ok := image.Upgrade(st.Image)
			if !ok {
				return nil, &stack.Blocked{Reason: why + ", and no verified upgrade is known for base image " + st.Image + ".",
					Tried: []string{"looked for a Python 3.15 tag of " + st.Image + " known to link OpenSSL 3.5"}}
			}
			ed.add(s.df.Path, st.Start, st.End, next, fmt.Sprintf("Moved the base image in `%s` from `%s` to `%s`: %s.", s.df.Path, st.Image, next, why))
			ch.Notes = append(ch.Notes, fmt.Sprintf("The base image changes from %s to %s, a new Python version. Run your test suite against it and rebuild compiled dependencies.", st.Image, next))
		case s.pyver != "":
			data, err := r.Read(s.pyver)
			if err != nil {
				return nil, err
			}
			old := strings.TrimSpace(string(data))
			start := strings.Index(string(data), old)
			ed.add(s.pyver, start, start+len(old), "3.15", fmt.Sprintf("Set `%s` to `3.15` (was `%s`): %s.", s.pyver, old, why))
			ch.Notes = append(ch.Notes, "The Python version changes to 3.15. Run your test suite against it and rebuild compiled dependencies.")
		default:
			return nil, &stack.Blocked{Reason: why + ", and nothing in this repository selects the Python version (no Dockerfile, no .python-version)."}
		}
	}

	t := src.toks
	recv := strings.Join(s.recv, ".")
	anchor := 0 // byte offset on the line new statements follow
	switch s.kind {
	case kGroups:
		lit := t[s.gc.open+1]
		anchor = t[s.gc.nameTok].start
		if t[s.gc.nameTok].text != "set_groups" {
			ed.add(src.rel, t[s.gc.nameTok].start, t[s.gc.nameTok].end, "set_groups",
				fmt.Sprintf("Replaced `%s.set_ecdh_curve(\"%s\")` with `%s.set_groups(\"%s\")` in `%s` line %d. set_ecdh_curve takes one classical curve; set_groups takes the whole list.", recv, lit.text, recv, groups, src.rel, s.ep.Line))
			ed.edits[src.rel] = append(ed.edits[src.rel], edit{lit.inner, lit.inner + len(lit.text), groups})
		} else if lit.text != groups {
			ed.add(src.rel, lit.inner, lit.inner+len(lit.text), groups, fmt.Sprintf("Set `%s.set_groups(\"%s\")` in `%s` line %d (was `%s`).", recv, groups, src.rel, s.ep.Line, lit.text))
		}
	case kContext:
		anchor = t[s.cr.endTok].start
		_, end := lineBounds(src.data, anchor)
		line := indentAt(src.data, t[s.cr.tok].start) + recv + `.set_groups("` + groups + `")` + "\n"
		ed.add(src.rel, end, end, line, fmt.Sprintf("Added `%s.set_groups(\"%s\")` after the context is created in `%s` line %d.", recv, groups, src.rel, s.cr.line))
	}

	// TLS versions: the hybrid exists only in TLS 1.3.
	for _, c := range s.f.creations {
		if _, capped := protoCeiling[c.proto]; !capped {
			continue
		}
		next := "PROTOCOL_TLS"
		if s.ep.Direction == finding.Inbound {
			next = "PROTOCOL_TLS_SERVER"
		}
		ed.add(src.rel, t[c.protoTok].start, t[c.protoTok].end, next, fmt.Sprintf("Replaced `%s` with `%s` in `%s` line %d, so TLS 1.3 can be negotiated.", c.proto, next, src.rel, c.line))
	}
	if k := s.f.maxTok; k >= 0 && tlsMember[t[k].text] != "" && t[k].text != "TLSv1_3" {
		ed.add(src.rel, t[k].start, t[k].end, "TLSv1_3", fmt.Sprintf("Set `%s.maximum_version` to `TLSv1_3` in `%s` line %d (was `%s`).", recv, src.rel, src.line[k], t[k].text))
	}
	for _, k := range s.f.noTLS13 {
		first := src.first[src.line[k]]
		// Only a statement that does nothing else can be dropped.
		if n := src.stmtEnd(first) - first; !(t[k-1].is(tPunct, "|=") || (t[k-1].is(tPunct, ".") && t[k-3].is(tPunct, "|="))) || k != first+n-1 {
			return nil, &stack.Unresolved{File: src.rel, Line: src.line[k], Expr: "OP_NO_TLSv1_3", Reason: "TLS 1.3 is switched off inside a larger expression"}
		}
		start, end := lineBounds(src.data, t[k].start)
		ed.add(src.rel, start, end, "", fmt.Sprintf("Removed `%s.options |= ssl.OP_NO_TLSv1_3` from `%s` line %d.", recv, src.rel, src.line[k]))
	}
	if kx.TLS12 == "disable" {
		if k := s.f.minTok; k >= 0 && tlsMember[t[k].text] != "" {
			if t[k].text != "TLSv1_3" {
				ed.add(src.rel, t[k].start, t[k].end, "TLSv1_3", fmt.Sprintf("Set `%s.minimum_version` to `TLSv1_3` in `%s` line %d (was `%s`).", recv, src.rel, src.line[k], t[k].text))
			}
		} else if importsSSL(src) {
			_, end := lineBounds(src.data, anchor)
			line := indentAt(src.data, anchor) + recv + ".minimum_version = ssl.TLSVersion.TLSv1_3\n"
			if s.kind == kContext {
				line = indentAt(src.data, t[s.cr.tok].start) + recv + ".minimum_version = ssl.TLSVersion.TLSv1_3\n"
			}
			ed.add(src.rel, end, end, line, fmt.Sprintf("Added `%s.minimum_version = ssl.TLSVersion.TLSv1_3` in `%s`.", recv, src.rel))
		} else {
			ch.Notes = append(ch.Notes, "The policy disables TLS 1.2, but this file does not import the ssl module by name, so no minimum_version line was added.")
		}
	}

	files, err := ed.flush()
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	after, err := findSite(r, ep.ID)
	if err != nil {
		return nil, fmt.Errorf("python: the edit to %s lost the endpoint: %w", src.rel, err)
	}
	if s.kind == kGroups && (after.ep.GroupsRaw != groups || after.ep.Attrs["call"] != "set_groups") {
		return nil, fmt.Errorf("python: after the edit %s reads %s(%q), want set_groups(%q)", src.rel, after.ep.Attrs["call"], after.ep.GroupsRaw, groups)
	}
	ch.Notes = append(ch.Notes, "SSLContext.set_groups exists from Python 3.15 and needs OpenSSL 3.5 for X25519MLKEM768. On an older interpreter this line raises AttributeError, so every environment that runs this code must be on 3.15.")
	if s.ep.Direction == finding.Outbound {
		ch.Notes = append(ch.Notes, stack.OutboundNote)
	} else if kx.LogGroup {
		ch.Notes = append(ch.Notes, "No logging was added. Python 3.15 reports the negotiated group as SSLSocket.group(); log it where connections are accepted to measure which clients still connect classically.")
	}
	ch.Files = files
	ch.Steps = ed.steps
	ch.Summary = fmt.Sprintf("Sets Python key exchange to %s under the %s profile.", groups, kx.Profile)
	ch.Affected = append(stack.AffectedClients(fc.Baseline, kx), stack.AffectedServersOpenSSL(fc.Baseline, kx)...)
	return ch, nil
}

func importsSSL(src *source) bool {
	t := src.toks
	for i := 0; i+1 < len(t); i++ {
		if t[i].is(tIdent, "import") && t[i+1].is(tIdent, "ssl") && (i+2 >= len(t) || !t[i+2].is(tIdent, "as")) {
			return true
		}
	}
	return false
}

// fixCommand removes an --ssl-version flag that pins one old TLS version.
// The server's command line has no option for key exchange groups, so when
// the harness still fails afterwards there is nothing left to edit.
func (s *site) fixCommand(r *repo.Repo, kx policy.KX, fc stack.FixContext, ed *editor, ch *stack.Change) (*stack.Change, error) {
	f, data, rel := s.cmd, s.src.data, s.src.rel
	noOption := f.server + " has no command-line option for key exchange groups; the list can only be set in code that builds the SSLContext, which this repository does not contain for this command."
	if !f.pinned {
		return nil, &stack.Blocked{Reason: "The server uses the default group list of the OpenSSL that Python links, which the " + string(kx.Profile) + " profile does not accept, and " + noOption}
	}
	if fc.Attempt > 1 && fc.LastReport != nil && !fc.LastReport.Pass {
		t1, _ := fc.LastReport.Test("T1")
		return nil, &stack.Blocked{
			Reason: fmt.Sprintf("With --ssl-version removed a modern client negotiates %s, but the server keeps OpenSSL's default group list, which the %s profile does not accept (failing tests: %s), and %s",
				t1.Observed, kx.Profile, strings.Join(fc.LastReport.Failed(), ", "), noOption),
			Tried: []string{"removed --ssl-version " + f.value + " from " + rel},
		}
	}
	start, end := f.start, f.end
	if end < len(data) && (data[end] == '"' || data[end] == '\'') {
		end++
	}
	if start > 0 && (data[start-1] == '"' || data[start-1] == '\'') {
		start--
	}
	for start > 0 && (data[start-1] == ' ' || data[start-1] == '\t') {
		start--
	}
	if start > 0 && data[start-1] == ',' {
		start--
	}
	ed.add(rel, start, end, "", fmt.Sprintf("Removed `--ssl-version %s` from the %s command in `%s` line %d, which allowed %s only.", f.value, f.server, rel, f.flagLine, f.version))
	files, err := ed.flush()
	if err != nil {
		return nil, err
	}
	ch.Files, ch.Steps = files, ed.steps
	ch.Summary = fmt.Sprintf("Lets %s negotiate TLS 1.3, which the hybrid key exchange needs.", f.server)
	ch.Notes = append(ch.Notes, f.server+" has no option for key exchange groups; after this change it uses the default list of the OpenSSL that Python links.")
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	return ch, nil
}
