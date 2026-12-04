package java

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
const RecipeVersion = "java-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// RenderGroups implements stack.GroupSyntax: JSSE takes a comma-separated
// list in preference order and has no tier syntax.
func (Stack) RenderGroups(kx policy.KX) string {
	var names []string
	for _, g := range kx.Groups() {
		if n, ok := jsseNames[g.String()]; ok {
			names = append(names, n)
		} else {
			names = append(names, g.String())
		}
	}
	return strings.Join(names, ",")
}

// ParseGroups implements stack.GroupSyntax.
func (Stack) ParseGroups(raw string) ([]string, [][]string) { return parseGroups(raw) }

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
				return nil, fmt.Errorf("java: overlapping edits in %s", file)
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

// hasHybrid reports whether the JDK knows X25519MLKEM768. The running JVM is
// asked when there is one; otherwise only JDK 27+ (yes) and 24 or older (no)
// are certain.
func (s *site) hasHybrid(fc stack.FixContext) (has, known bool, source string) {
	switch {
	case strings.Contains(fc.Live.Raw, "hybrid=true"):
		return true, true, "the running JVM"
	case strings.Contains(fc.Live.Raw, "hybrid=false"):
		return false, true, "the running JVM (JDK " + fc.Live.StackVersion + ")"
	case s.major >= 27:
		return true, true, "the base image"
	case s.major > 0 && s.major <= 24:
		return false, true, fmt.Sprintf("the base image (JDK %d)", s.major)
	}
	return false, false, ""
}

// removeItem deletes one entry of a comma-separated list, with its comma.
func removeItem(data []byte, from, to int, item string) (start, end int, ok bool) {
	i := strings.Index(string(data[from:to]), item)
	if i < 0 {
		return 0, 0, false
	}
	start = from + i
	end = start + len(item)
	j := end
	for j < to && (data[j] == ' ' || data[j] == '\t') {
		j++
	}
	if j < to && data[j] == ',' {
		j++
		for j < to && (data[j] == ' ' || data[j] == '\t') {
			j++
		}
		return start, j, true
	}
	k := start
	for k > from && (data[k-1] == ' ' || data[k-1] == '\t') {
		k--
	}
	if k > from && data[k-1] == ',' {
		k--
	}
	return k, end, true
}

// Fix implements stack.Fixer.
//
// Preconditions: a JDK that knows X25519MLKEM768 (asked of the running JVM
// when possible). Prerequisite: otherwise move the base image to a verified
// JDK 27 tag. The edit: set jdk.tls.namedGroups to the profile's groups and
// make sure TLS 1.3 is among jdk.tls.server.protocols.
//
// JSSE has no preference tiers. When the profile keeps a classical group,
// the harness shows a classical key share winning without a retry; the
// second attempt reports that as a blocker instead of repeating the edit.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if s.ep.Templated {
		return nil, &stack.Unresolved{File: s.ep.File, Line: s.ep.Line, Expr: s.ep.GroupsRaw, Reason: "the group list comes from a variable"}
	}
	groups := Stack{}.RenderGroups(kx)
	if last := fc.LastReport; fc.Attempt > 1 && last != nil && !last.Pass {
		if t1, _ := last.Test("T1"); t1.Pass {
			t2, _ := last.Test("T2")
			reason := fmt.Sprintf("With jdk.tls.namedGroups=%s the JVM negotiates X25519MLKEM768 for clients that send a hybrid key share, but JSSE accepts a classical key share whenever the client sends one for a listed group and never asks for a retry toward the hybrid (observed %s); jdk.tls.namedGroups has no preference tiers.", groups, t2.Observed)
			if t6, _ := last.Test("T6"); !t6.Pass && t6.Observed == "refused" {
				reason += " TLS 1.2 clients were also refused where they connected before: JSSE needs the curve of the server certificate in the list."
			}
			reason += fmt.Sprintf(" The %s profile cannot be met by configuration on this JDK (failing tests: %s). A list without classical groups passes only under the strict profile with TLS 1.2 disabled.", kx.Profile, strings.Join(last.Failed(), ", "))
			return nil, &stack.Blocked{Reason: reason, Tried: []string{"set jdk.tls.namedGroups=" + groups}}
		}
	}
	ed := &editor{r: r, edits: map[string][]edit{}}
	ch := &stack.Change{}
	file := s.ep.File

	// Prerequisite: a JDK with the hybrid group. SSLParameters.setNamedGroups
	// silently drops names the JDK does not know, so it needs one as much as
	// the properties do.
	{
		if has, known, source := s.hasHybrid(fc); known && !has {
			what := "X25519MLKEM768 is not among the named groups of " + source
			if s.df == nil {
				return nil, &stack.Blocked{Reason: what + ", and nothing in this repository selects the JDK (no Dockerfile governs " + file + ")."}
			}
			st, _ := s.df.Final()
			next, ok := image.Upgrade(st.Image)
			if !ok {
				return nil, &stack.Blocked{Reason: what + ", and no verified JDK 27 tag is known for base image " + st.Image + ".",
					Tried: []string{"looked for a tag of " + st.Image + " verified to negotiate X25519MLKEM768"}}
			}
			ed.add(s.df.Path, st.Start, st.End, next, fmt.Sprintf("Moved the base image in `%s` from `%s` to `%s`, because %s.", s.df.Path, st.Image, next, what))
			ch.Notes = append(ch.Notes, fmt.Sprintf("The base image changes from %s to %s, a new JDK feature release. Run your test suite against it.", st.Image, next))
		}
	}

	switch {
	case s.kind == kParams:
		var quoted []string
		for _, g := range strings.Split(groups, ",") {
			quoted = append(quoted, `"`+g+`"`)
		}
		if next := strings.Join(quoted, ", "); string(s.data[s.valStart:s.valEnd]) != next {
			ed.add(file, s.valStart, s.valEnd, next, fmt.Sprintf("Set the list passed to `setNamedGroups` in `%s` line %d to `%s` (was `%s`).", file, s.ep.Line, groups, s.ep.GroupsRaw))
		}
	case s.kind == kSecurity && s.disabled != "":
		for _, item := range strings.Split(s.disabled, ",") {
			item = strings.TrimSpace(item)
			if item != "TLSv1.3" && !strings.Contains(strings.ToUpper(item), "MLKEM") {
				continue
			}
			if start, end, ok := removeItem(s.data, s.valStart, s.valEnd, item); ok {
				ed.add(file, start, end, "", fmt.Sprintf("Removed `%s` from `%s` in `%s` line %d.", item, propDisabled, file, s.ep.Line))
			}
		}
	case s.kind == kProtocol:
		// nothing to do to a group list that is not set
	case s.ep.GroupsRaw != groups:
		ed.add(file, s.valStart, s.valEnd, groups, fmt.Sprintf("Set `%s` to `%s` in `%s` line %d (was `%s`).", propGroups, groups, file, s.ep.Line, s.ep.GroupsRaw))
	}

	// TLS versions: the hybrid exists only in TLS 1.3.
	if p := s.proto; p != nil && !p.templated {
		want := p.value
		if !s.ep.TLS13 {
			want = strings.TrimRight(strings.TrimSpace(want), ",") + ",TLSv1.3"
		}
		if kx.TLS12 == "disable" {
			want = "TLSv1.3"
		}
		if want != p.value {
			ed.add(file, p.start, p.end, want, fmt.Sprintf("Set `%s` to `%s` in `%s` (was `%s`).", propServer, want, file, p.value))
		}
	}

	// An outbound endpoint: jdk.tls.client.protocols bounds what it offers.
	if p := s.cproto; p != nil && !p.templated && s.ep.Direction == finding.Outbound {
		want := p.value
		if !s.ep.TLS13 {
			want = strings.TrimRight(strings.TrimSpace(want), ",") + ",TLSv1.3"
		}
		if kx.TLS12 == "disable" {
			want = "TLSv1.3"
		}
		if want != p.value {
			ed.add(file, p.start, p.end, want, fmt.Sprintf("Set `%s` to `%s` in `%s` (was `%s`).", propClient, want, file, p.value))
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
		return nil, fmt.Errorf("java: the edit to %s lost the endpoint: %w", file, err)
	}
	if s.ep.GroupsSet && after.ep.GroupsRaw != groups {
		return nil, fmt.Errorf("java: after the edit %s reads %q, want %q", file, after.ep.GroupsRaw, groups)
	}
	outbound := s.ep.Direction == finding.Outbound
	switch {
	case s.kind != kParams && outbound:
		ch.Notes = append(ch.Notes, "jdk.tls.namedGroups applies to every TLS connection of the JVM, inbound ones included: if this JVM also serves TLS, its clients must offer one of the listed groups.")
	case s.kind != kParams:
		ch.Notes = append(ch.Notes, "jdk.tls.namedGroups applies to every TLS connection of the JVM, outbound ones included: every server this application calls must accept one of the listed groups.")
	}
	if outbound {
		ch.Notes = append(ch.Notes, stack.OutboundNote)
	}
	if kx.LogGroup && !outbound {
		ch.Notes = append(ch.Notes, "No logging was added. JSSE reports the negotiated group only in -Djavax.net.debug output; measure which clients still connect classically at the proxy or load balancer in front of this service.")
	}
	ch.Files = files
	ch.Steps = ed.steps
	ch.Summary = fmt.Sprintf("Sets the JVM's key exchange groups to %s under the %s profile.", groups, kx.Profile)
	ch.Affected = stack.AffectedClients(fc.Baseline, kx)
	return ch, nil
}
