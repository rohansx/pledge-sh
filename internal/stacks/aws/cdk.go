package aws

// CDK programs: a listener's sslPolicy written as a member of the CDK
// SslPolicy enum (elbv2.SslPolicy.RECOMMENDED_TLS in TypeScript, Python,
// Java and C#; SslPolicy_RECOMMENDED_TLS in Go). The member stands for one
// policy name (cdk_policies.go), and the edit replaces it with the member
// of the post-quantum policy. A listener that sets no sslPolicy is not
// read here: there is no safe place to add one in a program.

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
)

var (
	cdkMemberRE   = regexp.MustCompile(`\bSslPolicy(?:\.|_)([A-Z][A-Z0-9_]*)\b`)
	cdkConstRE    = regexp.MustCompile(`^\s*(?:export\s+)?(?:(?:const|let|var|final|static|public|private|readonly)\s+)*(?:[\w.<>]+\s+)?([A-Za-z_]\w*)\s*(?::\s*[\w.]+\s*)?=\s*[\w.]*$`)
	cdkListenerRE = regexp.MustCompile(`(?:addListener|add_listener|AddListener|Listener)\s*\(\s*(?:this|self|stack|scope|jsii\.String\()?[\s,]*(?:jsii\.String\()?\s*["']([^"']+)["']`)
)

// cdkMembers is the reverse of cdkPolicies.
var cdkMembers = func() map[string]string {
	out := map[string]string{}
	for m, p := range cdkPolicies {
		out[p] = m
	}
	return out
}()

func isCDKSource(rel string) bool {
	if strings.Contains("/"+rel, "/cdk.out/") || strings.Contains("/"+rel, "/node_modules/") || strings.HasSuffix(rel, ".d.ts") {
		return false
	}
	switch path.Ext(rel) {
	case ".ts", ".js", ".mjs", ".py", ".java", ".cs", ".go":
		return true
	}
	return false
}

func scanCDKFile(read func(string) ([]byte, error), files []string, rel string, data []byte) []*site {
	src := string(data)
	low := strings.ToLower(src)
	if !strings.Contains(low, "elasticloadbalancingv2") || !strings.Contains(low, "listener") {
		return nil
	}
	var sites []*site
	for n, m := range cdkMemberRE.FindAllStringSubmatchIndex(src, -1) {
		member := src[m[2]:m[3]]
		pol, ok := cdkPolicies[member]
		if !ok {
			continue
		}
		line := 1 + strings.Count(src[:m[2]], "\n")
		name := fmt.Sprintf("SslPolicy at line %d", line)
		// The listener's id: the nearest addListener / Listener call before
		// the member, within a few lines.
		from := m[0] - 600
		if from < 0 {
			from = 0
		}
		lineStart := strings.LastIndexByte(src[:m[0]], '\n') + 1
		if c := cdkConstRE.FindStringSubmatch(src[lineStart:m[0]]); c != nil && !strings.EqualFold(strings.ReplaceAll(c[1], "_", ""), "sslpolicy") {
			// TLS_POLICY = elbv2.SslPolicy.X: a constant other listeners read.
			name = "constant " + c[1]
		} else if ls := cdkListenerRE.FindAllStringSubmatch(src[from:m[0]], -1); len(ls) > 0 {
			name = ls[len(ls)-1][1]
		}
		s := &site{rel: rel}
		s.ep = finding.Endpoint{ID: finding.MakeID("aws-lb", rel, fmt.Sprintf("cdk/%d", n)), Name: name, File: rel, Line: line,
			Attrs: map[string]string{"format": "cdk", "cdk_member": member}}
		s.lits = []lit{{file: rel, start: m[2], end: m[3], line: line, value: pol, member: member}}
		sites = append(sites, s)
	}
	return append(sites, scanCDKUnset(read, files, rel, src)...)
}

// cdkPQSince is the first aws-cdk-lib release whose SslPolicy enum has the
// post-quantum members: absent from 2.244.0's enums.d.ts on npm, present
// in 2.245.0's (checked 6 December 2026; aws/aws-cdk commit f18a4e2c,
// "add post-quantum cryptography SSL policies", 19 March 2026).
const cdkPQSince = "2.245.0"

// cdkPin is the aws-cdk-lib requirement that governs a program.
type cdkPin struct {
	file, version string
	exact         bool // the release cannot move above version without editing file
}

var cdkPinREs = []struct {
	name string
	re   *regexp.Regexp
}{
	{"package.json", regexp.MustCompile(`"aws-cdk-lib"\s*:\s*"([^"]+)"`)},
	{"requirements", regexp.MustCompile(`(?m)^\s*aws[-_]cdk[-_]lib\s*((?:==|>=|~=|===)\s*[0-9][^\s;#,]*)`)},
	{"pyproject.toml", regexp.MustCompile(`aws[-_]cdk[-_]lib\s*(?:=\s*)?["']?\s*([\^~>=<!]*\s*[0-9][0-9.]*)`)},
	{"go.mod", regexp.MustCompile(`github\.com/aws/aws-cdk-go/awscdk/v2\s+v([0-9][0-9.]*)`)},
	{"pom.xml", regexp.MustCompile(`(?s)<artifactId>aws-cdk-lib</artifactId>\s*<version>([^<]+)</version>`)},
	{"build.gradle", regexp.MustCompile(`software\.amazon\.awscdk:aws-cdk-lib:([^"'\s]+)`)},
	{".csproj", regexp.MustCompile(`Include="Amazon\.CDK\.Lib"\s+Version="([^"]+)"`)},
}

// findCDKPin looks for the nearest manifest, from the program's directory
// up to the repository root, that names aws-cdk-lib.
func findCDKPin(read func(string) ([]byte, error), files []string, rel string) (cdkPin, bool) {
	byDir := map[string][]string{}
	for _, f := range files {
		byDir[path.Dir(f)] = append(byDir[path.Dir(f)], f)
	}
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		for _, f := range byDir[dir] {
			b := path.Base(f)
			for _, p := range cdkPinREs {
				if !(b == p.name || p.name == "requirements" && strings.HasPrefix(b, "requirements") && strings.HasSuffix(b, ".txt") ||
					p.name == ".csproj" && strings.HasSuffix(b, ".csproj") || p.name == "build.gradle" && strings.HasPrefix(b, "build.gradle")) {
					continue
				}
				data, err := read(f)
				if err != nil {
					continue
				}
				m := p.re.FindStringSubmatch(string(data))
				if m == nil {
					continue
				}
				spec := strings.TrimSpace(m[1])
				v := strings.TrimLeft(spec, "^~>=<!v ")
				exact := !strings.HasPrefix(spec, "^") && !strings.HasPrefix(spec, ">")
				if p.name == "go.mod" {
					exact = true // the minimum Go selects unless the requirement is raised
				}
				return cdkPin{file: f, version: v, exact: exact}, true
			}
		}
		if dir == "." || dir == "/" || dir == "" {
			return cdkPin{}, false
		}
	}
}

// versionLess compares dotted release numbers.
func versionLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y int
		if i < len(as) {
			fmt.Sscanf(as[i], "%d", &x)
		}
		if i < len(bs) {
			fmt.Sscanf(bs[i], "%d", &y)
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// cdkPQFlag is the aws-cdk feature flag that gives HTTPS and TLS listeners
// with no sslPolicy the post-quantum policy cdkFlagPolicy (aws-cdk-lib
// 2.245.0 and later; cx-api features.ts, ELB_USE_POST_QUANTUM_TLS_POLICY).
const (
	cdkPQFlag     = "@aws-cdk/aws-elasticloadbalancingv2:usePostQuantumTlsPolicy"
	cdkFlagPolicy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
)

var (
	cdkListenerCallRE = regexp.MustCompile(`(?:\.addListener|\.add_listener|\.AddListener|new\s+[\w.]*(?:Application|Network)Listener)\s*\(`)
	cdkTLSArgRE       = regexp.MustCompile(`(?i)\bcertificates\b|ApplicationProtocol[._]HTTPS|\bProtocol[._]TLS\b|protocol\s*[:=]\s*["'](https|tls)["']`)
	cdkFirstStringRE  = regexp.MustCompile(`["']([^"'\n]+)["']`)
	cdkFlagRE         = regexp.MustCompile(`"` + regexp.QuoteMeta(cdkPQFlag) + `"\s*:\s*(true|false|"true"|"false")`)
	cdkContextRE      = regexp.MustCompile(`"context"\s*:\s*\{`)
)

// callArgs returns the text between the parenthesis at open and its match,
// skipping strings.
func callArgs(src string, open int) string {
	depth := 0
	for i := open; i < len(src); i++ {
		switch c := src[i]; c {
		case '"', '\'', '`':
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			if depth--; depth == 0 {
				return src[open+1 : i]
			}
		}
	}
	return src[open+1:]
}

// ownArgs keeps the listener's own arguments: the top level, and the
// props object passed at the top level ({ port, certificates } in
// TypeScript). Anything nested deeper, such as a redirect action's
// protocol: 'HTTPS', is dropped.
func ownArgs(args string) string {
	var b strings.Builder
	var stack []byte
	for i := 0; i < len(args); i++ {
		c := args[i]
		keep := len(stack) == 0 || len(stack) == 1 && stack[0] == '{'
		switch c {
		case '"', '\'', '`':
			j := i + 1
			for ; j < len(args) && args[j] != c; j++ {
				if args[j] == '\\' {
					j++
				}
			}
			if j >= len(args) {
				j = len(args) - 1
			}
			if keep {
				b.WriteString(args[i : j+1])
			}
			i = j
			continue
		case '(', '[', '{':
			if keep {
				b.WriteByte(c)
			}
			stack = append(stack, c)
			continue
		case ')', ']', '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if len(stack) == 0 || len(stack) == 1 && stack[0] == '{' {
				b.WriteByte(c)
			}
			continue
		}
		if keep {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// cdkApp finds the cdk.json that governs a program: the nearest one in
// its directory or above.
func cdkApp(files []string, rel string) string {
	have := map[string]bool{}
	for _, f := range files {
		if path.Base(f) == "cdk.json" {
			have[f] = true
		}
	}
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		if p := path.Join(dir, "cdk.json"); have[p] {
			return p
		}
		if dir == "." || dir == "/" || dir == "" {
			return ""
		}
	}
}

// scanCDKUnset lists listener calls that serve HTTPS or TLS and name no
// sslPolicy. When the app's cdk.json turns the post-quantum flag on, the
// listener is recorded with the policy CDK then sets.
func scanCDKUnset(read func(string) ([]byte, error), files []string, rel, src string) []*site {
	var sites []*site
	app := ""
	appData := ""
	for n, m := range cdkListenerCallRE.FindAllStringIndex(src, -1) {
		args := callArgs(src, m[1]-1)
		if strings.Contains(args, "sslPolicy") || strings.Contains(args, "ssl_policy") || strings.Contains(args, "SslPolicy") || !cdkTLSArgRE.MatchString(ownArgs(args)) {
			continue
		}
		if app == "" {
			if app = cdkApp(files, rel); app != "" {
				if b, err := read(app); err == nil {
					appData = string(b)
				}
			}
		}
		line := 1 + strings.Count(src[:m[0]], "\n")
		name := fmt.Sprintf("listener at line %d", line)
		if s := cdkFirstStringRE.FindStringSubmatch(args); s != nil {
			name = s[1]
		}
		s := &site{rel: rel, cdk: true, cdkApp: app}
		s.ep = finding.Endpoint{ID: finding.MakeID("aws-lb", rel, fmt.Sprintf("cdk-unset/%d", n)), Name: name, File: rel, Line: line,
			Attrs: map[string]string{"format": "cdk"}}
		if f := cdkFlagRE.FindStringSubmatchIndex(appData); f != nil && strings.Trim(appData[f[2]:f[3]], `"`) == "true" {
			fl := 1 + strings.Count(appData[:f[0]], "\n")
			s.lits = []lit{{file: app, start: f[2], end: f[3], line: fl, value: cdkFlagPolicy, via: "the CDK feature flag " + cdkPQFlag}}
		} else {
			s.unset = true
		}
		sites = append(sites, s)
	}
	return sites
}

// enableCDKFlag turns the post-quantum flag on in a cdk.json, keeping the
// file's layout: an existing false becomes true; otherwise the key is added
// first in "context", which is created when missing.
func enableCDKFlag(data []byte) ([]byte, error) {
	src := string(data)
	var out string
	if f := cdkFlagRE.FindStringSubmatchIndex(src); f != nil {
		out = src[:f[2]] + "true" + src[f[3]:]
	} else if c := cdkContextRE.FindStringIndex(src); c != nil {
		rest := src[c[1]:]
		indent := "    "
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			next := rest[nl+1:]
			if t := strings.TrimLeft(next, " \t"); !strings.HasPrefix(t, "}") {
				indent = next[:len(next)-len(t)]
			}
		}
		sep := ","
		if strings.HasPrefix(strings.TrimSpace(rest), "}") {
			sep = ""
		}
		out = src[:c[1]] + "\n" + indent + `"` + cdkPQFlag + `": true` + sep + rest
		if sep == "" {
			out = src[:c[1]] + "\n" + indent + `"` + cdkPQFlag + `": true` + "\n" + strings.TrimLeft(rest, " \t\n")
		}
	} else if i := strings.IndexByte(src, '{'); i >= 0 {
		out = src[:i+1] + "\n  \"context\": {\n    \"" + cdkPQFlag + "\": true\n  }," + src[i+1:]
	} else {
		return nil, fmt.Errorf("cdk.json has no JSON object")
	}
	var v any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		return nil, err
	}
	return []byte(out), nil
}
