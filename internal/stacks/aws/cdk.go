package aws

// CDK programs: a listener's sslPolicy written as a member of the CDK
// SslPolicy enum (elbv2.SslPolicy.RECOMMENDED_TLS in TypeScript, Python,
// Java and C#; SslPolicy_RECOMMENDED_TLS in Go). The member stands for one
// policy name (cdk_policies.go), and the edit replaces it with the member
// of the post-quantum policy. A listener that sets no sslPolicy is not
// read here: there is no safe place to add one in a program.

import (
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

func scanCDKFile(rel string, data []byte) []*site {
	src := string(data)
	low := strings.ToLower(src)
	if !strings.Contains(low, "elasticloadbalancingv2") || !strings.Contains(src, "SslPolicy") {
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
	return sites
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
