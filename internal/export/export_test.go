package export

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
)

var fs = []finding.Finding{
	{Code: finding.PinnedClassical, Status: finding.StatusFixable, Message: "No hybrid.", Fix: "Add one.",
		Endpoint: finding.Endpoint{ID: "ep_1", Layer: "tls", Stack: "nginx", TLSLibrary: "OpenSSL", LibraryVersion: "3.5.5",
			File: "nginx.conf", Line: 12, GroupsSet: true, Groups: []string{"X25519", "P-256"}, TLS13: true, MinTLS: "TLS1.2"}},
	{Code: finding.Ready, Status: finding.StatusReady,
		Endpoint: finding.Endpoint{ID: "ep_2", Layer: "tls", Stack: "go", File: "main.go", Line: 3, Groups: []string{"X25519MLKEM768", "X25519"}, TLS13: true}},
	{Code: finding.SSHKexClassical, Status: finding.StatusFixable, Message: "Classical kex.",
		Endpoint: finding.Endpoint{ID: "ep_3", Layer: "ssh", Stack: "openssh", File: "sshd_config", Line: 9, Groups: []string{"curve25519-sha256"}}},
}

func TestCycloneDXRoundTrip(t *testing.T) {
	data, err := CycloneDX(fs, "acme/payments", time.Unix(1e9, 0))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	json.Unmarshal(data, &doc)
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.6" {
		t.Fatalf("%v %v", doc["bomFormat"], doc["specVersion"])
	}
	s := string(data)
	for _, want := range []string{`"cryptographic-asset"`, `"assetType": "protocol"`, `"type": "tls"`, `"type": "ssh"`,
		`"nistQuantumSecurityLevel": 0`, `"nistQuantumSecurityLevel": 3`, `"X25519MLKEM768"`, `"location": "nginx.conf"`, `"line": 12`} {
		if !strings.Contains(s, want) {
			t.Errorf("lacks %s", want)
		}
	}
	eps, err := ImportCycloneDX(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 3 || eps[0].File != "nginx.conf" || eps[0].Line != 12 || eps[0].Stack != "nginx" ||
		strings.Join(eps[0].Groups, ",") != "X25519,P-256" || eps[2].Layer != "ssh" {
		t.Fatalf("%+v", eps)
	}
}

// A CBOM written by another scanner (IBM CBOMkit shape) imports as endpoints.
func TestImportForeignCBOM(t *testing.T) {
	const foreign = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
	 {"type":"library","name":"openssl"},
	 {"type":"cryptographic-asset","name":"TLSv1.2","bom-ref":"a",
	  "cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.2",
	    "cipherSuites":[{"name":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}]}},
	  "evidence":{"occurrences":[{"location":"src/server.py","line":40}]}},
	 {"type":"cryptographic-asset","name":"RSA-2048","bom-ref":"b",
	  "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","parameterSetIdentifier":"2048"}},
	  "evidence":{"occurrences":[{"location":"src/jwt.py","line":7},{"location":"src/ca.py","line":9}]}},
	 {"type":"cryptographic-asset","name":"AES-128-GCM","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"ae"}},
	  "evidence":{"occurrences":[{"location":"src/x.py","line":1}]}}]}`
	eps, err := ImportCycloneDX([]byte(foreign))
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 3 {
		t.Fatalf("want protocol + two signature occurrences, got %+v", eps)
	}
	if eps[0].Layer != "tls" || eps[0].File != "src/server.py" || eps[0].TLS13 || eps[1].Layer != "auth" || eps[1].Attrs["algorithm"] != "RSA-2048" {
		t.Fatalf("%+v", eps)
	}
	if _, err := ImportCycloneDX([]byte(`{"bomFormat":"SPDX"}`)); err == nil {
		t.Fatal("non-CycloneDX accepted")
	}
}

func TestSARIF(t *testing.T) {
	data, err := SARIF(fs)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct{ Rules []struct{ ID string } }
			}
			Results []struct {
				RuleID    string
				Level     string
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	r := doc.Runs[0]
	if doc.Version != "2.1.0" || len(r.Results) != 2 || len(r.Tool.Driver.Rules) != 2 {
		t.Fatalf("ready findings must not be results: %s", data)
	}
	if r.Results[0].RuleID != "KX-PINNED-CLASSICAL" || r.Results[0].Locations[0].PhysicalLocation.Region.StartLine != 12 {
		t.Fatalf("%+v", r.Results[0])
	}
}

func TestCSV(t *testing.T) {
	out := CSV(fs)
	if !strings.HasPrefix(out, "code,status,layer,stack,file,line,") || strings.Count(out, "\n") != 4 {
		t.Fatal(out)
	}
}
