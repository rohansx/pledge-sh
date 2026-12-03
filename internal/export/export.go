// Package export writes findings as CycloneDX 1.6 cryptographic bills of
// materials, SARIF 2.1.0 and CSV, and reads CycloneDX from other scanners.
package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
)

type bom struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber,omitempty"`
	Version      int         `json:"version"`
	Metadata     *metadata   `json:"metadata,omitempty"`
	Components   []component `json:"components"`
}

type metadata struct {
	Timestamp string     `json:"timestamp"`
	Tools     *tools     `json:"tools,omitempty"`
	Component *component `json:"component,omitempty"`
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type       string       `json:"type"`
	Name       string       `json:"name"`
	Version    string       `json:"version,omitempty"`
	BOMRef     string       `json:"bom-ref,omitempty"`
	Crypto     *cryptoProps `json:"cryptoProperties,omitempty"`
	Evidence   *evidence    `json:"evidence,omitempty"`
	Properties []property   `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cryptoProps struct {
	AssetType string         `json:"assetType"`
	Algorithm *algorithmProp `json:"algorithmProperties,omitempty"`
	Protocol  *protocolProp  `json:"protocolProperties,omitempty"`
}

type algorithmProp struct {
	Primitive    string `json:"primitive,omitempty"`
	ParameterSet string `json:"parameterSetIdentifier,omitempty"`
	Curve        string `json:"curve,omitempty"`
	// Level is always written: 0 means a quantum computer breaks it.
	Level *int `json:"nistQuantumSecurityLevel,omitempty"`
}

type protocolProp struct {
	Type         string        `json:"type"`
	Version      string        `json:"version,omitempty"`
	CipherSuites []cipherSuite `json:"cipherSuites,omitempty"`
}

type cipherSuite struct {
	Name       string   `json:"name,omitempty"`
	Algorithms []string `json:"algorithms,omitempty"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences,omitempty"`
}

type occurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

// level is the NIST quantum security level of a key-exchange or signature
// algorithm name: 0 for anything classical.
func level(alg string) int {
	u := strings.ToUpper(alg)
	switch {
	case strings.Contains(u, "MLKEM1024"), strings.Contains(u, "ML-KEM-1024"), strings.Contains(u, "MLDSA87"), strings.Contains(u, "ML-DSA-87"):
		return 5
	case strings.Contains(u, "MLKEM768"), strings.Contains(u, "ML-KEM-768"), strings.Contains(u, "MLDSA65"), strings.Contains(u, "ML-DSA-65"),
		strings.Contains(u, "SNTRUP761"):
		return 3
	case strings.Contains(u, "MLDSA44"), strings.Contains(u, "ML-DSA-44"), strings.Contains(u, "MLKEM512"):
		return 2
	case strings.Contains(u, "SLH-DSA"), strings.Contains(u, "LMS"), strings.Contains(u, "XMSS"):
		return 1
	}
	return 0
}

func protoType(layer string) string {
	switch layer {
	case "ssh":
		return "ssh"
	case "tls", "":
		return "tls"
	}
	return "other"
}

// CycloneDX writes every endpoint as a protocol asset, and each distinct
// algorithm as an algorithm asset with its quantum security level.
func CycloneDX(fs []finding.Finding, repoName string, now time.Time) ([]byte, error) {
	doc := bom{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Components: []component{},
		Metadata: &metadata{
			Timestamp: now.UTC().Format(time.RFC3339),
			Tools:     &tools{Components: []component{{Type: "application", Name: "pledge"}}},
			Component: &component{Type: "application", Name: repoName},
		}}
	algs := map[string]*component{}
	var order []string
	for _, f := range fs {
		ep := f.Endpoint
		if ep.Layer == "policy" {
			continue
		}
		c := component{
			Type: "cryptographic-asset", Name: ep.Stack + " " + ep.File, BOMRef: ep.ID,
			Evidence: &evidence{Occurrences: []occurrence{{Location: ep.File, Line: ep.Line}}},
			Properties: []property{
				{"pledge:finding", string(f.Code)}, {"pledge:status", string(f.Status)},
				{"pledge:layer", ep.Layer}, {"pledge:stack", ep.Stack},
			},
		}
		if ep.GroupsSet {
			c.Properties = append(c.Properties, property{"pledge:groups_set", "true"})
		}
		if ep.TLSLibrary != "" {
			c.Properties = append(c.Properties, property{"pledge:tls_library", strings.TrimSpace(ep.TLSLibrary + " " + ep.LibraryVersion)})
		}
		names := append([]string{}, ep.Groups...)
		for _, k := range []string{"algorithm", "key_type", "alg"} {
			if v := ep.Attrs[k]; v != "" {
				names = append(names, v)
			}
		}
		if ep.Layer == "auth" {
			c.Crypto = &cryptoProps{AssetType: "related-crypto-material"}
			c.Properties = append(c.Properties, property{"pledge:algorithms", strings.Join(names, ",")})
		} else {
			p := &protocolProp{Type: protoType(ep.Layer)}
			if ep.Layer == "tls" || ep.Layer == "" {
				if ep.TLS13 {
					p.Version = "1.3"
				} else {
					p.Version = "1.2"
				}
			}
			if len(names) > 0 {
				p.CipherSuites = []cipherSuite{{Name: "key exchange groups", Algorithms: names}}
			}
			c.Crypto = &cryptoProps{AssetType: "protocol", Protocol: p}
		}
		doc.Components = append(doc.Components, c)
		for _, n := range names {
			if algs[n] == nil {
				l := level(n)
				prim := "key-agree"
				if ep.Layer == "auth" {
					prim = "signature"
				} else if l > 0 {
					prim = "kem"
				}
				algs[n] = &component{Type: "cryptographic-asset", Name: n, BOMRef: "alg:" + n,
					Crypto:     &cryptoProps{AssetType: "algorithm", Algorithm: &algorithmProp{Primitive: prim, Level: &l}},
					Evidence:   &evidence{},
					Properties: []property{{"pledge:class", string(policy.Default().Classify(n))}}}
				order = append(order, n)
			}
			algs[n].Evidence.Occurrences = append(algs[n].Evidence.Occurrences, occurrence{Location: ep.File, Line: ep.Line})
		}
	}
	sort.Strings(order)
	for _, n := range order {
		doc.Components = append(doc.Components, *algs[n])
	}
	return json.MarshalIndent(doc, "", "  ")
}

func prop(c component, name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// ImportCycloneDX reads a CycloneDX CBOM. Protocol assets become TLS or SSH
// endpoints; signature algorithms become authentication endpoints, one per
// occurrence. Symmetric algorithms and hashes are not in scope and are dropped.
func ImportCycloneDX(data []byte) ([]finding.Endpoint, error) {
	var doc bom
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("cyclonedx: %w", err)
	}
	if doc.BOMFormat != "CycloneDX" {
		return nil, errors.New("cyclonedx: not a CycloneDX document")
	}
	var eps []finding.Endpoint
	for _, c := range doc.Components {
		if c.Type != "cryptographic-asset" || c.Crypto == nil || c.Evidence == nil {
			continue
		}
		ours := prop(c, "pledge:stack") != ""
		for _, occ := range c.Evidence.Occurrences {
			ep := finding.Endpoint{File: occ.Location, Line: occ.Line, Direction: finding.Inbound, Attrs: map[string]string{"imported": "cyclonedx"}}
			switch {
			case c.Crypto.AssetType == "protocol" && c.Crypto.Protocol != nil:
				p := c.Crypto.Protocol
				if p.Type != "tls" && p.Type != "ssh" {
					continue
				}
				ep.Layer, ep.Stack = p.Type, "imported"
				ep.TLS13 = p.Type == "tls" && strings.Contains(p.Version, "1.3")
				if p.Type == "tls" && !ep.TLS13 {
					ep.MinTLS = "TLS1.2"
				}
				if ours {
					for _, s := range p.CipherSuites {
						ep.Groups = append(ep.Groups, s.Algorithms...)
					}
					ep.GroupsSet = prop(c, "pledge:groups_set") == "true"
				}
			case ours && c.Crypto.AssetType == "related-crypto-material":
				ep.Layer = "auth"
				ep.Attrs["algorithm"] = prop(c, "pledge:algorithms")
			case !ours && c.Crypto.AssetType == "algorithm" && c.Crypto.Algorithm != nil && c.Crypto.Algorithm.Primitive == "signature":
				ep.Layer, ep.Stack = "auth", "imported"
				ep.Attrs["algorithm"] = c.Name
			default:
				continue
			}
			if ours {
				ep.Stack, ep.Layer, ep.ID = prop(c, "pledge:stack"), prop(c, "pledge:layer"), c.BOMRef
			} else {
				ep.ID = finding.MakeID("imported", ep.File, c.Name+":"+strconv.Itoa(ep.Line))
			}
			eps = append(eps, ep)
		}
	}
	return eps, nil
}

// SARIF writes open findings as SARIF 2.1.0 for code-scanning tools.
func SARIF(fs []finding.Finding) ([]byte, error) {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID    string `json:"id"`
		Short msg    `json:"shortDescription"`
	}
	type loc struct {
		Physical struct {
			Artifact struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	}
	type result struct {
		RuleID    string `json:"ruleId"`
		Level     string `json:"level"`
		Message   msg    `json:"message"`
		Locations []loc  `json:"locations"`
	}
	rules := []rule{}
	results := []result{}
	seen := map[finding.Code]bool{}
	for _, f := range fs {
		if f.Status == finding.StatusReady {
			continue
		}
		if !seen[f.Code] {
			seen[f.Code] = true
			rules = append(rules, rule{ID: string(f.Code), Short: msg{Text: string(f.Code)}})
		}
		lvl := "warning"
		if f.Status == finding.StatusRecorded {
			lvl = "note"
		}
		var l loc
		l.Physical.Artifact.URI = f.Endpoint.File
		l.Physical.Region.StartLine = max(f.Endpoint.Line, 1)
		text := f.Message
		if f.Fix != "" {
			text += " " + f.Fix
		}
		results = append(results, result{RuleID: string(f.Code), Level: lvl, Message: msg{Text: text}, Locations: []loc{l}})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "Pledge", "informationUri": "https://github.com/pledge-dev/pledge", "rules": rules}},
			"results": results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// CSV writes one row per finding.
func CSV(fs []finding.Finding) string {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write([]string{"code", "status", "layer", "stack", "file", "line", "groups", "message"})
	for _, f := range fs {
		ep := f.Endpoint
		w.Write([]string{string(f.Code), string(f.Status), ep.Layer, ep.Stack, ep.File, strconv.Itoa(ep.Line), strings.Join(ep.Groups, " "), f.Message})
	}
	w.Flush()
	return b.String()
}
