package image

import (
	"strings"
	"testing"
)

const df = `ARG NGINX_VERSION=1.27
FROM node:20-alpine AS build
COPY . /src
RUN npm ci

FROM nginx:${NGINX_VERSION}-alpine AS runtime
RUN apk add --no-cache curl \
    openssl
COPY deploy/nginx/site.conf /etc/nginx/conf.d/default.conf
ENV GODEBUG=tlsmlkem=0 FOO=bar
`

func TestParse(t *testing.T) {
	d := Parse("Dockerfile", []byte(df))
	if len(d.Stages) != 2 || d.Stages[1].Image != "nginx:1.27-alpine" || d.Stages[1].Line != 6 {
		t.Fatalf("%+v", d.Stages)
	}
	st, _ := d.Final()
	if st.Name != "runtime" {
		t.Fatal("final stage")
	}
	if d.Env["GODEBUG"] != "tlsmlkem=0" {
		t.Fatalf("env %v", d.Env)
	}
	if strings.Join(d.Installs, ",") != "curl,openssl" {
		t.Fatalf("installs %v", d.Installs)
	}
	out := string(d.SetImage(d.Stages[0], "node:24-alpine"))
	if !strings.Contains(out, "FROM node:24-alpine AS build\n") || !strings.Contains(out, "FROM nginx:${NGINX_VERSION}-alpine AS runtime") {
		t.Fatalf("SetImage:\n%s", out)
	}
}

func TestFinalFollowsStageAlias(t *testing.T) {
	d := Parse("Dockerfile", []byte("FROM ubuntu:24.04 AS base\nRUN x\nFROM base\nCOPY a b\n"))
	st, _ := d.Final()
	if st.Image != "ubuntu:24.04" {
		t.Fatalf("%+v", st)
	}
}

func TestLookupAndUpgrade(t *testing.T) {
	for ref, want := range map[string]string{
		"ubuntu:24.04": "3.0.13", "ubuntu:26.04": "3.5.5", "debian:bookworm-slim": "3.0.15", "debian:trixie": "3.5.1",
		"nginx:1.27": "3.0.15", "nginx:1.29.8": "3.5.1", "nginx:1.27-alpine": "3.3.2", "alpine:3.22": "3.5.0",
		"golang:1.22": "1.22", "node:22-alpine": "22.0", "docker.io/library/nginx:1.25.3": "3.0.15",
	} {
		f, ok := Lookup(ref)
		if !ok || f.LibraryVersion != want {
			t.Errorf("Lookup(%s) = %+v, %v; want %s", ref, f, ok, want)
		}
	}
	if _, ok := Lookup("mycorp/base:7"); ok {
		t.Error("unknown image recognised")
	}
	for ref, want := range map[string]string{
		"ubuntu:24.04": "ubuntu:26.04", "debian:bookworm-slim": "debian:trixie-slim", "nginx:1.27-alpine": "nginx:1.29-alpine",
		"nginx:1.25.3": "nginx:1.29", "golang:1.22-bookworm": "golang:1.24-trixie", "node:20-alpine3.19": "node:24-alpine",
		"alpine:3.19": "alpine:3.22", "nginx:1.27-bookworm": "nginx:1.29",
	} {
		got, ok := Upgrade(ref)
		if !ok || got != want {
			t.Errorf("Upgrade(%s) = %s, %v; want %s", ref, got, ok, want)
		}
	}
	for _, ref := range []string{"ubuntu:26.04", "nginx:1.29", "mycorp/base:7", "golang:1.24"} {
		if got, ok := Upgrade(ref); ok {
			t.Errorf("Upgrade(%s) = %s, want none", ref, got)
		}
	}
}

func TestNearest(t *testing.T) {
	a := Parse("Dockerfile", []byte("FROM nginx:1.27\nCOPY . /x\n"))
	b := Parse("deploy/nginx/Dockerfile", []byte("FROM nginx:1.29\nCOPY site.conf /etc/nginx/conf.d/\n"))
	c := Parse("other/Dockerfile", []byte("FROM golang:1.22\n"))
	if got := Nearest([]*Dockerfile{a, b, c}, "deploy/nginx/site.conf"); got != b {
		t.Fatalf("got %s", got.Path)
	}
	if got := Nearest([]*Dockerfile{a, c}, "conf/site.conf"); got != a {
		t.Fatalf("got %s", got.Path)
	}
}
