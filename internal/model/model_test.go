package model

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAnthropicBackend(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "k" || r.Header.Get("anthropic-version") == "" {
			t.Errorf("bad request %s %v", r.URL.Path, r.Header)
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
		w.Write([]byte(`{"content":[{"type":"text","text":"hello"}],"usage":{"input_tokens":10,"output_tokens":2}}`))
	}))
	defer srv.Close()
	a := &Anthropic{APIKey: "k", BaseURL: srv.URL, StrongModel: "strong-m", SmallModel: "small-m"}
	out, err := a.Complete(context.Background(), Request{Tier: Small, System: "s", Prompt: "p", Task: "describe"})
	if err != nil || out != "hello" {
		t.Fatal(out, err)
	}
	if got["model"] != "small-m" || got["system"] != "s" {
		t.Fatalf("%v", got)
	}
	calls, in, _ := a.Usage.Snapshot()
	if calls["describe"] != 1 || in["describe"] != 10 {
		t.Fatal("usage not tracked")
	}
}

func TestOpenAICompatBackend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		w.Write([]byte(`{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`))
	}))
	defer srv.Close()
	o := &OpenAICompat{BaseURL: srv.URL + "/v1", StrongModel: "qwen"}
	out, err := o.Complete(context.Background(), Request{Prompt: "p"})
	if err != nil || out != "hi" {
		t.Fatal(out, err)
	}
}

func TestExtractJSON(t *testing.T) {
	got, err := ExtractJSON("Sure:\n```json\n{\"a\": {\"b\": \"}\"}}\n```\nDone")
	if err != nil || got != `{"a": {"b": "}"}}` {
		t.Fatal(got, err)
	}
	if _, err := ExtractJSON("no json"); err == nil {
		t.Fatal("want error")
	}
}
