// Package model is the single internal API in front of every language model
// back end: a hosted frontier model, or an open-weights model served by vLLM.
// Each repository is pinned to one back end.
package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/pledge-dev/pledge/internal/selftls"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Tier picks between the strong reasoning model and the small, cheap one.
type Tier string

const (
	Strong Tier = "strong"
	Small  Tier = "small"
)

// Request is one completion.
type Request struct {
	Tier      Tier
	System    string
	Prompt    string
	MaxTokens int
	// Task labels the call for cost tracking: resolve | adapt | diagnose | describe.
	Task string
}

// Client is a model back end.
type Client interface {
	Name() string
	Complete(ctx context.Context, req Request) (string, error)
}

// Usage accumulates spend per task so cost per pull request can be measured.
type Usage struct {
	mu    sync.Mutex
	Calls map[string]int
	In    map[string]int
	Out   map[string]int
}

func (u *Usage) add(task string, in, out int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Calls == nil {
		u.Calls, u.In, u.Out = map[string]int{}, map[string]int{}, map[string]int{}
	}
	u.Calls[task]++
	u.In[task] += in
	u.Out[task] += out
}

// Snapshot returns a copy of the counters.
func (u *Usage) Snapshot() (calls, in, out map[string]int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	cp := func(m map[string]int) map[string]int {
		o := map[string]int{}
		for k, v := range m {
			o[k] = v
		}
		return o
	}
	return cp(u.Calls), cp(u.In), cp(u.Out)
}

// Anthropic calls the hosted Messages API.
type Anthropic struct {
	APIKey      string
	BaseURL     string // default https://api.anthropic.com
	StrongModel string
	SmallModel  string
	HTTP        *http.Client
	Usage       Usage
}

// Name implements Client.
func (a *Anthropic) Name() string { return "anthropic:" + a.StrongModel }

// Complete implements Client.
func (a *Anthropic) Complete(ctx context.Context, req Request) (string, error) {
	mdl := a.StrongModel
	if req.Tier == Small && a.SmallModel != "" {
		mdl = a.SmallModel
	}
	maxTok := req.MaxTokens
	if maxTok == 0 {
		maxTok = 4096
	}
	body, _ := json.Marshal(map[string]any{
		"model": mdl, "max_tokens": maxTok, "system": req.System,
		"messages": []map[string]string{{"role": "user", "content": req.Prompt}},
	})
	base := strings.TrimSuffix(a.BaseURL, "/")
	if base == "" {
		base = "https://api.anthropic.com"
	}
	hreq, err := http.NewRequestWithContext(ctx, "POST", base+"/v1/messages", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	hreq.Header.Set("content-type", "application/json")
	hreq.Header.Set("x-api-key", a.APIKey)
	hreq.Header.Set("anthropic-version", "2023-06-01")
	raw, err := do(a.HTTP, hreq)
	if err != nil {
		return "", err
	}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			In  int `json:"input_tokens"`
			Out int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("model: bad response: %w", err)
	}
	a.Usage.add(req.Task, out.Usage.In, out.Usage.Out)
	var sb strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	return sb.String(), nil
}

// OpenAICompat calls any OpenAI-compatible chat endpoint, which is what vLLM
// serves for open-weights models in self-hosted mode.
type OpenAICompat struct {
	BaseURL     string // e.g. http://inference:8000/v1
	APIKey      string // optional
	StrongModel string
	SmallModel  string
	HTTP        *http.Client
	Usage       Usage
}

// Name implements Client.
func (o *OpenAICompat) Name() string { return "openai-compat:" + o.StrongModel }

// Complete implements Client.
func (o *OpenAICompat) Complete(ctx context.Context, req Request) (string, error) {
	mdl := o.StrongModel
	if req.Tier == Small && o.SmallModel != "" {
		mdl = o.SmallModel
	}
	maxTok := req.MaxTokens
	if maxTok == 0 {
		maxTok = 4096
	}
	body, _ := json.Marshal(map[string]any{
		"model": mdl, "max_tokens": maxTok, "temperature": 0,
		"messages": []map[string]string{{"role": "system", "content": req.System}, {"role": "user", "content": req.Prompt}},
	})
	hreq, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(o.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	hreq.Header.Set("content-type", "application/json")
	if o.APIKey != "" {
		hreq.Header.Set("authorization", "Bearer "+o.APIKey)
	}
	raw, err := do(o.HTTP, hreq)
	if err != nil {
		return "", err
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			In  int `json:"prompt_tokens"`
			Out int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("model: bad response: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", errors.New("model: response has no choices")
	}
	o.Usage.add(req.Task, out.Usage.In, out.Usage.Out)
	return out.Choices[0].Message.Content, nil
}

func do(c *http.Client, req *http.Request) ([]byte, error) {
	if c == nil {
		c = selftls.Default.Client(5 * time.Minute)
	}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-time.After(time.Duration(1<<attempt) * time.Second):
			}
			if req.GetBody != nil {
				req.Body, _ = req.GetBody()
			}
		}
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("model: HTTP %d: %s", resp.StatusCode, truncate(string(raw), 300))
			continue
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("model: HTTP %d: %s", resp.StatusCode, truncate(string(raw), 300))
		}
		return raw, nil
	}
	return nil, lastErr
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// FromEnv builds the back end selected by environment variables, or nil when
// none is configured (recipes still work; cases with no recipe are blocked).
//
//	PLEDGE_MODEL_BACKEND=anthropic  ANTHROPIC_API_KEY, PLEDGE_MODEL_STRONG, PLEDGE_MODEL_SMALL
//	PLEDGE_MODEL_BACKEND=vllm       PLEDGE_VLLM_URL, PLEDGE_MODEL_STRONG, PLEDGE_MODEL_SMALL
func FromEnv() Client {
	strong, small := os.Getenv("PLEDGE_MODEL_STRONG"), os.Getenv("PLEDGE_MODEL_SMALL")
	switch os.Getenv("PLEDGE_MODEL_BACKEND") {
	case "anthropic":
		if os.Getenv("ANTHROPIC_API_KEY") == "" {
			return nil
		}
		if strong == "" {
			strong = "claude-opus-5-5"
		}
		if small == "" {
			small = "claude-haiku-5-5"
		}
		return &Anthropic{APIKey: os.Getenv("ANTHROPIC_API_KEY"), BaseURL: os.Getenv("ANTHROPIC_BASE_URL"), StrongModel: strong, SmallModel: small}
	case "vllm", "openai-compat":
		if os.Getenv("PLEDGE_VLLM_URL") == "" || strong == "" {
			return nil
		}
		return &OpenAICompat{BaseURL: os.Getenv("PLEDGE_VLLM_URL"), APIKey: os.Getenv("PLEDGE_VLLM_KEY"), StrongModel: strong, SmallModel: small}
	}
	return nil
}

// Scripted is a deterministic back end for tests and for replaying recorded
// evaluation runs: it answers each call from a queue.
type Scripted struct {
	mu       sync.Mutex
	Answers  []string
	Requests []Request
	Fn       func(Request) (string, error)
}

// Name implements Client.
func (s *Scripted) Name() string { return "scripted" }

// Complete implements Client.
func (s *Scripted) Complete(_ context.Context, req Request) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests = append(s.Requests, req)
	if s.Fn != nil {
		return s.Fn(req)
	}
	if len(s.Answers) == 0 {
		return "", errors.New("scripted model: no answers left")
	}
	a := s.Answers[0]
	s.Answers = s.Answers[1:]
	return a, nil
}

// ExtractJSON returns the first JSON object in a model reply, tolerating
// prose and code fences around it.
func ExtractJSON(reply string) (string, error) {
	start := strings.Index(reply, "{")
	if start < 0 {
		return "", errors.New("model: reply contains no JSON object")
	}
	depth, inStr, esc := 0, false, false
	for i := start; i < len(reply); i++ {
		c := reply[i]
		switch {
		case esc:
			esc = false
		case inStr && c == '\\':
			esc = true
		case c == '"':
			inStr = !inStr
		case !inStr && c == '{':
			depth++
		case !inStr && c == '}':
			depth--
			if depth == 0 {
				return reply[start : i+1], nil
			}
		}
	}
	return "", errors.New("model: reply contains an unterminated JSON object")
}

// Totals returns the tokens a client has used so far, or zeros for a client
// that does not meter (the scripted one, or nil).
func Totals(c Client) (in, out int) {
	var u *Usage
	switch m := c.(type) {
	case *Anthropic:
		u = &m.Usage
	case *OpenAICompat:
		u = &m.Usage
	default:
		return 0, 0
	}
	_, i, o := u.Snapshot()
	for _, v := range i {
		in += v
	}
	for _, v := range o {
		out += v
	}
	return in, out
}
