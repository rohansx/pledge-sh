package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/pledge-dev/pledge/internal/forge"
)

// ReportCheck posts the verdict on a pull request's head as a check run.
func (c *Client) ReportCheck(ctx context.Context, installation int64, repo string, ck forge.Check) error {
	return c.Check(ctx, installation, repo, ck.SHA, ck.Name, ck.Conclusion, ck.Title, ck.Summary)
}

// VerifyWebhook checks a delivery against X-Hub-Signature-256.
func (c *Client) VerifyWebhook(secret []byte, h http.Header, body []byte) bool {
	return VerifySignature(secret, body, h.Get("X-Hub-Signature-256"))
}

// DecodeEvents reads a verified delivery; X-GitHub-Event names its kind.
func (c *Client) DecodeEvents(h http.Header, body []byte) ([]forge.Event, error) {
	ev, err := DecodeEvent(h.Get("X-GitHub-Event"), body)
	if err != nil || ev.Kind == "" {
		return nil, err
	}
	return []forge.Event{*ev}, nil
}

// event is the union of the webhook fields Pledge reads.
type event struct {
	Action       string `json:"action"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
	Repositories        []ghRepo `json:"repositories"`
	RepositoriesAdded   []ghRepo `json:"repositories_added"`
	RepositoriesRemoved []ghRepo `json:"repositories_removed"`
	Repository          struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	Ref     string `json:"ref"`
	After   string `json:"after"`
	Commits []struct {
		Added    []string `json:"added"`
		Modified []string `json:"modified"`
		Removed  []string `json:"removed"`
	} `json:"commits"`
	Number      int `json:"number"`
	PullRequest struct {
		Merged bool `json:"merged"`
		Head   struct {
			Ref  string `json:"ref"`
			SHA  string `json:"sha"`
			Repo struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
	} `json:"pull_request"`
}

type ghRepo struct {
	FullName string `json:"full_name"`
}

func names(rs []ghRepo) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.FullName)
	}
	return out
}

// DecodeEvent turns one webhook body of the given kind (the X-GitHub-Event
// header) into the event Pledge acts on. Kinds Pledge does not use decode to
// an event with an empty Kind.
func DecodeEvent(kind string, body []byte) (*forge.Event, error) {
	var ev event
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, fmt.Errorf("webhook: %w", err)
	}
	out := &forge.Event{Installation: ev.Installation.ID, Repo: ev.Repository.FullName}
	switch kind {
	case "installation":
		out.Kind = forge.EventRepos
		switch ev.Action {
		case "created":
			out.Added = names(ev.Repositories)
		case "deleted":
			out.Removed = names(ev.Repositories)
		}
	case "installation_repositories":
		out.Kind = forge.EventRepos
		out.Added, out.Removed = names(ev.RepositoriesAdded), names(ev.RepositoriesRemoved)
	case "push":
		out.Kind, out.Ref, out.After = forge.EventPush, ev.Ref, ev.After
		for _, c := range ev.Commits {
			for _, l := range [][]string{c.Added, c.Modified, c.Removed} {
				out.Files = append(out.Files, l...)
			}
		}
	case "pull_request":
		pr := ev.PullRequest
		switch ev.Action {
		case "opened", "synchronize", "reopened":
			out.Action = forge.PRCheck
		case "closed":
			out.Action = forge.PRClosed
		default:
			return out, nil
		}
		out.Kind, out.Number = forge.EventPullRequest, ev.Number
		out.HeadRef, out.HeadSHA, out.HeadRepo, out.BaseRef, out.Merged = pr.Head.Ref, pr.Head.SHA, pr.Head.Repo.FullName, pr.Base.Ref, pr.Merged
		out.ForkRef = fmt.Sprintf("refs/pull/%d/head", ev.Number)
	}
	return out, nil
}
