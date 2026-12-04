// Package forge holds what the code hosts Pledge speaks to have in common:
// the values the orchestrator exchanges with a host's client, the normalised
// webhook event, and the git transport shared by the clients that
// authenticate with one static token.
package forge

import (
	"errors"
	"regexp"
	"strings"
)

// Names of the supported hosts, as stored on a repository.
const (
	GitHub    = "github"
	GitLab    = "gitlab"
	Bitbucket = "bitbucket"
)

// Name normalises a stored forge name: repositories saved before other hosts
// existed carry none and belong to GitHub.
func Name(s string) string {
	if s == "" {
		return GitHub
	}
	return s
}

// Valid reports whether s names a supported host.
func Valid(s string) bool { return s == GitHub || s == GitLab || s == Bitbucket }

// RepoInfo is what Pledge needs to know about a repository. The JSON names
// are GitHub's, whose client decodes into it directly.
type RepoInfo struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
}

// PullRequest is an open or closed pull request (a merge request on GitLab).
type PullRequest struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	Merged  bool   `json:"merged"`
}

// Issue is an issue Pledge opened. Number 0 means the host has no issue
// tracker and the blocker is kept only on Pledge's own finding.
type Issue struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	Title   string `json:"title"`
}

// Check is the verdict on one commit of a pull request.
type Check struct {
	SHA        string
	Name       string
	Conclusion string // "success" or "failure"
	Title      string
	Summary    string // Markdown
	// PR and Ref locate the pull request and its source branch. Hosts whose
	// statuses carry no text use PR to post the summary as a comment, and Ref
	// to attach the status to the right branch. Ref is empty for a fork.
	PR  int
	Ref string
	// URL is where a reader can learn more (Pledge's page for the repository).
	URL string
}

// Event kinds.
const (
	EventRepos       = "repositories" // repositories added to or removed from Pledge
	EventPush        = "push"
	EventPullRequest = "pull_request"
)

// Pull request actions.
const (
	PRCheck  = "check"  // opened, reopened or new commits: run the check
	PRClosed = "closed" // closed, merged or declined
)

// Event is one webhook delivery reduced to what Pledge acts on. Kind is empty
// for deliveries Pledge ignores.
type Event struct {
	Kind string

	// EventRepos
	Installation int64
	Added        []string
	Removed      []string

	// EventPush and EventPullRequest
	Repo string

	// EventPush
	Ref   string   // full name, e.g. refs/heads/main
	After string   // new commit
	Files []string // paths changed; empty when the host does not say

	// EventPullRequest
	Action   string
	Number   int
	HeadRef  string // source branch
	HeadSHA  string
	HeadRepo string // repository holding the source branch
	// ForkRef is a ref in the target repository that holds a fork's head, or
	// "" where the host offers none.
	ForkRef string
	BaseRef string
	Merged  bool
}

var segment = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// CheckRepoName validates an operator-supplied repository path before it is
// placed in an API path or a git remote: two or more segments (exactly two
// unless nested is set), each made of letters, digits, '_', '-' and '.'.
func CheckRepoName(name string, nested bool) error {
	parts := strings.Split(name, "/")
	if len(parts) < 2 || (!nested && len(parts) != 2) {
		if nested {
			return errors.New("the repository must be written as group/project")
		}
		return errors.New("the repository must be written as workspace/repository")
	}
	for _, p := range parts {
		if !segment.MatchString(p) || strings.HasSuffix(p, ".git") || strings.Contains(p, "..") || strings.HasSuffix(p, ".") {
			return errors.New("the repository path may hold only letters, digits, '-', '_' and '.'")
		}
	}
	return nil
}

// Truncate shortens s to at most n bytes without splitting a character.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
