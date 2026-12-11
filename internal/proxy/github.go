package proxy

import (
	"net/url"
	"path"
	"strings"
)

// githubRepo checks an intercepted request against a rule's github_repos. It
// returns "" if the request is allowed, otherwise the reason it is denied.
//
// Only paths that name one repository are allowed:
//   - api.github.com: /repos/{owner}/{repo}[/...]
//   - github.com:     /{owner}/{repo}[.git]/{info/refs|git-upload-pack|git-receive-pack|info/lfs/...}
//
// Everything else is denied, including /graphql (the repository is in the
// body) and endpoints such as /search or /user that reach across repositories.
func githubRepo(host string, u *url.URL, repos []string) string {
	// Reject anything a server might resolve to a different path than the one
	// checked here: dot segments, empty segments and encoded characters that
	// change the meaning of the path (such as %2F).
	if u.RawPath != "" || u.Path != path.Clean(u.Path) && u.Path != path.Clean(u.Path)+"/" {
		return "path is not in canonical form"
	}
	seg := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	var owner, repo string
	switch strings.ToLower(host) {
	case "api.github.com":
		if seg[0] == "graphql" {
			return "GraphQL is not allowed: the repository is in the request body; use the REST API instead, such as gh api repos/{owner}/{repo}/pulls"
		}
		if len(seg) < 3 || seg[0] != "repos" {
			return "only /repos/{owner}/{repo} paths are allowed"
		}
		owner, repo = seg[1], seg[2]
	case "github.com":
		if len(seg) < 3 || !isGitService(seg[2:]) {
			return "only git over HTTPS is allowed"
		}
		owner, repo = seg[0], strings.TrimSuffix(seg[1], ".git")
	default:
		return "github_repos is not supported for this host"
	}
	for _, r := range repos {
		o, n, _ := strings.Cut(r, "/")
		// GitHub names are case-insensitive.
		if strings.EqualFold(o, owner) && strings.EqualFold(n, repo) {
			return ""
		}
	}
	return "repository " + owner + "/" + repo + " is not allowed"
}

// isGitService reports whether rest (the path after /{owner}/{repo}) is a git
// smart-HTTP or LFS endpoint.
func isGitService(rest []string) bool {
	p := strings.Join(rest, "/")
	return p == "info/refs" || p == "git-upload-pack" || p == "git-receive-pack" ||
		strings.HasPrefix(p, "info/lfs/")
}
