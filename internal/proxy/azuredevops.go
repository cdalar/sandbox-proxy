package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// azureDevOpsRepo checks an intercepted request against a rule's
// azure_devops_repos ("collection/project/repo"). It returns "" if the
// request is allowed, otherwise the reason it is denied, and for an allowed
// request also what follows the repository in its path.
//
// Only paths that name one of the repositories, by name, are allowed:
//   - git:  /{collection}/{project}/_git/{repo}/{info/refs|git-upload-pack|git-receive-pack|info/lfs/...}
//   - REST: /{collection}/{project}/_apis/git/repositories/{repo}[/...]
//
// Everything else is denied: other projects' and collections' APIs, work
// items, and a repository named by its ID, which could be any repository.
// Azure DevOps matches paths without regard to case, and so does this.
func azureDevOpsRepo(u *url.URL, repos []string) (reason string, kind string, rest []string) {
	if u.RawPath != "" || u.Path != path.Clean(u.Path) && u.Path != path.Clean(u.Path)+"/" {
		return "path is not in canonical form", "", nil
	}
	seg := strings.Split(strings.Trim(u.Path, "/"), "/")
	for _, r := range repos {
		want := strings.Split(r, "/")
		coll, proj, repo := want[:len(want)-2], want[len(want)-2], want[len(want)-1]
		if !hasPrefixFold(seg, append(append([]string{}, coll...), proj)) {
			continue
		}
		after := seg[len(coll)+1:]
		switch {
		case hasPrefixFold(after, []string{"_git", repo}) && len(after) > 2 && isGitService(after[2:]):
			return "", "git", after[2:]
		case hasPrefixFold(after, []string{"_apis", "git", "repositories", repo}):
			return "", "rest", after[4:]
		}
	}
	return "only the git and REST repository paths of " + strings.Join(repos, ", ") +
		" are allowed, with the repository named by name", "", nil
}

func hasPrefixFold(seg, prefix []string) bool {
	if len(seg) < len(prefix) {
		return false
	}
	for i, p := range prefix {
		if !strings.EqualFold(seg[i], p) {
			return false
		}
	}
	return true
}

// azureDevOpsRefs applies the branch-only rules of githubRefs to Azure
// DevOps: a git push, and the REST API's refs, pushes and annotatedtags
// endpoints. kind and rest come from azureDevOpsRepo.
//
// It may read the request body; it puts back what it read.
func azureDevOpsRefs(req *http.Request, kind string, rest []string) string {
	if kind == "git" {
		if req.Method == http.MethodPost && len(rest) == 1 && rest[0] == "git-receive-pack" {
			return receivePack(req)
		}
		return ""
	}
	if req.Method != http.MethodPost || len(rest) != 1 {
		return ""
	}
	switch strings.ToLower(rest[0]) {
	case "annotatedtags":
		return "creating tags is not allowed"
	case "refs":
		// [{"name": ..., "oldObjectId": ..., "newObjectId": ...}, ...]
		var updates []map[string]json.RawMessage
		if !readJSON(req, &updates) {
			return "malformed ref request"
		}
		for _, u := range updates {
			var name, id string
			if !field(u, "name", &name) || !field(u, "newObjectId", &id) {
				return "malformed ref request"
			}
			if reason := refUpdate(name, strings.Trim(id, "0") == ""); reason != "" {
				return reason
			}
			// Nothing here shows whether an update is a fast-forward.
			if !field(u, "oldObjectId", &id) || strings.Trim(id, "0") != "" {
				return forcePush + name + "; push with git instead"
			}
		}
	case "pushes":
		// {"refUpdates": [{"name": ..., "oldObjectId": ...}], "commits": [...]}
		// The commits go on top of oldObjectId, unless the body says otherwise.
		var push map[string]json.RawMessage
		var updates []map[string]json.RawMessage
		if !readJSON(req, &push) || !field(push, "refUpdates", &updates) {
			return "malformed push request"
		}
		for _, u := range updates {
			var name string
			if !field(u, "name", &name) {
				return "malformed push request"
			}
			if reason := refUpdate(name, false); reason != "" {
				return reason
			}
			if hasField(u, "newObjectId") {
				return forcePush + name + "; push with git instead"
			}
		}
		var commits []map[string]json.RawMessage
		if !field(push, "commits", &commits) {
			return "malformed push request"
		}
		for _, c := range commits {
			if hasField(c, "parents") {
				return forcePush + "a commit names its parents; push with git instead"
			}
		}
	}
	return ""
}

// readJSON decodes the request body into v and puts the body back.
func readJSON(req *http.Request, v any) bool {
	b, err := io.ReadAll(io.LimitReader(req.Body, maxRefCommands+1))
	req.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(b), req.Body), req.Body}
	return err == nil && len(b) <= maxRefCommands && json.Unmarshal(b, v) == nil
}

// field decodes the one key of obj that matches name without regard to case
// into v. Azure DevOps reads JSON keys that way, so a body with both "name"
// and "Name" is ambiguous and is refused rather than guessed at.
func field(obj map[string]json.RawMessage, name string, v any) bool {
	var raw json.RawMessage
	n := 0
	for k, val := range obj {
		if strings.EqualFold(k, name) {
			raw, n = val, n+1
		}
	}
	return n == 1 && json.Unmarshal(raw, v) == nil
}

// hasField reports whether obj has a key that matches name without regard to
// case.
func hasField(obj map[string]json.RawMessage, name string) bool {
	for k := range obj {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}
