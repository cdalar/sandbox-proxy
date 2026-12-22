package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// maxRefCommands bounds how much of a push request is read to find its ref
// commands; a push that updates more refs than fit is denied.
const maxRefCommands = 1 << 20

// githubRefs checks an intercepted request that changes refs on github.com or
// api.github.com. It returns "" if the request is allowed, otherwise the
// reason it is denied. Only branches may be created or updated, and nothing
// may be deleted: a sandbox can't remove a branch, rewrite its history or touch
// tags.
//
// It may read the start of the request body; it puts back what it read.
func githubRefs(host string, req *http.Request) string {
	seg := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	switch strings.ToLower(host) {
	case "github.com":
		if req.Method == http.MethodPost && len(seg) == 3 && seg[2] == "git-receive-pack" {
			return receivePack(req)
		}
	case "api.github.com":
		// /repos/{owner}/{repo}/git/refs[/{ref}]
		if len(seg) >= 5 && strings.EqualFold(seg[3], "git") && strings.EqualFold(seg[4], "refs") {
			return restRefs(req, strings.Join(seg[5:], "/"))
		}
	}
	return ""
}

// receivePack reads the ref commands at the start of a git push request
// (pkt-lines "<old> <new> <ref>", the first with capabilities after a NUL,
// ended by a flush packet) and checks each one. A push that updates a branch
// must also show, with the commits in its pack, that the branch's new commit
// has the old one in its history: that it isn't a force push. The server
// refuses a push whose <old> isn't what the branch is at.
func receivePack(req *http.Request) string {
	if ce := req.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return "a compressed push request can't be checked"
	}
	r := &recorder{r: bufio.NewReader(req.Body)}
	defer func() {
		req.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(r.read.Bytes()), r.r), req.Body}
	}()
	type update struct{ old, new, ref string }
	var updates []update
	options, first := false, true
	for {
		line, flush, reason := readPkt(r)
		if reason != "" {
			return reason
		}
		if flush { // the commands end here
			break
		}
		cmd, caps, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\x00")
		if first {
			options, first = slices.Contains(strings.Fields(caps), "push-options"), false
		}
		if strings.HasPrefix(cmd, "shallow ") {
			first = true // the capabilities come with the first command
			continue
		}
		f := strings.Fields(cmd)
		if len(f) != 3 {
			return "malformed push request"
		}
		if reason := refUpdate(f[2], strings.Trim(f[1], "0") == ""); reason != "" {
			return reason
		}
		if old, new := strings.ToLower(f[0]), strings.ToLower(f[1]); strings.Trim(old, "0") != "" && old != new {
			updates = append(updates, update{old, new, f[2]})
		}
	}
	if len(updates) == 0 {
		return ""
	}
	for options { // push options, up to a flush, come before the pack
		_, flush, reason := readPkt(r)
		if reason != "" {
			return reason
		}
		options = !flush
	}
	parents := packCommits(r, len(updates[0].old))
	for _, u := range updates {
		if !descends(u.new, u.old, parents) {
			return forcePush + u.ref
		}
	}
	return ""
}

// readPkt reads one pkt-line, or the flush packet that ends a list of them.
func readPkt(r *recorder) (line string, flush bool, reason string) {
	if r.read.Len() > maxRefCommands {
		return "", false, "push updates too many refs"
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", false, "malformed push request"
	}
	n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
	if err != nil || n == 1 || n == 2 || n == 3 {
		return "", false, "malformed push request"
	}
	if n == 0 {
		return "", true, ""
	}
	b := make([]byte, n-4)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", false, "malformed push request"
	}
	return string(b), false, ""
}

// restRefs checks the REST API's git references endpoint: POST .../git/refs
// creates the ref in the body, PATCH .../git/refs/{ref} updates one and DELETE
// deletes one. ref is the path after git/refs, without "refs/". GitHub itself
// refuses an update that isn't a fast-forward, unless the body has "force".
func restRefs(req *http.Request, ref string) string {
	switch req.Method {
	case http.MethodDelete:
		return refUpdate("refs/"+ref, true)
	case http.MethodPatch, http.MethodPost:
		var body map[string]json.RawMessage
		if !readJSON(req, &body) {
			return "malformed ref request"
		}
		if ref != "" {
			for k, v := range body {
				if strings.EqualFold(k, "force") && string(v) != "false" {
					return forcePush + "refs/" + ref
				}
			}
			return refUpdate("refs/"+ref, false)
		}
		// A map, not a struct: encoding/json matches struct fields without
		// regard to case, so {"ref": tag, "Ref": branch} would check the
		// branch while GitHub creates the tag.
		var ref string
		if json.Unmarshal(body["ref"], &ref) != nil {
			return "malformed ref request"
		}
		return refUpdate(ref, false)
	}
	return ""
}

func refUpdate(ref string, deletes bool) string {
	if deletes {
		return "deleting " + ref + " is not allowed"
	}
	if !strings.HasPrefix(ref, "refs/heads/") {
		return "only branches can be pushed, not " + ref
	}
	return ""
}
