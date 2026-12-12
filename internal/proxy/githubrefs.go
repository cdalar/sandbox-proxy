package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// maxRefCommands bounds how much of a push request is read to find its ref
// commands; a push that updates more refs than fit is denied.
const maxRefCommands = 1 << 20

// githubRefs checks an intercepted request that changes refs on github.com or
// api.github.com. It returns "" if the request is allowed, otherwise the
// reason it is denied. Only branches may be created or updated, and nothing
// may be deleted: a sandbox can't remove a branch or touch tags.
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
// ended by a flush packet) and checks each one.
func receivePack(req *http.Request) string {
	if ce := req.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return "a compressed push request can't be checked"
	}
	var read bytes.Buffer
	br := bufio.NewReader(req.Body)
	defer func() {
		req.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(read.Bytes()), br), req.Body}
	}()
	for {
		if read.Len() > maxRefCommands {
			return "push updates too many refs"
		}
		var hdr [4]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return "malformed push request"
		}
		read.Write(hdr[:])
		n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
		if err != nil || n == 1 || n == 2 || n == 3 {
			return "malformed push request"
		}
		if n == 0 { // flush: the commands end here
			return ""
		}
		line := make([]byte, n-4)
		if _, err := io.ReadFull(br, line); err != nil {
			return "malformed push request"
		}
		read.Write(line)
		cmd, _, _ := strings.Cut(strings.TrimSuffix(string(line), "\n"), "\x00")
		if strings.HasPrefix(cmd, "shallow ") {
			continue
		}
		f := strings.Fields(cmd)
		if len(f) != 3 {
			return "malformed push request"
		}
		if reason := refUpdate(f[2], strings.Trim(f[1], "0") == ""); reason != "" {
			return reason
		}
	}
}

// restRefs checks the REST API's git references endpoint: POST .../git/refs
// creates the ref in the body, PATCH .../git/refs/{ref} updates one and DELETE
// deletes one. ref is the path after git/refs, without "refs/".
func restRefs(req *http.Request, ref string) string {
	switch req.Method {
	case http.MethodDelete:
		return refUpdate("refs/"+ref, true)
	case http.MethodPatch:
		return refUpdate("refs/"+ref, false)
	case http.MethodPost:
		if ref != "" {
			return refUpdate("refs/"+ref, false)
		}
		b, err := io.ReadAll(io.LimitReader(req.Body, maxRefCommands+1))
		req.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(b), req.Body), req.Body}
		if err != nil || len(b) > maxRefCommands {
			return "malformed ref request"
		}
		// A map, not a struct: encoding/json matches struct fields without
		// regard to case, so {"ref": tag, "Ref": branch} would check the
		// branch while GitHub creates the tag.
		var body map[string]json.RawMessage
		var ref string
		if json.Unmarshal(b, &body) != nil || json.Unmarshal(body["ref"], &ref) != nil {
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
