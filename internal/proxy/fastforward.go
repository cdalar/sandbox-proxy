package proxy

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"
)

const (
	// maxPackRead bounds how much of a push is held in memory, both as sent
	// and as commits, to find the pushed commits.
	maxPackRead = 32 << 20
	// maxCommit bounds one commit, or a delta that makes one.
	maxCommit = 1 << 20
)

const forcePush = "rewriting the history of a branch (a force push) is not allowed: add new commits on top of what is already pushed, " +
	"use git merge --no-ff instead of a rebase, or push to a new branch; can't see that the push only adds to "

var errTooLong = errors.New("too much to hold in memory")

// recorder keeps what is read through it, so that it can be put back, up to
// maxPackRead. It is an io.ByteReader so that zlib reads no further than an
// object's end.
type recorder struct {
	r    *bufio.Reader
	read bytes.Buffer
}

func (r *recorder) Read(p []byte) (int, error) {
	if r.read.Len() > maxPackRead {
		return 0, errTooLong
	}
	n, err := r.r.Read(p)
	r.read.Write(p[:n])
	return n, err
}

func (r *recorder) ReadByte() (byte, error) {
	if r.read.Len() > maxPackRead {
		return 0, errTooLong
	}
	b, err := r.r.ReadByte()
	if err == nil {
		r.read.WriteByte(b)
	}
	return b, err
}

// packCommits reads the commits at the start of a pack and returns the
// parents of each by its ID. Git writes a pack's commits before its trees and
// blobs, so it stops at the first object that isn't a commit, or that it can't
// read. What it returns is always true, whatever the client sent: an ID is the
// hash of the commit's content, which names its parents.
func packCommits(r *recorder, idLen int) map[string][]string {
	parents := map[string][]string{}
	start := r.read.Len()
	var hdr [12]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil || string(hdr[:4]) != "PACK" {
		return parents
	}
	byOffset, byID := map[int][]byte{}, map[string][]byte{}
	kept := 0
	for n := binary.BigEndian.Uint32(hdr[8:]); n > 0; n-- {
		offset := r.read.Len() - start
		if kept > maxPackRead {
			break
		}
		commit, err := readCommit(r, offset, idLen, byOffset, byID)
		if err != nil {
			break
		}
		kept += len(commit)
		id := commitID(commit, idLen)
		byOffset[offset], byID[id] = commit, commit
		parents[id] = commitParents(commit)
	}
	return parents
}

var errNotCommit = errors.New("not a readable commit")

// readCommit reads the pack entry at offset: a commit, or a delta of one that
// came before it.
func readCommit(r *recorder, offset, idLen int, byOffset map[int][]byte, byID map[string][]byte) ([]byte, error) {
	b, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	kind, size := b>>4&7, int(b&15)
	for shift := 4; b&0x80 != 0; shift += 7 {
		if b, err = r.ReadByte(); err != nil {
			return nil, err
		}
		size |= int(b&0x7f) << shift
		if size > maxCommit {
			return nil, errNotCommit
		}
	}
	var base []byte
	switch kind {
	case 1: // commit
	case 6: // delta of the object a distance back
		if b, err = r.ReadByte(); err != nil {
			return nil, err
		}
		back := int(b & 0x7f)
		for b&0x80 != 0 {
			if b, err = r.ReadByte(); err != nil {
				return nil, err
			}
			back = (back+1)<<7 | int(b&0x7f)
			if back > offset {
				return nil, errNotCommit
			}
		}
		base = byOffset[offset-back]
	case 7: // delta of the object with an ID
		id := make([]byte, idLen/2)
		if _, err := io.ReadFull(r, id); err != nil {
			return nil, err
		}
		base = byID[hex.EncodeToString(id)]
	default:
		return nil, errNotCommit
	}
	if kind != 1 && base == nil {
		return nil, errNotCommit
	}
	z, err := zlib.NewReader(r)
	if err != nil {
		return nil, err
	}
	// To the end of the stream, so that the next read is the next object.
	data, err := io.ReadAll(io.LimitReader(z, int64(size)+1))
	if err != nil || len(data) != size {
		return nil, errNotCommit
	}
	if kind == 1 {
		return data, nil
	}
	return applyDelta(base, data)
}

// applyDelta makes an object from its base and a git delta: the two sizes,
// then instructions to copy from the base or insert the bytes that follow.
func applyDelta(base, delta []byte) ([]byte, error) {
	baseSize, n := binary.Uvarint(delta)
	if n <= 0 || baseSize != uint64(len(base)) {
		return nil, errNotCommit
	}
	delta = delta[n:]
	size, n := binary.Uvarint(delta)
	if n <= 0 || size > maxCommit {
		return nil, errNotCommit
	}
	delta = delta[n:]
	out := make([]byte, 0, size)
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		if op&0x80 == 0 {
			n := int(op)
			if n == 0 || n > len(delta) {
				return nil, errNotCommit
			}
			out, delta = append(out, delta[:n]...), delta[n:]
		} else {
			var args [7]int // 4 bytes of offset, 3 of length, those present
			for i := range args {
				if op&(1<<i) != 0 {
					if len(delta) == 0 {
						return nil, errNotCommit
					}
					args[i], delta = int(delta[0]), delta[1:]
				}
			}
			from := args[0] | args[1]<<8 | args[2]<<16 | args[3]<<24
			n := args[4] | args[5]<<8 | args[6]<<16
			if n == 0 {
				n = 0x10000
			}
			if from > len(base) || n > len(base)-from {
				return nil, errNotCommit
			}
			out = append(out, base[from:from+n]...)
		}
		if uint64(len(out)) > size {
			return nil, errNotCommit
		}
	}
	if uint64(len(out)) != size {
		return nil, errNotCommit
	}
	return out, nil
}

// commitID is the commit's object ID: SHA-256 in a repository whose IDs are 64
// digits long, else SHA-1.
func commitID(commit []byte, idLen int) string {
	obj := append([]byte("commit "+strconv.Itoa(len(commit))+"\x00"), commit...)
	if idLen == 2*sha256.Size {
		sum := sha256.Sum256(obj)
		return hex.EncodeToString(sum[:])
	}
	sum := sha1.Sum(obj)
	return hex.EncodeToString(sum[:])
}

// commitParents reads the parent lines, which directly follow the tree line.
func commitParents(commit []byte) []string {
	var parents []string
	for i, line := range strings.Split(string(commit), "\n") {
		if i == 0 {
			continue
		}
		p, ok := strings.CutPrefix(line, "parent ")
		if !ok {
			break
		}
		parents = append(parents, p)
	}
	return parents
}

// descends reports whether the commit id has old in its history, going by
// parents.
func descends(id, old string, parents map[string][]string) bool {
	seen := map[string]bool{}
	for todo := []string{id}; len(todo) > 0; {
		id, todo = todo[len(todo)-1], todo[:len(todo)-1]
		if id == old {
			return true
		}
		if !seen[id] {
			seen[id] = true
			todo = append(todo, parents[id]...)
		}
	}
	return false
}
