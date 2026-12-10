package config

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// AllSandboxes returns the sandboxes in the config file followed by those
// in SandboxesDir, in file name order. A file that does not parse, is
// invalid, or conflicts with a sandbox accepted before it (same id, shared
// source IP without tokens) is skipped and reported in errs; the others are
// still returned, so one bad file cannot take the rest down.
func (c *Config) AllSandboxes() (sbs []Sandbox, errs []error) {
	sbs = append(sbs, c.Sandboxes...)
	if c.SandboxesDir == "" {
		return sbs, nil
	}
	files, err := filepath.Glob(filepath.Join(c.SandboxesDir, "*.yaml"))
	if err != nil {
		return sbs, []error{err}
	}
	sort.Strings(files)
	for _, f := range files {
		sb, err := readSandbox(f)
		if err == nil {
			err = c.validateSandboxes(append(sbs[:len(sbs):len(sbs)], sb))
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		sbs = append(sbs, sb)
	}
	return sbs, errs
}

func readSandbox(path string) (Sandbox, error) {
	var sb Sandbox
	b, err := os.ReadFile(path)
	if err != nil {
		return sb, err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&sb); err != nil {
		return sb, fmt.Errorf("parse: %w", err)
	}
	return sb, nil
}

// WatchSandboxes calls apply with AllSandboxes now and again whenever a
// file in SandboxesDir is added, removed or changed, checking every
// interval until ctx is done. Errors from skipped files go to report.
func (c *Config) WatchSandboxes(ctx context.Context, interval time.Duration, apply func([]Sandbox), report func(error)) {
	last := "\x00" // never a real state, so the first check always applies
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if state := c.dirState(); state != last {
			last = state
			sbs, errs := c.AllSandboxes()
			for _, err := range errs {
				report(err)
			}
			apply(sbs)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// dirState summarizes the names, sizes and modification times of the
// sandbox files, so any change to the set or a file shows up as a change.
func (c *Config) dirState() string {
	if c.SandboxesDir == "" {
		return ""
	}
	files, _ := filepath.Glob(filepath.Join(c.SandboxesDir, "*.yaml"))
	sort.Strings(files)
	var b strings.Builder
	for _, f := range files {
		if st, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, "%s %d %d\n", f, st.Size(), st.ModTime().UnixNano())
		}
	}
	return b.String()
}
