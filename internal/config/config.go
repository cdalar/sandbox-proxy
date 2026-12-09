// Package config loads the proxy's YAML configuration.
package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the top-level configuration file.
type Config struct {
	// Listen is the address the proxy accepts clients on, e.g. "10.0.0.1:3128".
	Listen string `yaml:"listen"`
	// AuditLog is the JSONL file every decision is appended to. Empty means stderr.
	AuditLog string `yaml:"audit_log"`
	// Allow lists the destinations clients may reach. Everything else is denied.
	Allow []Rule `yaml:"allow"`
}

// Rule allows one destination host.
type Rule struct {
	// Host is an exact hostname, matched case-insensitively and on any port.
	Host string `yaml:"host"`
}

// Load reads and validates the configuration at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true) // a typo in a security policy must fail, not be ignored
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Listen == "" {
		return nil, fmt.Errorf("%s: listen is required", path)
	}
	for i, r := range c.Allow {
		if r.Host == "" {
			return nil, fmt.Errorf("%s: allow[%d].host is required", path, i)
		}
	}
	return &c, nil
}
