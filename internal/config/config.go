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
	// CA is the root used to intercept TLS. Required when any rule injects a
	// credential; created on first start if neither file exists.
	CA CA `yaml:"ca"`
	// Allow lists the destinations clients may reach. Everything else is denied.
	Allow []Rule `yaml:"allow"`
}

// CA holds the paths of the root certificate and key.
type CA struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// Rule allows one destination host.
type Rule struct {
	// Host is an exact hostname, matched case-insensitively and on any port.
	Host string `yaml:"host"`
	// Inject, if set, makes the proxy intercept TLS to Host and set a header
	// from a secret the sandbox never sees. Without it, TLS passes through.
	Inject *Inject `yaml:"inject"`
}

// Inject sets one request header to Prefix + the secret. The secret is read
// per request, so a rotated file is picked up without a restart.
type Inject struct {
	Header   string `yaml:"header"`
	Prefix   string `yaml:"prefix"`
	FromEnv  string `yaml:"from_env"`
	FromFile string `yaml:"from_file"`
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
		if r.Inject == nil {
			continue
		}
		if err := r.Inject.validate(); err != nil {
			return nil, fmt.Errorf("%s: allow[%d].inject: %w", path, i, err)
		}
		if c.CA.Cert == "" || c.CA.Key == "" {
			return nil, fmt.Errorf("%s: ca.cert and ca.key are required to inject credentials", path)
		}
	}
	return &c, nil
}

func (in *Inject) validate() error {
	if in.Header == "" {
		return fmt.Errorf("header is required")
	}
	if (in.FromEnv == "") == (in.FromFile == "") {
		return fmt.Errorf("set exactly one of from_env and from_file")
	}
	// Fail at start, not on the first request, when the secret is missing.
	_, err := in.Secret()
	return err
}

// Secret reads the credential's current value.
func (in *Inject) Secret() (string, error) {
	if in.FromEnv != "" {
		v, ok := os.LookupEnv(in.FromEnv)
		if !ok || v == "" {
			return "", fmt.Errorf("environment variable %s is not set", in.FromEnv)
		}
		return v, nil
	}
	b, err := os.ReadFile(in.FromFile)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s is empty", in.FromFile)
	}
	return v, nil
}
