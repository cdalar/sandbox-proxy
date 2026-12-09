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
	// from a secret the sandbox never sees.
	Inject *Inject `yaml:"inject"`
	// GitHubRepos, if set, makes the proxy intercept TLS to Host and allow only
	// requests for these "owner/repo" names. Host must be api.github.com (REST)
	// or github.com (git over HTTPS); every other path on it is denied.
	GitHubRepos []string `yaml:"github_repos"`
}

// Intercepts reports whether the proxy must terminate TLS for this rule to
// see the requests inside. Rules that don't pass TLS through untouched.
func (r Rule) Intercepts() bool {
	return r.Inject != nil || len(r.GitHubRepos) > 0
}

// Inject sets one request header to Prefix + the secret, or, with BasicUser,
// sets Authorization to HTTP Basic auth of BasicUser and the secret (what git
// over HTTPS uses). The secret is read per request, so a rotated file is
// picked up without a restart.
type Inject struct {
	Header    string `yaml:"header"`
	BasicUser string `yaml:"basic_user"`
	Prefix    string `yaml:"prefix"`
	FromEnv   string `yaml:"from_env"`
	FromFile  string `yaml:"from_file"`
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
		if r.Inject != nil {
			if err := r.Inject.validate(); err != nil {
				return nil, fmt.Errorf("%s: allow[%d].inject: %w", path, i, err)
			}
		}
		if err := validateGitHubRepos(r); err != nil {
			return nil, fmt.Errorf("%s: allow[%d].github_repos: %w", path, i, err)
		}
		if r.Intercepts() && (c.CA.Cert == "" || c.CA.Key == "") {
			return nil, fmt.Errorf("%s: ca.cert and ca.key are required for inject and github_repos", path)
		}
	}
	return &c, nil
}

func validateGitHubRepos(r Rule) error {
	if len(r.GitHubRepos) == 0 {
		return nil
	}
	if h := strings.ToLower(r.Host); h != "api.github.com" && h != "github.com" {
		return fmt.Errorf("only supported for api.github.com and github.com, not %s", r.Host)
	}
	for _, repo := range r.GitHubRepos {
		parts := strings.Split(repo, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("%q is not owner/repo", repo)
		}
	}
	return nil
}

func (in *Inject) validate() error {
	if (in.Header == "") == (in.BasicUser == "") {
		return fmt.Errorf("set exactly one of header and basic_user")
	}
	if in.BasicUser != "" && in.Prefix != "" {
		return fmt.Errorf("prefix does not apply to basic_user")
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
