// Package config loads the proxy's YAML configuration.
package config

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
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
	// Sandboxes are the clients the proxy serves, each with its own policy.
	// A client that matches none is refused.
	Sandboxes []Sandbox `yaml:"sandboxes"`
	// SandboxesDir, if set, holds one YAML file per extra sandbox (*.yaml),
	// re-read while running so sandboxes can come and go without a restart.
	// Write files atomically (write elsewhere, then rename into place).
	SandboxesDir string `yaml:"sandboxes_dir"`
	// UpstreamCA, if set, is a PEM file of extra root certificates the proxy
	// trusts, besides the system's, when it connects to an intercepted host:
	// for servers with certificates from an internal CA, such as an on-prem
	// Azure DevOps Server.
	UpstreamCA string `yaml:"upstream_ca"`
}

// Sandbox is one client (e.g. one microVM) and what it may reach. It is
// identified by SourceIP, Token or both; with both, both must match.
type Sandbox struct {
	// ID names the sandbox in the audit log.
	ID string `yaml:"id"`
	// SourceIP is the address its connections come from. Only trust it if
	// the host drops spoofed source addresses (e.g. per-tap firewall rules).
	SourceIP string `yaml:"source_ip"`
	// Token is the password the sandbox sends as HTTP Basic
	// Proxy-Authorization, e.g. HTTPS_PROXY=http://sandbox:TOKEN@host:3128.
	// The user name is ignored.
	Token *Source `yaml:"token"`
	// Allow lists the destinations it may reach. Everything else is denied.
	Allow []Rule `yaml:"allow"`
	// GoModules controls the default access to the Go module ecosystem
	// (see GoModuleHosts). Unset means enabled; set false to turn it off.
	// A rule in Allow for one of those hosts takes precedence.
	GoModules *bool `yaml:"go_modules"`
}

// GoModuleHosts are the hosts every sandbox may reach by default so that
// `go build` and `go mod download` work: the module proxy (also serves
// toolchain downloads) and the checksum database. TLS passes through them
// untouched.
var GoModuleHosts = []string{"proxy.golang.org", "sum.golang.org"}

// DefaultRules returns the rules a sandbox gets without asking for them.
func (s Sandbox) DefaultRules() []Rule {
	if s.GoModules != nil && !*s.GoModules {
		return nil
	}
	rules := make([]Rule, len(GoModuleHosts))
	for i, h := range GoModuleHosts {
		rules[i] = Rule{Host: h, Ports: []int{443}}
	}
	return rules
}

// CA holds the paths of the root certificate and key.
type CA struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// Rule allows one destination host.
type Rule struct {
	// Host is an exact hostname, matched case-insensitively.
	Host string `yaml:"host"`
	// Ports, if set, are the only ports of Host the rule allows; otherwise it
	// allows any. Set it for a host that also serves things the sandbox must
	// not reach, such as the proxy's own machine.
	Ports []int `yaml:"ports"`
	// Inject, if set, makes the proxy intercept TLS to Host and set a header
	// from a secret the sandbox never sees.
	Inject *Inject `yaml:"inject"`
	// GitHubRepos, if set, makes the proxy intercept TLS to Host and allow only
	// requests for these "owner/repo" names. Host must be api.github.com (REST)
	// or github.com (git over HTTPS); every other path on it is denied.
	GitHubRepos []string `yaml:"github_repos"`
	// AzureDevOpsRepos, if set, makes the proxy intercept TLS to Host and allow
	// only git and the REST API's git repository paths of these
	// repositories, each "collection/project/repo". The collection is the path
	// before the project: "DefaultCollection" or "tfs/DefaultCollection" on
	// Azure DevOps Server, the organization on dev.azure.com.
	AzureDevOpsRepos []string `yaml:"azure_devops_repos"`
}

// AllowsPort reports whether the rule covers port.
func (r Rule) AllowsPort(port string) bool {
	if len(r.Ports) == 0 {
		return true
	}
	n, err := strconv.Atoi(port)
	return err == nil && slices.Contains(r.Ports, n)
}

// Intercepts reports whether the proxy must terminate TLS for this rule to
// see the requests inside. Rules that don't pass TLS through untouched.
func (r Rule) Intercepts() bool {
	return r.Inject != nil || len(r.GitHubRepos) > 0 || len(r.AzureDevOpsRepos) > 0
}

// Inject sets one request header to Prefix + the secret, or, with BasicUser,
// sets Authorization to HTTP Basic auth of BasicUser and the secret (what git
// over HTTPS uses). The secret is read per request, so a rotated file is
// picked up without a restart.
type Inject struct {
	Header    string `yaml:"header"`
	BasicUser string `yaml:"basic_user"`
	Prefix    string `yaml:"prefix"`
	Source    `yaml:",inline"`
}

// Source is where a secret is read from: exactly one of an environment
// variable or a file.
type Source struct {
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
	if err := c.validateSandboxes(c.Sandboxes); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// validateSandboxes checks each sandbox and that together they can be told
// apart.
func (c *Config) validateSandboxes(sbs []Sandbox) error {
	ids := map[string]bool{}
	// Per source IP: how many sandboxes use it, and whether one of them has
	// no token. Such a sandbox matches every client on that IP, including
	// those meant for the others, so it must be the only one there.
	ipUsers, ipOnly := map[string]int{}, map[string]bool{}
	for _, sb := range sbs {
		if sb.ID == "" {
			return fmt.Errorf("every sandbox needs an id")
		}
		if ids[sb.ID] {
			return fmt.Errorf("duplicate sandbox id %q", sb.ID)
		}
		ids[sb.ID] = true
		if err := c.validateSandbox(sb); err != nil {
			return fmt.Errorf("sandbox %q: %w", sb.ID, err)
		}
		if sb.SourceIP != "" {
			ip := net.ParseIP(sb.SourceIP).String()
			ipUsers[ip]++
			ipOnly[ip] = ipOnly[ip] || sb.Token == nil
			if ipUsers[ip] > 1 && ipOnly[ip] {
				return fmt.Errorf("source_ip %s is shared by several sandboxes; each of them needs a token", ip)
			}
		}
	}
	return nil
}

func (c *Config) validateSandbox(sb Sandbox) error {
	if sb.SourceIP == "" && sb.Token == nil {
		return fmt.Errorf("set source_ip, token or both to identify it")
	}
	if sb.SourceIP != "" && net.ParseIP(sb.SourceIP) == nil {
		return fmt.Errorf("source_ip %q is not an IP address", sb.SourceIP)
	}
	if sb.Token != nil {
		if err := sb.Token.validate(); err != nil {
			return fmt.Errorf("token: %w", err)
		}
	}
	for i, r := range sb.Allow {
		if r.Host == "" {
			return fmt.Errorf("allow[%d].host is required", i)
		}
		for _, port := range r.Ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("allow[%d].ports: %d is not a port", i, port)
			}
		}
		if r.Inject != nil {
			if err := r.Inject.validate(); err != nil {
				return fmt.Errorf("allow[%d].inject: %w", i, err)
			}
		}
		if err := validateGitHubRepos(r); err != nil {
			return fmt.Errorf("allow[%d].github_repos: %w", i, err)
		}
		if err := validateAzureDevOpsRepos(r); err != nil {
			return fmt.Errorf("allow[%d].azure_devops_repos: %w", i, err)
		}
		if r.Intercepts() && (c.CA.Cert == "" || c.CA.Key == "") {
			return fmt.Errorf("ca.cert and ca.key are required for inject, github_repos and azure_devops_repos")
		}
	}
	return nil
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

func validateAzureDevOpsRepos(r Rule) error {
	if len(r.AzureDevOpsRepos) == 0 {
		return nil
	}
	if len(r.GitHubRepos) > 0 {
		return fmt.Errorf("a rule can't have both github_repos and azure_devops_repos")
	}
	for _, repo := range r.AzureDevOpsRepos {
		parts := strings.Split(repo, "/")
		if len(parts) < 3 || slices.Contains(parts, "") {
			return fmt.Errorf("%q is not collection/project/repo", repo)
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
	return in.Source.validate()
}

func (s *Source) validate() error {
	if (s.FromEnv == "") == (s.FromFile == "") {
		return fmt.Errorf("set exactly one of from_env and from_file")
	}
	// Fail at start, not on the first request, when the secret is missing.
	_, err := s.Secret()
	return err
}

// Secret reads the secret's current value.
func (s *Source) Secret() (string, error) {
	if s.FromEnv != "" {
		v, ok := os.LookupEnv(s.FromEnv)
		if !ok || v == "" {
			return "", fmt.Errorf("environment variable %s is not set", s.FromEnv)
		}
		return v, nil
	}
	b, err := os.ReadFile(s.FromFile)
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s is empty", s.FromFile)
	}
	return v, nil
}
