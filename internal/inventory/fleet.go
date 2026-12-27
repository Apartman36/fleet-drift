package inventory

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

const (
	// DefaultFleetConcurrency is used when FleetConfig.Concurrency is omitted or 0.
	DefaultFleetConcurrency = 4
	// MaxFleetConcurrency bounds parallel host connections in fleet mode.
	MaxFleetConcurrency = 32
)

// FleetConfig defines a multi-host fleet drift manifest loaded from YAML.
type FleetConfig struct {
	Concurrency int             `yaml:"concurrency"`
	Hosts       []FleetHostSpec `yaml:"hosts"`
}

// FleetHostSpec configures drift collection and inventory inputs for one host.
type FleetHostSpec struct {
	Name            string          `yaml:"name"`
	SSH             string          `yaml:"ssh"`
	Snapshot        string          `yaml:"snapshot"`
	Profile         string          `yaml:"profile"`
	CollectorBin    string          `yaml:"collector_bin"`
	Inventory       string          `yaml:"inventory"`
	HostTopology    string          `yaml:"host_topology"`
	DockerInventory string          `yaml:"docker_inventory"`
	ServerConfigs   string          `yaml:"server_configs"`
	Domains         []string        `yaml:"domains"`
	Timeout         string          `yaml:"timeout"`
	ParsedDomains   []domain.Domain `yaml:"-"`
	ParsedTimeout   time.Duration   `yaml:"-"`
}

// LoadFleet strictly parses and validates a fleet manifest YAML file.
// Relative snapshot/inventory/host_topology/docker_inventory/server_configs paths are resolved against
// the directory containing fleetPath.
func LoadFleet(fleetPath string) (*FleetConfig, error) {
	if strings.TrimSpace(fleetPath) == "" {
		return nil, fmt.Errorf("fleet config path is required")
	}
	data, err := os.ReadFile(fleetPath)
	if err != nil {
		return nil, fmt.Errorf("read fleet config %q: %w", fleetPath, err)
	}

	var cfg FleetConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse fleet config %q: %w", fleetPath, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("parse fleet config %q: unexpected trailing YAML document", fleetPath)
	}

	if cfg.Concurrency < 0 || cfg.Concurrency > MaxFleetConcurrency {
		return nil, fmt.Errorf("fleet concurrency must be in 0..%d, got %d", MaxFleetConcurrency, cfg.Concurrency)
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = DefaultFleetConcurrency
	}
	if len(cfg.Hosts) == 0 {
		return nil, fmt.Errorf("fleet config %q: at least one host is required", fleetPath)
	}

	baseDir := filepath.Dir(fleetPath)
	seenNames := make(map[string]bool, len(cfg.Hosts))
	for i := range cfg.Hosts {
		h := &cfg.Hosts[i]
		h.Name = strings.TrimSpace(h.Name)
		h.SSH = strings.TrimSpace(h.SSH)
		h.Snapshot = strings.TrimSpace(h.Snapshot)
		h.Profile = strings.TrimSpace(h.Profile)
		h.CollectorBin = strings.TrimSpace(h.CollectorBin)
		h.Inventory = strings.TrimSpace(h.Inventory)
		h.HostTopology = strings.TrimSpace(h.HostTopology)
		h.DockerInventory = strings.TrimSpace(h.DockerInventory)
		h.ServerConfigs = strings.TrimSpace(h.ServerConfigs)
		h.Timeout = strings.TrimSpace(h.Timeout)

		if h.Name == "" {
			return nil, fmt.Errorf("fleet hosts[%d]: name must be non-empty", i)
		}
		if seenNames[h.Name] {
			return nil, fmt.Errorf("fleet hosts[%d]: duplicate host name %q", i, h.Name)
		}
		seenNames[h.Name] = true

		if h.Inventory == "" {
			return nil, fmt.Errorf("fleet host %q: inventory path is required", h.Name)
		}
		if (h.SSH == "" && h.Snapshot == "") || (h.SSH != "" && h.Snapshot != "") {
			return nil, fmt.Errorf("fleet host %q: exactly one of ssh or snapshot is required", h.Name)
		}
		if h.Profile != "" && h.Snapshot != "" {
			return nil, fmt.Errorf("fleet host %q: profile is only valid with ssh", h.Name)
		}

		if len(h.Domains) == 0 {
			h.ParsedDomains = domain.AllDomains()
		} else {
			seenDom := make(map[domain.Domain]bool, len(h.Domains))
			parsed := make([]domain.Domain, 0, len(h.Domains))
			for _, rawDom := range h.Domains {
				d, err := domain.ParseDomain(rawDom)
				if err != nil {
					return nil, fmt.Errorf("fleet host %q: %w", h.Name, err)
				}
				if !seenDom[d] {
					seenDom[d] = true
					parsed = append(parsed, d)
				}
			}
			h.ParsedDomains = parsed
		}

		if h.Timeout != "" {
			dur, err := time.ParseDuration(h.Timeout)
			if err != nil {
				return nil, fmt.Errorf("fleet host %q: invalid timeout %q: %w", h.Name, h.Timeout, err)
			}
			if dur <= 0 {
				return nil, fmt.Errorf("fleet host %q: timeout must be positive, got %q", h.Name, h.Timeout)
			}
			h.ParsedTimeout = dur
		}

		h.Inventory = resolveRelative(baseDir, h.Inventory)
		h.Snapshot = resolveRelative(baseDir, h.Snapshot)
		h.HostTopology = resolveRelative(baseDir, h.HostTopology)
		h.DockerInventory = resolveRelative(baseDir, h.DockerInventory)
		h.ServerConfigs = resolveRelative(baseDir, h.ServerConfigs)
	}
	return &cfg, nil
}

func resolveRelative(baseDir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}
