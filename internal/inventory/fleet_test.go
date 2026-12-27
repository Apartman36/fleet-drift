package inventory

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

func TestLoadFleetValidationAndRelativePaths(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "fleet.yml")
	validYAML := `
hosts:
  - name: db-01
    ssh: ci-drift@db-01
    profile: /etc/fleet-drift/db-01.yml
    inventory: host_vars/db-01.yml
    host_topology: topo/db-01.yml
    server_configs: sc/db-01.yml
    domains: [pkg, systemd, pkg]
    timeout: 45s
  - name: dev-01
    snapshot: snapshots/dev-01.json
    inventory: /abs/dev-01.yml
    docker_inventory: host_vars/dev-01-containers.yml
`
	if err := os.WriteFile(validPath, []byte(validYAML), 0o600); err != nil {
		t.Fatalf("write valid fleet: %v", err)
	}
	cfg, err := LoadFleet(validPath)
	if err != nil {
		t.Fatalf("LoadFleet valid: %v", err)
	}
	if cfg.Concurrency != DefaultFleetConcurrency {
		t.Fatalf("concurrency = %d, want default %d", cfg.Concurrency, DefaultFleetConcurrency)
	}
	if len(cfg.Hosts) != 2 {
		t.Fatalf("hosts = %d, want 2", len(cfg.Hosts))
	}
	h0 := cfg.Hosts[0]
	if h0.Inventory != filepath.Join(dir, "host_vars/db-01.yml") ||
		h0.HostTopology != filepath.Join(dir, "topo/db-01.yml") ||
		h0.ServerConfigs != filepath.Join(dir, "sc/db-01.yml") ||
		h0.Profile != "/etc/fleet-drift/db-01.yml" ||
		h0.ParsedTimeout != 45*time.Second ||
		len(h0.ParsedDomains) != 2 {
		t.Fatalf("unexpected resolved host[0]: %+v", h0)
	}
	h1 := cfg.Hosts[1]
	if h1.Snapshot != filepath.Join(dir, "snapshots/dev-01.json") ||
		h1.Inventory != "/abs/dev-01.yml" ||
		h1.DockerInventory != filepath.Join(dir, "host_vars/dev-01-containers.yml") ||
		len(h1.ParsedDomains) != len(domain.AllDomains()) {
		t.Fatalf("unexpected resolved host[1]: %+v", h1)
	}

	cases := []struct {
		name string
		body string
	}{
		{"unknown_field", "extra: true\nhosts:\n  - name: a\n    ssh: a\n    inventory: a.yml\n"},
		{"empty_hosts", "hosts: []\n"},
		{"negative_concurrency", "concurrency: -1\nhosts:\n  - name: a\n    ssh: a\n    inventory: a.yml\n"},
		{"too_high_concurrency", "concurrency: 33\nhosts:\n  - name: a\n    ssh: a\n    inventory: a.yml\n"},
		{"duplicate_name", "hosts:\n  - name: a\n    ssh: a\n    inventory: a.yml\n  - name: a\n    ssh: b\n    inventory: b.yml\n"},
		{"missing_inventory", "hosts:\n  - name: a\n    ssh: a\n"},
		{"both_ssh_and_snapshot", "hosts:\n  - name: a\n    ssh: a\n    snapshot: s.json\n    inventory: a.yml\n"},
		{"neither_ssh_nor_snapshot", "hosts:\n  - name: a\n    inventory: a.yml\n"},
		{"bad_domain", "hosts:\n  - name: a\n    ssh: a\n    inventory: a.yml\n    domains: [bogus]\n"},
		{"bad_timeout", "hosts:\n  - name: a\n    ssh: a\n    inventory: a.yml\n    timeout: 0s\n"},
		{"profile_with_snapshot", "hosts:\n  - name: a\n    snapshot: s.json\n    profile: /etc/fleet-drift/a.yml\n    inventory: a.yml\n"},
		{"trailing_doc", "hosts:\n  - name: a\n    ssh: a\n    inventory: a.yml\n---\nfoo: bar\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yml")
			if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			if _, err := LoadFleet(p); err == nil {
				t.Fatalf("expected LoadFleet(%s) to fail", tc.name)
			}
		})
	}
}
