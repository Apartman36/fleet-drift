package domain

import "testing"

func TestFleetReportComputeTotals(t *testing.T) {
	empty := &FleetReport{}
	empty.ComputeTotals()
	if empty.SyncStatus != SyncUnknown || empty.HealthStatus != HealthUnknown || empty.TotalHosts != 0 {
		t.Fatalf("empty fleet = %+v, want Unknown/Unknown", empty)
	}

	// All synced/healthy, unsorted input becomes sorted.
	synced := &FleetReport{
		Hosts: []HostReport{
			{Host: "prod-01", Report: &Report{Domains: []DomainResult{{Domain: DomainPkg, Matched: 1}}}},
			{Host: "db-01", Report: &Report{Domains: []DomainResult{{Domain: DomainPkg, Matched: 2, IgnoredDiffs: []Diff{{Status: "drifted"}}}}}},
		},
	}
	synced.ComputeTotals()
	if synced.Hosts[0].Host != "db-01" || synced.Hosts[1].Host != "prod-01" {
		t.Fatalf("hosts not sorted: %v, %v", synced.Hosts[0].Host, synced.Hosts[1].Host)
	}
	if synced.SyncStatus != SyncSynced || synced.HealthStatus != HealthHealthy || synced.SyncedHosts != 2 || synced.TotalIgnored != 1 {
		t.Fatalf("unexpected synced fleet totals: %+v", synced)
	}

	// Error + Synced => Unknown/Degraded, ErrorHosts=1, secret redacted.
	withErr := &FleetReport{
		Hosts: []HostReport{
			{Host: "db-01", Report: &Report{Domains: []DomainResult{{Domain: DomainPkg, Matched: 1}}}},
			{Host: "dev-01", Error: "ssh failed: postgres://u:SuperSecret9@host/db"},
		},
	}
	withErr.ComputeTotals()
	if withErr.SyncStatus != SyncUnknown || withErr.HealthStatus != HealthDegraded || withErr.ErrorHosts != 1 || withErr.SyncedHosts != 1 {
		t.Fatalf("unexpected error fleet totals: %+v", withErr)
	}
	if HasSecret(withErr.Hosts[1].Error) {
		t.Fatalf("host error leaked secret: %q", withErr.Hosts[1].Error)
	}

	// OutOfSync + Error => OutOfSync/Degraded.
	driftDom := DomainResult{Domain: DomainPkg}
	addDiff(&driftDom, "packages", "nginx", "version", "drifted", "1.30", "1.29")
	mixed := &FleetReport{
		Hosts: []HostReport{
			{Host: "db-01", Report: &Report{Domains: []DomainResult{driftDom}}},
			{Host: "dev-01", Error: "connection refused"},
		},
	}
	mixed.ComputeTotals()
	if mixed.SyncStatus != SyncOutOfSync || mixed.HealthStatus != HealthDegraded || mixed.OutOfSyncHosts != 1 || mixed.ErrorHosts != 1 || mixed.TotalDiffs != 1 {
		t.Fatalf("unexpected mixed fleet totals: %+v", mixed)
	}
}
