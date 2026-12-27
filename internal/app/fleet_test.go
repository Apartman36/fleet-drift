package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

type failingRunner struct {
	err error
}

func (f *failingRunner) Collect(_ context.Context, _ []domain.Domain) (*domain.Snapshot, error) {
	return nil, f.err
}

func TestCheckFleetIsolatesHostErrorsAndFormatsProm(t *testing.T) {
	cleanInv := &domain.TargetInventory{
		Host: "db-01",
		Pkg:  &domain.PkgTarget{Packages: []domain.DeclaredPackage{{Name: "nginx", Version: "1.30"}}},
	}
	cleanSnap := &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Domains:       []domain.Domain{domain.DomainPkg},
		Pkg: &domain.PkgSnapshot{
			Packages: []domain.PkgActualPackage{{Name: "nginx", Version: "1.30", Status: "install ok installed"}},
		},
	}
	driftInv := &domain.TargetInventory{
		Host: "prod-01",
		Pkg:  &domain.PkgTarget{Packages: []domain.DeclaredPackage{{Name: "nginx", Version: "1.30"}}},
	}
	driftSnap := &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Domains:       []domain.Domain{domain.DomainPkg},
		Pkg: &domain.PkgSnapshot{
			Packages: []domain.PkgActualPackage{{Name: "nginx", Version: "1.29", Status: "install ok installed"}},
		},
	}

	jobs := []FleetHostJob{
		{Host: "prod-01", Inventory: driftInv, Runner: &staticRunner{snap: driftSnap}, Domains: []domain.Domain{domain.DomainPkg}},
		{Host: "dev-01", Inventory: cleanInv, Runner: &failingRunner{err: errors.New("ssh error postgres://u:SecretPass99@host/db")}, Domains: []domain.Domain{domain.DomainPkg}},
		{Host: "db-01", Inventory: cleanInv, Runner: &staticRunner{snap: cleanSnap}, Domains: []domain.Domain{domain.DomainPkg}},
	}

	fr, err := CheckFleet(context.Background(), jobs, 2)
	if err != nil {
		t.Fatalf("CheckFleet: %v", err)
	}
	if fr.TotalHosts != 3 || fr.SyncedHosts != 1 || fr.OutOfSyncHosts != 1 || fr.ErrorHosts != 1 {
		t.Fatalf("unexpected fleet counters: %+v", fr)
	}
	if fr.SyncStatus != domain.SyncOutOfSync || fr.HealthStatus != domain.HealthDegraded {
		t.Fatalf("unexpected fleet status: %s/%s", fr.SyncStatus, fr.HealthStatus)
	}
	text := FormatFleetReportText(fr)
	if strings.Contains(text, "SecretPass99") {
		t.Fatalf("fleet text output leaked secret: %s", text)
	}

	// Verify parent context cancellation aborts cleanly.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CheckFleet(canceledCtx, jobs, 2); err == nil {
		t.Fatalf("expected canceled parent context to return error")
	}

	// Verify Prometheus exposition formatting & escaping & single HELP/TYPE header per metric.
	fr.GeneratedAt = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	prom := FormatFleetReportProm(fr)
	for _, want := range []string{
		`fleet_drift_sync_status{host="db-01",domain="pkg"} 1`,
		`fleet_drift_sync_status{host="prod-01",domain="pkg"} 0`,
		`fleet_drift_health_status{host="db-01",domain="pkg"} 1`,
		`fleet_drift_diffs_total{host="prod-01",domain="pkg"} 1`,
		`fleet_drift_ignored_total{host="db-01",domain="pkg"} 0`,
		`fleet_drift_host_error{host="db-01"} 0`,
		`fleet_drift_host_error{host="dev-01"} 1`,
		`fleet_drift_last_run_timestamp_seconds{host="db-01"}`,
	} {
		if !strings.Contains(prom, want) {
			t.Errorf("prom output missing %q:\n%s", want, prom)
		}
	}
	if got := strings.Count(prom, "# TYPE fleet_drift_sync_status gauge"); got != 1 {
		t.Errorf("expected exactly 1 TYPE header for sync_status, got %d", got)
	}
	if got := escapePromLabel("a\\b\"c\nd"); got != `a\\b\"c\nd` {
		t.Errorf("escapePromLabel = %q, want %q", got, `a\\b\"c\nd`)
	}
	singleProm := FormatReportProm(fr.Hosts[0].Report)
	if !strings.Contains(singleProm, `fleet_drift_sync_status{host="db-01",domain="pkg"} 1`) {
		t.Errorf("FormatReportProm missing expected series:\n%s", singleProm)
	}
}
