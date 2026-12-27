package app

import (
	"context"
	"strings"
	"testing"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

type staticRunner struct {
	snap *domain.Snapshot
}

func (s *staticRunner) Collect(_ context.Context, _ []domain.Domain) (*domain.Snapshot, error) {
	return s.snap, nil
}

func TestCheckConcurrentAllDomainsAndRedacts(t *testing.T) {
	inv := &domain.TargetInventory{
		Host: "test-host",
		Pkg: &domain.PkgTarget{
			Packages: []domain.DeclaredPackage{{Name: "pgbouncer", Version: "1.26.2"}},
		},
		Systemd: &domain.SystemdTarget{},
		Docker:  &domain.DockerTarget{},
	}
	snap := &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Domains:       domain.AllDomains(),
		Pkg: &domain.PkgSnapshot{
			Packages: []domain.PkgActualPackage{{
				Name:    "pgbouncer",
				Version: "postgres://user:LeakMe999@db/main",
				Status:  "install ok installed",
			}},
		},
		Systemd: &domain.SystemdSnapshot{},
		Docker:  &domain.DockerSnapshot{},
	}

	report, err := Check(context.Background(), inv, &staticRunner{snap: snap}, domain.AllDomains())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !report.HasDrift() || report.TotalDiffs != 1 {
		t.Fatalf("expected 1 diff, got %+v", report)
	}
	text := FormatReportText(report)
	if strings.Contains(text, "LeakMe999") {
		t.Fatalf("report leaked secret: %s", text)
	}

	// B-3: expired ignore rule targeting systemd must surface even when checking only --domain pkg.
	invSingle := &domain.TargetInventory{
		Host: "test-host",
		Pkg:  &domain.PkgTarget{Packages: []domain.DeclaredPackage{{Name: "pgbouncer", Version: "1.26.2"}}},
		Ignores: []domain.IgnoreRule{
			{Key: "systemd/units/old.service", Reason: "expired", Expires: "2020-01-01"},
		},
	}
	snapClean := &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Domains:       []domain.Domain{domain.DomainPkg},
		Pkg: &domain.PkgSnapshot{
			Packages: []domain.PkgActualPackage{{Name: "pgbouncer", Version: "1.26.2", Status: "install ok installed"}},
		},
	}
	singleReport, err := Check(context.Background(), invSingle, &staticRunner{snap: snapClean}, []domain.Domain{domain.DomainPkg})
	if err != nil {
		t.Fatalf("Check single domain: %v", err)
	}
	if singleReport.HealthStatus != domain.HealthDegraded || !singleReport.HasDrift() {
		t.Fatalf("expected expired cross-domain ignore to degrade report, got %+v", singleReport)
	}
}
