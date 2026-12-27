package domain

import (
	"testing"
	"time"
)

func validCaddyTarget() *CaddyTarget {
	return &CaddyTarget{
		ConfDir:    "/srv/caddy",
		MainConfig: "/srv/caddy/Caddyfile",
		ManagedFiles: []CaddyFileTarget{
			{
				Dest:           "/srv/caddy/Caddyfile",
				Owner:          "root",
				Group:          "root",
				Mode:           "0644",
				ExpectedSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
			{
				Dest:           "/srv/caddy/hosts.caddyfile",
				Owner:          "root",
				Group:          "root",
				Mode:           "0644",
				ExpectedSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			},
		},
		TLSCerts: []TLSCertTarget{
			{Path: "/etc/ssl/certs/edge.crt", WarnDays: 14},
		},
	}
}

func TestValidateCaddySafetyRules(t *testing.T) {
	if issues := ValidateCaddy(validCaddyTarget()); len(issues) != 0 {
		t.Fatalf("expected clean caddy target, got %v", issues)
	}

	// Reject forbidden extensions (.key, .pem, .p12, .pfx, .bak) and traversal.
	for _, badDest := range []string{
		"/srv/caddy/site.key",
		"/srv/caddy/site.pem",
		"/srv/caddy/site.p12",
		"/srv/caddy/site.pfx",
		"/srv/caddy/Caddyfile.bak",
		"/srv/caddy/tls/edge.crt",
		"/srv/caddy/../etc/Caddyfile",
	} {
		tgt := validCaddyTarget()
		tgt.ManagedFiles = append(tgt.ManagedFiles, CaddyFileTarget{
			Dest: badDest, Owner: "root", Group: "root", Mode: "0644",
		})
		if issues := ValidateCaddy(tgt); len(issues) == 0 {
			t.Errorf("expected caddy managed_files dest %q to be rejected", badDest)
		}
	}

	// Reject private key in tls_certs.
	badCert := validCaddyTarget()
	badCert.TLSCerts = []TLSCertTarget{{Path: "/etc/ssl/private/edge.key", WarnDays: 14}}
	if issues := ValidateCaddy(badCert); len(issues) == 0 {
		t.Fatal("expected .key in tls_certs to be rejected")
	}

	// Reject shell binary and non-caddy binaries in validate_cmd.
	for _, badBin := range [][]string{
		{"/bin/sh", "-c", "caddy validate"},
		{"/usr/bin/env", "caddy", "validate"},
		{"/usr/bin/python3", "-c", "print(1)"},
		{"/tmp/../usr/bin/caddy", "validate"},
		{"sub/caddy", "validate"},
	} {
		badCmd := validCaddyTarget()
		badCmd.ValidateCmd = badBin
		if issues := ValidateCaddy(badCmd); len(issues) == 0 {
			t.Errorf("expected validate_cmd %v to be rejected", badBin)
		}
	}
	okCmd := validCaddyTarget()
	okCmd.ValidateCmd = []string{"/usr/bin/caddy", "validate", "--config", "/srv/caddy/Caddyfile"}
	if issues := ValidateCaddy(okCmd); len(issues) != 0 {
		t.Fatalf("expected /usr/bin/caddy validate_cmd to pass, got %v", issues)
	}
}

func TestCompareCaddyValidateAndTLSExpiry(t *testing.T) {
	target := validCaddyTarget()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	// Missing snapshot -> SyncUnknown / HealthUnknown.
	unk := CompareCaddyAt(target, nil, now)
	if unk.SyncStatus != SyncUnknown || unk.HealthStatus != HealthUnknown {
		t.Fatalf("expected Unknown/Unknown, got %s/%s", unk.SyncStatus, unk.HealthStatus)
	}

	rcOK := 0
	daysOK := 30
	cleanSnap := &CaddySnapshot{
		ValidateRC:     &rcOK,
		ValidateOutput: "Valid configuration",
		Files: map[string]CaddyFileActual{
			"/srv/caddy/Caddyfile":       {Path: "/srv/caddy/Caddyfile", Owner: "root", Group: "root", Mode: "644", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			"/srv/caddy/hosts.caddyfile": {Path: "/srv/caddy/hosts.caddyfile", Owner: "root", Group: "root", Mode: "644", SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		},
		TLSCerts: map[string]TLSCertActual{
			"/etc/ssl/certs/edge.crt": {Path: "/etc/ssl/certs/edge.crt", DaysRemaining: &daysOK},
		},
	}
	cleanRes := CompareCaddyAt(target, cleanSnap, now)
	if cleanRes.SyncStatus != SyncSynced || cleanRes.HealthStatus != HealthHealthy || cleanRes.HasDrift() {
		t.Fatalf("expected Synced/Healthy, got %+v", cleanRes)
	}

	// Non-zero validate exit code -> HealthDegraded + OutOfSync.
	rcBad := 1
	badValidate := *cleanSnap
	badValidate.ValidateRC = &rcBad
	badValidate.ValidateOutput = "Error: adapting config"
	resBad := CompareCaddyAt(target, &badValidate, now)
	if resBad.HealthStatus != HealthDegraded || resBad.SyncStatus != SyncOutOfSync {
		t.Fatalf("expected Degraded/OutOfSync on validate failure, got %s/%s", resBad.SyncStatus, resBad.HealthStatus)
	}

	// Expiring TLS cert (< WarnDays) -> HealthDegraded (unhealthy).
	daysSoon := 7
	expiring := *cleanSnap
	expiring.TLSCerts = map[string]TLSCertActual{
		"/etc/ssl/certs/edge.crt": {Path: "/etc/ssl/certs/edge.crt", DaysRemaining: &daysSoon},
	}
	resExp := CompareCaddyAt(target, &expiring, now)
	if resExp.HealthStatus != HealthDegraded || len(resExp.Diffs) != 1 || resExp.Diffs[0].Status != "unhealthy" {
		t.Fatalf("expected Degraded/unhealthy for expiring cert, got %+v", resExp)
	}

	// Expired TLS cert via NotAfter string (<= 0 days) -> HealthDegraded (failed).
	expired := *cleanSnap
	expired.TLSCerts = map[string]TLSCertActual{
		"/etc/ssl/certs/edge.crt": {Path: "/etc/ssl/certs/edge.crt", NotAfter: "notAfter=Dec 26 12:00:00 2026 GMT"},
	}
	resDead := CompareCaddyAt(target, &expired, now)
	if resDead.HealthStatus != HealthDegraded || len(resDead.Diffs) != 1 || resDead.Diffs[0].Status != "failed" {
		t.Fatalf("expected Degraded/failed for expired cert, got %+v", resDead)
	}

	// SHA-256 mismatch -> OutOfSync.
	shaDrift := *cleanSnap
	shaDrift.Files = map[string]CaddyFileActual{
		"/srv/caddy/Caddyfile":       {Path: "/srv/caddy/Caddyfile", Owner: "root", Group: "root", Mode: "644", SHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
		"/srv/caddy/hosts.caddyfile": {Path: "/srv/caddy/hosts.caddyfile", Owner: "root", Group: "root", Mode: "644", SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
	}
	resSHA := CompareCaddyAt(target, &shaDrift, now)
	if resSHA.SyncStatus != SyncOutOfSync || resSHA.HealthStatus != HealthHealthy {
		t.Fatalf("expected OutOfSync/Healthy for SHA mismatch, got %s/%s", resSHA.SyncStatus, resSHA.HealthStatus)
	}
}
