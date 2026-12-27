package domain

import (
	"testing"
	"time"
)

func TestIgnoreRulesActiveExpiredAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	t.Run("active_ignore_suppresses_and_stays_visible", func(t *testing.T) {
		res := &DomainResult{Domain: DomainPkg}
		addDiff(res, "packages", "alloy", "version", "drifted", "1.23.0-1", "1.22.0-1")

		rules := []IgnoreRule{
			{
				Key:     "pkg/packages/alloy",
				Field:   "version",
				Reason:  "pinned during migration window",
				Expires: "2026-12-27", // inclusive end-of-day UTC
			},
		}
		ApplyIgnores(now, rules, res)

		if res.SyncStatus != SyncSynced {
			t.Fatalf("SyncStatus = %s, want Synced", res.SyncStatus)
		}
		if res.HealthStatus != HealthHealthy {
			t.Fatalf("HealthStatus = %s, want Healthy", res.HealthStatus)
		}
		if res.Ignored != 1 || len(res.IgnoredDiffs) != 1 {
			t.Fatalf("Ignored = %d (len=%d), want 1", res.Ignored, len(res.IgnoredDiffs))
		}
		if res.Drifted != 0 || res.Missing != 0 || len(res.Diffs) != 0 {
			t.Fatalf("expected 0 active diffs, got drifted=%d missing=%d diffs=%+v", res.Drifted, res.Missing, res.Diffs)
		}
		if res.IgnoredDiffs[0].Key.String() != "pkg/packages/alloy" {
			t.Fatalf("ResourceKey = %q, want pkg/packages/alloy", res.IgnoredDiffs[0].Key.String())
		}
	})

	t.Run("wildcard_prefix_active_ignore", func(t *testing.T) {
		res := &DomainResult{Domain: DomainHostTopology}
		addDiff(res, "listeners", "loopback:127.0.0.1:18080", "present", "unexpected", "<absent>", "ssh")
		rules := []IgnoreRule{
			{
				Key:     "host_topology/listeners/loopback:*",
				Reason:  "temporary SSH tunnel",
				Expires: "2027-01-10",
			},
		}
		ApplyIgnores(now, rules, res)
		if res.SyncStatus != SyncSynced || res.Ignored != 1 || len(res.Diffs) != 0 {
			t.Fatalf("wildcard ignore failed: %+v", res)
		}
	})

	t.Run("bare_wildcard_cannot_suppress_policy_or_expired_ignore", func(t *testing.T) {
		res := &DomainResult{Domain: DomainPkg}
		addDiff(res, "apt_pins", "rogue.pref", "policy", "policy_violation", "valid", "bad")
		rules := []IgnoreRule{
			{Key: "*", Reason: "catch-all", Expires: "2027-12-31"},
			{Key: "pkg/*", Reason: "domain catch-all", Expires: "2027-12-31"},
			{Key: "pkg/packages/*", Reason: "kind catch-all", Expires: "2027-12-31"},
			{Key: "pkg/ignore_rule/pkg/packages/old", Field: "expires", Reason: "swallow expired", Expires: "2027-12-31"},
			{Key: "pkg/packages/old", Reason: "expired exception", Expires: "2026-12-20"},
		}
		ApplyIgnores(now, rules, res)
		if res.SyncStatus != SyncOutOfSync || res.HealthStatus != HealthDegraded {
			t.Fatalf("expected OutOfSync/Degraded, got sync=%s health=%s diffs=%+v", res.SyncStatus, res.HealthStatus, res.Diffs)
		}
		if res.Ignored != 0 {
			t.Fatalf("expected 0 ignored diffs, got %d (%+v)", res.Ignored, res.IgnoredDiffs)
		}
		foundExpired := false
		for _, d := range res.Diffs {
			if d.Status == "expired_ignore" {
				foundExpired = true
			}
		}
		if !foundExpired {
			t.Fatalf("active rule swallowed expired_ignore: %+v", res.Diffs)
		}
	})

	t.Run("expired_ignore_turns_degraded_and_dedups_by_key_field_expires", func(t *testing.T) {
		res := &DomainResult{Domain: DomainPkg}
		addDiff(res, "packages", "alloy", "version", "drifted", "1.23.0-1", "1.22.0-1")

		rules := []IgnoreRule{
			{Key: "pkg/packages/alloy", Field: "version", Reason: "old 1", Expires: "2026-12-26"},
			{Key: "pkg/packages/alloy", Field: "version", Reason: "dup 1", Expires: "2026-12-26"},
			{Key: "pkg/packages/alloy", Field: "source", Reason: "diff field", Expires: "2026-12-26"},
		}
		ApplyIgnores(now, rules, res)

		if res.SyncStatus != SyncOutOfSync || res.HealthStatus != HealthDegraded {
			t.Fatalf("expected OutOfSync/Degraded, got %s/%s", res.SyncStatus, res.HealthStatus)
		}
		if res.Ignored != 0 || len(res.IgnoredDiffs) != 0 {
			t.Fatalf("expired rule must not suppress diffs, got ignored=%d", res.Ignored)
		}
		expiredCount := 0
		for _, d := range res.Diffs {
			if d.Status == "expired_ignore" {
				expiredCount++
			}
		}
		if expiredCount != 2 {
			t.Fatalf("expected 2 deduplicated expired_ignore diffs, got %d: %+v", expiredCount, res.Diffs)
		}
	})

	t.Run("validate_rejects_bad_keys_typo_domain_missing_reason_and_bad_expires", func(t *testing.T) {
		bad := []IgnoreRule{
			{Key: "", Reason: "r", Expires: "2027-01-01"},
			{Key: "*", Reason: "r", Expires: "2027-01-01"},
			{Key: "pkg/*", Reason: "r", Expires: "2027-01-01"},
			{Key: "pkg/packages/*", Reason: "r", Expires: "2027-01-01"},
			{Key: "pakg/packages/alloy", Reason: "typo domain", Expires: "2027-01-01"},
			{Key: "pkg/packages/a", Reason: "   ", Expires: "2027-01-01"},
			{Key: "pkg/packages/b", Reason: "r", Expires: ""},
			{Key: "pkg/packages/c", Reason: "r", Expires: "2027-13-45"},
		}
		issues := ValidateIgnoreRules(bad)
		if len(issues) != 8 {
			t.Fatalf("expected 8 validation issues, got %d: %v", len(issues), issues)
		}
	})
}
