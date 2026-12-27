package domain

import (
	"strings"
	"testing"
)

func validPGTarget() *PostgresTarget {
	return &PostgresTarget{
		Clusters: []PostgresClusterTarget{
			{
				Name:          "main",
				PGVersion:     18,
				Port:          5432,
				ServiceName:   "postgresql@18-main.service",
				DataDirectory: "/var/lib/postgresql/18/main",
				ConfDropins: []PGConfDropin{
					{
						Filename: "50-prod.conf",
						Settings: map[string]string{
							"shared_buffers":      "16GB",
							"synchronous_commit":  "on",
							"checkpoint_timeout":  "15min",
							"password_encryption": "scram-sha-256",
							"archive_command":     "pgbackrest --stanza=main archive-push %p",
							"ssl_key_file":        "/etc/postgresql/18/main/tls/server.key",
						},
					},
				},
				HBARules: []PGHBARule{
					{Type: "local", Database: "all", User: "postgres", Method: "peer"},
					{Type: "hostssl", Database: "app_db", User: "app_rw", Address: "192.0.2.10/32", Method: "scram-sha-256"},
				},
				ExpectedSuperusers: []string{"postgres"},
				RoleConfigs: map[string]map[string]string{
					"app_ro": {"default_transaction_read_only": "on", "statement_timeout": "30s"},
				},
				ForbiddenRoleGrants: []string{"pg_execute_server_program", "pg_write_all_data"},
				ExpectedRoleGrants:  map[string][]string{"pg_read_all_data": {"app_ro"}},
			},
		},
	}
}

func TestPostgresValidationAndRedMutations(t *testing.T) {
	if issues := ValidatePostgres(validPGTarget()); len(issues) != 0 {
		t.Fatalf("expected valid PG target to pass, got %v", issues)
	}

	t.Run("reject_inline_secret_key", func(t *testing.T) {
		tgt := validPGTarget()
		tgt.Clusters[0].ConfDropins[0].Settings["password"] = "hunt3r2"
		if issues := ValidatePostgres(tgt); len(issues) == 0 {
			t.Fatal("expected inline password key to fail validation")
		}
	})

	t.Run("reject_scram_verifier_value", func(t *testing.T) {
		tgt := validPGTarget()
		tgt.Clusters[0].ConfDropins[0].Settings["log_line_prefix"] = "SCRAM-SHA-256$4096:abc$def:ghi"
		if issues := ValidatePostgres(tgt); len(issues) == 0 {
			t.Fatal("expected SCRAM verifier literal in conf_dropins to fail validation")
		}
	})

	t.Run("reject_secret_in_hba", func(t *testing.T) {
		tgt := validPGTarget()
		tgt.Clusters[0].HBARules[1].Comment = "password=LeakMe123"
		if issues := ValidatePostgres(tgt); len(issues) == 0 {
			t.Fatal("expected secret in hba comment to fail validation")
		}
	})

	t.Run("reject_bad_dropin_filename_and_hba_type", func(t *testing.T) {
		tgt := validPGTarget()
		tgt.Clusters[0].ConfDropins[0].Filename = "../evil.conf"
		tgt.Clusters[0].HBARules[0].Type = "hostany"
		if issues := ValidatePostgres(tgt); len(issues) < 2 {
			t.Fatalf("expected >=2 validation issues, got %v", issues)
		}
	})

	t.Run("reject_duplicate_port_and_non_local_missing_addr", func(t *testing.T) {
		tgt := validPGTarget()
		tgt.Clusters[0].HBARules[1].Address = ""
		tgt.Clusters = append(tgt.Clusters, PostgresClusterTarget{
			Name:          "ops",
			PGVersion:     18,
			Port:          5432,
			ServiceName:   "postgresql@18-ops.service",
			DataDirectory: "/var/lib/postgresql/18/ops",
		})
		if issues := ValidatePostgres(tgt); len(issues) < 2 {
			t.Fatalf("expected duplicate port + missing HBA address errors, got %v", issues)
		}
	})
}

func TestPostgresNormalizationAndCompare(t *testing.T) {
	if !PGGUCValuesEqual("16GB", "16384MB") {
		t.Fatal("expected 16GB == 16384MB")
	}
	if !PGGUCValuesEqual("15min", "900s") {
		t.Fatal("expected 15min == 900s")
	}
	if !PGGUCValuesEqual("true", "on") || !PGGUCValuesEqual("no", "off") {
		t.Fatal("expected PG bool normalization true==on and no==off")
	}
	if PGGUCValuesEqual("16GB", "15GB") {
		t.Fatal("expected 16GB != 15GB")
	}

	// Missing snapshot stays Unknown (never OutOfSync).
	unknownRes := ComparePostgres(validPGTarget(), nil)
	if unknownRes.SyncStatus != SyncUnknown || unknownRes.HealthStatus != HealthUnknown {
		t.Fatalf("expected Unknown/Unknown on nil snapshot, got %s/%s", unknownRes.SyncStatus, unknownRes.HealthStatus)
	}

	// Clean snapshot with equivalent units/booleans and redacted sensitive keys.
	cleanSnap := &PostgresSnapshot{
		Clusters: []PostgresClusterActual{
			{
				Name:        "main",
				PGVersion:   18,
				Port:        5432,
				ServiceName: "postgresql@18-main.service",
				ActiveState: "active",
				Reachable:   true,
				ConfList:    []string{"50-prod.conf"},
				ConfFiles: map[string]map[string]string{
					"50-prod.conf": {
						"shared_buffers":      "16384MB",
						"synchronous_commit":  "true",
						"checkpoint_timeout":  "900s",
						"password_encryption": "scram-sha-256",
						"archive_command":     "<redacted>",
						"ssl_key_file":        "<redacted>",
					},
				},
				HBALines: []string{
					"local all postgres peer",
					"hostssl app_db app_rw 192.0.2.10/32 scram-sha-256",
				},
				Roles: map[string]PGRoleActual{
					"postgres": {Name: "postgres", Superuser: true},
					"app_ro":   {Name: "app_ro", Superuser: false, Config: map[string]string{"default_transaction_read_only": "true", "statement_timeout": "30000ms"}},
				},
				AuthMembers: []PGAuthMemberRow{
					{RoleName: "pg_read_all_data", MemberName: "app_ro", Grantor: "postgres"},
				},
			},
		},
	}
	cleanRes := ComparePostgres(validPGTarget(), cleanSnap)
	if cleanRes.SyncStatus != SyncSynced || cleanRes.HealthStatus != HealthHealthy || cleanRes.HasDrift() {
		t.Fatalf("expected Synced/Healthy clean PG result, got %+v", cleanRes)
	}

	// Drifted: auto.conf override, unexpected superuser, forbidden grant, and redacted diff value.
	driftedSnap := &PostgresSnapshot{
		Clusters: []PostgresClusterActual{
			{
				Name:        "main",
				ActiveState: "active",
				Reachable:   true,
				ConfList:    []string{"50-prod.conf", "99-rogue.conf"},
				ConfFiles: map[string]map[string]string{
					"50-prod.conf": {
						"shared_buffers":      "8GB",
						"synchronous_commit":  "on",
						"checkpoint_timeout":  "15min",
						"password_encryption": "scram-sha-256",
						"archive_command":     "pgbackrest secret=LeakMe",
						"ssl_key_file":        "<redacted>",
					},
				},
				FileSettings: []PGFileSettingRow{
					{Name: "work_mem", Setting: "128MB", SourceFile: "/var/lib/postgresql/18/main/postgresql.auto.conf"},
				},
				HBALines: []string{
					"local all postgres peer",
					"hostssl app_db app_rw 192.0.2.10/32 scram-sha-256",
				},
				Roles: map[string]PGRoleActual{
					"postgres": {Name: "postgres", Superuser: true},
					"rogue":    {Name: "rogue", Superuser: true},
					"app_ro":   {Name: "app_ro", Superuser: false, Config: map[string]string{"default_transaction_read_only": "on", "statement_timeout": "30s"}},
				},
				AuthMembers: []PGAuthMemberRow{
					{RoleName: "pg_execute_server_program", MemberName: "app_ro", Grantor: "postgres"},
				},
			},
		},
	}
	driftRes := ComparePostgres(validPGTarget(), driftedSnap)
	if driftRes.SyncStatus != SyncOutOfSync || driftRes.HealthStatus != HealthHealthy {
		t.Fatalf("expected OutOfSync/Healthy, got %s/%s (%+v)", driftRes.SyncStatus, driftRes.HealthStatus, driftRes.Diffs)
	}
	for _, d := range driftRes.Diffs {
		if strings.Contains(d.Actual, "LeakMe") || strings.Contains(d.Expected, "LeakMe") {
			t.Fatalf("PG diff leaked secret value: %+v", d)
		}
	}

	// Unreachable cluster marks HealthDegraded.
	downSnap := &PostgresSnapshot{
		Clusters: []PostgresClusterActual{
			{Name: "main", Reachable: false, Error: "connection refused"},
		},
	}
	downRes := ComparePostgres(validPGTarget(), downSnap)
	if downRes.HealthStatus != HealthDegraded {
		t.Fatalf("expected HealthDegraded when cluster unreachable, got %s", downRes.HealthStatus)
	}
}

func TestPostgresExpectedRolesAndMasking(t *testing.T) {
	isFalse := false
	tgt := &PostgresTarget{
		Clusters: []PostgresClusterTarget{
			{
				Name:          "main",
				PGVersion:     18,
				Port:          5432,
				ServiceName:   "postgresql@18-main.service",
				DataDirectory: "/var/lib/postgresql/18/main",
				ExpectedRoles: []PGRoleTarget{
					{Name: "app_rw", Superuser: &isFalse, MemberOf: []string{"app_group"}},
				},
				ManagedAutoConfAllowed: true,
			},
		},
	}
	snap := &PostgresSnapshot{
		Clusters: []PostgresClusterActual{
			{
				Name:      "main",
				Reachable: true,
				FileSettings: []PGFileSettingRow{
					{Name: "work_mem", Setting: "64MB", SourceFile: "/var/lib/postgresql/18/main/postgresql.auto.conf"},
				},
				Roles: map[string]PGRoleActual{
					"postgres": {Name: "postgres", Superuser: true},
					"app_rw":   {Name: "app_rw", Superuser: true},
				},
			},
		},
	}
	res := ComparePostgres(tgt, snap)
	if len(res.Diffs) < 2 {
		t.Fatalf("expected superuser violation + missing membership diff, got %+v", res.Diffs)
	}
	for _, d := range res.Diffs {
		if d.Section == "auto_conf" {
			t.Fatalf("unexpected auto_conf diff when ManagedAutoConfAllowed=true: %+v", d)
		}
	}

	if got := MaskPGConfLine("archive_command = 'pgbackrest --token=abc'"); !strings.Contains(got, "<redacted>") {
		t.Fatalf("expected archive_command to be masked, got %q", got)
	}
	if got := MaskPGConfLine("ssl_passphrase_command = 'echo SecretPass'"); !strings.Contains(got, "<redacted>") {
		t.Fatalf("expected ssl_passphrase_command to be masked, got %q", got)
	}
	if !IsPGRedactedKey("ssl_passphrase_command") || !IsPGRedactedKey("ssl_key_file") {
		t.Fatal("expected ssl_passphrase_command and ssl_key_file to be redacted keys")
	}
	if got := MaskPGHBALine("host all all 192.0.2.1/32 scram-sha-256 # password=xyz"); got != "# <redacted>" {
		t.Fatalf("expected secret HBA line to be masked, got %q", got)
	}

	// [N-2] password_encryption enum allowlist rejects non-enum / secret-like values.
	badEnc := validPGTarget()
	badEnc.Clusters[0].ConfDropins[0].Settings["password_encryption"] = "md50123456789abcdef0123456789abcdef"
	if issues := ValidatePostgres(badEnc); len(issues) == 0 {
		t.Fatal("expected invalid password_encryption enum value to fail validation")
	}
	// [N-2b] Same enum allowlist enforced on role_configs.
	badRoleEnc := validPGTarget()
	badRoleEnc.Clusters[0].RoleConfigs["app_ro"]["password_encryption"] = "md50123456789abcdef0123456789abcdef"
	if issues := ValidatePostgres(badRoleEnc); len(issues) == 0 {
		t.Fatal("expected invalid role_configs password_encryption enum value to fail validation")
	}
	okMD5 := validPGTarget()
	okMD5.Clusters[0].ConfDropins[0].Settings["password_encryption"] = "md5"
	if issues := ValidatePostgres(okMD5); len(issues) != 0 {
		t.Fatalf("expected password_encryption=md5 to pass, got %v", issues)
	}

	// [N-7] invalid expected_roles[].member_of role name rejected.
	badMember := validPGTarget()
	badMember.Clusters[0].ExpectedRoles = []PGRoleTarget{
		{Name: "app_rw", MemberOf: []string{"bad;role"}},
	}
	if issues := ValidatePostgres(badMember); len(issues) == 0 {
		t.Fatal("expected invalid member_of role name to fail validation")
	}
}
