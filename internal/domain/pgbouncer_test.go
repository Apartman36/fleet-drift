package domain

import "testing"

func validPgBouncerTarget() *PgBouncerTarget {
	return &PgBouncerTarget{
		EtcDir:                "/etc/pgbouncer",
		Owner:                 "postgres",
		Group:                 "postgres",
		Mode:                  "0640",
		UserlistMode:          "0600",
		TLSDir:                "/etc/pgbouncer/tls",
		TLSDirMode:            "0700",
		TLSFileMode:           "0600",
		TLSFiles:              []string{"/etc/pgbouncer/tls/ca.crt", "/etc/pgbouncer/tls/server.crt", "/etc/pgbouncer/tls/server.key"},
		UserlistSopsFile:      "secrets/db-01-pgbouncer-userlist.sops.yaml",
		UserlistExpectedCount: 1,
		UserlistExpectedRoles: []string{"pgbouncer_auth"},
		FDLimitSoft:           1024,
		Databases: []PgBouncerDBTarget{
			{Name: "app_db", Host: "127.0.0.1", Port: 5432, DBName: "app_db", PoolSize: 20, MaxDBConnections: 24, ReservePoolSize: 4},
			{Name: "analytics", Host: "127.0.0.1", Port: 5432, DBName: "analytics", PoolSize: 10, MaxDBConnections: 12, ReservePoolSize: 2, PoolMode: "session"},
		},
		Settings: map[string]string{
			"listen_addr":        "127.0.0.1,192.0.2.10",
			"listen_port":        "6432",
			"auth_type":          "hba",
			"client_tls_sslmode": "require",
			"max_client_conn":    "700",
		},
		HBARules: []PgBouncerHBARule{
			{Type: "local", Database: "pgbouncer", User: "postgres", Method: "peer"},
			{Type: "hostssl", Database: "app_db", User: "all", Address: "192.0.2.0/24", Method: "scram-sha-256"},
			{Type: "host", Database: "all", User: "all", Address: "0.0.0.0/0", Method: "reject"},
		},
	}
}

func TestPgBouncerValidationAndFDBudget(t *testing.T) {
	if issues := ValidatePgBouncer(validPgBouncerTarget()); len(issues) != 0 {
		t.Fatalf("expected valid PgBouncer target, got %v", issues)
	}

	// Red mutation: FD budget overflow (980 + 36 + 32 = 1048 > 1024).
	over := validPgBouncerTarget()
	over.Settings["max_client_conn"] = "980"
	issues := ValidatePgBouncer(over)
	if len(issues) == 0 {
		t.Fatal("expected FD budget overflow to fail validation")
	}

	// Red mutation: insecure userlist mode and tls dir mode.
	badModes := validPgBouncerTarget()
	badModes.UserlistMode = "0644"
	badModes.TLSDirMode = "0755"
	if got := ValidatePgBouncer(badModes); len(got) < 2 {
		t.Fatalf("expected mode policy violations, got %v", got)
	}

	// Red mutation: auth_type != hba and TLS file outside tls_dir.
	badAuth := validPgBouncerTarget()
	badAuth.Settings["auth_type"] = "trust"
	badAuth.TLSFiles = append(badAuth.TLSFiles, "/etc/ssl/outside.key")
	if got := ValidatePgBouncer(badAuth); len(got) < 2 {
		t.Fatalf("expected auth_type and tls_files violations, got %v", got)
	}

	// [N-1] int64 overflow in FD budget must fail cleanly (no wraparound).
	overflow := validPgBouncerTarget()
	overflow.Settings["max_client_conn"] = "9223372036854775807"
	if got := ValidatePgBouncer(overflow); len(got) == 0 {
		t.Fatal("expected int64 FD budget overflow to fail validation")
	}
}

func TestPgBouncerCompare(t *testing.T) {
	tgt := validPgBouncerTarget()
	tgt.ExpectedUserlistSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Missing snapshot -> Unknown.
	unk := ComparePgBouncer(tgt, nil)
	if unk.SyncStatus != SyncUnknown || unk.HealthStatus != HealthUnknown {
		t.Fatalf("expected Unknown/Unknown on nil snapshot, got %s/%s", unk.SyncStatus, unk.HealthStatus)
	}

	lineCount := 1
	cleanSnap := &PgBouncerSnapshot{
		Stats: map[string]FileStatMeta{
			"/etc/pgbouncer/tls":                {Path: "/etc/pgbouncer/tls", Type: "directory", Mode: "700", Owner: "postgres", Group: "postgres"},
			"/etc/pgbouncer/pgbouncer.ini":      {Path: "/etc/pgbouncer/pgbouncer.ini", Type: "regular file", Mode: "0640", Owner: "postgres", Group: "postgres"},
			"/etc/pgbouncer/pgbouncer_hba.conf": {Path: "/etc/pgbouncer/pgbouncer_hba.conf", Type: "regular file", Mode: "640", Owner: "postgres", Group: "postgres"},
			"/etc/pgbouncer/userlist.txt":       {Path: "/etc/pgbouncer/userlist.txt", Type: "regular file", Mode: "600", Owner: "postgres", Group: "postgres"},
			"/etc/pgbouncer/tls/ca.crt":         {Path: "/etc/pgbouncer/tls/ca.crt", Type: "regular file", Mode: "600", Owner: "postgres", Group: "postgres"},
			"/etc/pgbouncer/tls/server.crt":     {Path: "/etc/pgbouncer/tls/server.crt", Type: "regular file", Mode: "600", Owner: "postgres", Group: "postgres"},
			"/etc/pgbouncer/tls/server.key":     {Path: "/etc/pgbouncer/tls/server.key", Type: "regular file", Mode: "600", Owner: "postgres", Group: "postgres"},
		},
		EtcEntries: []string{"pgbouncer.ini", "pgbouncer_hba.conf", "tls", "userlist.txt"},
		INIText: `
[databases]
app_db = host=127.0.0.1 port=5432 dbname=app_db pool_size=20 max_db_connections=24 reserve_pool_size=4
analytics = host=127.0.0.1 port=5432 dbname=analytics pool_size=10 max_db_connections=12 reserve_pool_size=2 pool_mode=session

[pgbouncer]
listen_addr = 127.0.0.1,192.0.2.10
listen_port = 6432
auth_type = hba
client_tls_sslmode = require
max_client_conn = 700
`,
		HBAText: `
local pgbouncer postgres peer
hostssl app_db all 192.0.2.0/24 scram-sha-256 # comment ignored
host all all 0.0.0.0/0 reject
`,
		UserlistLineCount: &lineCount,
		UserlistRoles:     []string{"pgbouncer_auth"},
		UserlistSHA256:    tgt.ExpectedUserlistSHA256,
	}
	cleanRes := ComparePgBouncer(tgt, cleanSnap)
	if cleanRes.SyncStatus != SyncSynced || cleanRes.HasDrift() {
		t.Fatalf("expected Synced clean PgBouncer result, got %+v", cleanRes)
	}

	// Drift: bad userlist SHA-256, wrong mode on server.key, backup file, extra DB pool.
	driftedSnap := *cleanSnap
	driftedSnap.Stats = map[string]FileStatMeta{}
	for k, v := range cleanSnap.Stats {
		driftedSnap.Stats[k] = v
	}
	driftedSnap.Stats["/etc/pgbouncer/tls/server.key"] = FileStatMeta{
		Path: "/etc/pgbouncer/tls/server.key", Type: "regular file", Mode: "644", Owner: "postgres", Group: "postgres",
	}
	driftedSnap.EtcEntries = append(append([]string{}, cleanSnap.EtcEntries...), "pgbouncer.ini.bak")
	driftedSnap.UserlistSHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	driftRes := ComparePgBouncer(tgt, &driftedSnap)
	if driftRes.SyncStatus != SyncOutOfSync || len(driftRes.Diffs) < 3 {
		t.Fatalf("expected OutOfSync with >=3 diffs, got %+v", driftRes)
	}

	// [B-1] Fail-closed: missing userlist line count or empty roles MUST emit missing drift (never Synced).
	missingMetaSnap := *cleanSnap
	missingMetaSnap.UserlistLineCount = nil
	missingMetaSnap.UserlistRoles = nil
	missRes := ComparePgBouncer(tgt, &missingMetaSnap)
	if missRes.SyncStatus != SyncOutOfSync {
		t.Fatalf("expected OutOfSync when userlist count/roles are missing, got %s (%+v)", missRes.SyncStatus, missRes.Diffs)
	}
	hasCountMiss, hasRoleMiss := false, false
	for _, d := range missRes.Diffs {
		if d.Section == "userlist" && d.Field == "line_count" && d.Status == "missing" {
			hasCountMiss = true
		}
		if d.Section == "userlist" && d.Field == "roles" && d.Status == "missing" {
			hasRoleMiss = true
		}
	}
	if !hasCountMiss || !hasRoleMiss {
		t.Fatalf("expected both line_count and roles missing diffs, got %+v", missRes.Diffs)
	}
}
