package domain

import (
	"strings"
	"testing"
)

func validServerConfigsTarget() *ServerConfigsTarget {
	return &ServerConfigsTarget{
		Redis: &ServerConfigsRedisTarget{
			ConfPath:         "/etc/redis/app.conf",
			Owner:            "root",
			Group:            "redis",
			Mode:             "0640",
			ManageMode:       "audit_only",
			Settings:         map[string]string{"bind": "127.0.0.1", "protected-mode": "yes"},
			ACLRulesRedacted: []string{"user default on ><REDACTED> ~* &* +@all -flushall"},
		},
		PgBackRest: &ServerConfigsPgBackRestTarget{
			Dir: "/etc/pgbackrest",
			ManagedFiles: []PgBackRestFileTarget{
				{
					Filename:   "pgbackrest.conf",
					Owner:      "postgres",
					Group:      "postgres",
					Mode:       "0640",
					ManageMode: "managed",
					Sections: map[string]map[string]string{
						"global": {"repo1-path": "/backup/pgbackrest", "compress-type": "zst"},
					},
				},
			},
			AuditOnlyFiles: []PgBackRestFileTarget{
				{
					Filename: "standby.conf",
					Owner:    "postgres",
					Group:    "postgres",
					Mode:     "0640",
					Reason:   "Contains recovery-option",
					Sections: map[string]map[string]string{
						"global": {"archive-async": "y"},
					},
				},
			},
		},
		Prometheus: &ServerConfigsPrometheusTarget{
			Dir:               "/etc/prometheus",
			HubConfigPath:     "/etc/prometheus/hub.yml",
			Owner:             "root",
			Group:             "root",
			Mode:              "0644",
			IgnoredDirEntries: []string{"minio.token"},
			ExternalSecretFiles: []StatOnlyFile{
				{Path: "/etc/prometheus/minio.token", Owner: "prometheus", Group: "prometheus", Mode: "0400", Reason: "Bearer token (stat-only)"},
			},
			Config: map[string]any{
				"global": map[string]any{"scrape_interval": "30s"},
				"scrape_configs": []any{
					map[string]any{"job_name": "app", "sample_limit": 200},
				},
			},
			Defaults: []PrometheusDefaultTarget{
				{
					Name:       "prometheus",
					Owner:      "root",
					Group:      "prometheus",
					Mode:       "0640",
					ManageMode: "managed",
					Env:        map[string]string{"ARGS": `""`},
				},
			},
		},
		Vector: &ServerConfigsVectorTarget{
			ConfigPath: "/etc/vector/vector.json",
			Owner:      "root",
			Group:      "root",
			Mode:       "0644",
			ManageMode: "managed",
			Config:     map[string]any{"data_dir": "/var/lib/vector"},
		},
		Sysctl: &ServerConfigsSysctlTarget{
			Dir:               "/etc/sysctl.d",
			IgnoredDirEntries: []string{"README.sysctl"},
			ManagedFiles: []SysctlFileTarget{
				{
					Filename: "99-db.conf",
					Owner:    "root",
					Group:    "root",
					Mode:     "0644",
					Settings: map[string]string{"vm.swappiness": "1"},
				},
			},
		},
		Logrotate: &ServerConfigsLogrotateTarget{
			Dir: "/etc/logrotate.d",
			ManagedFiles: []LogrotateFileTarget{
				{
					Name:    "app",
					Owner:   "root",
					Group:   "root",
					Mode:    "0644",
					Content: "/var/log/app/*.log {\n  daily\n}\n",
				},
			},
		},
		UFW: &ServerConfigsUFWTarget{
			ManageMode:     "audit_only",
			ExpectedStatus: "active",
			Rules: []UFWRuleTarget{
				{To: "443/tcp", Action: "ALLOW IN", From: "Anywhere"},
			},
		},
		Airflow: &ServerConfigsAirflowTarget{
			ManageMode:   "audit_only",
			EnvPath:      "/opt/airflow/airflow.env",
			DBPort:       5432,
			DBName:       "airflow",
			NonSecretEnv: map[string]string{"AIRFLOW__CORE__EXECUTOR": "LocalExecutor"},
			Pools:        map[string]int{"default_pool": 4},
		},
	}
}

func TestValidateServerConfigsCleanAndForbiddenKeys(t *testing.T) {
	if issues := ValidateServerConfigs(validServerConfigsTarget()); len(issues) != 0 {
		t.Fatalf("expected clean server_configs, got %v", issues)
	}

	forbiddenKeys := []string{
		"requirepass", "masterauth", "redis_password", "fernet_key",
		"sql_alchemy_conn", "secret_key", "jwt_secret", "cipher-pass",
		"password", "passwd", "api_key", "bearer_token", "auth_token",
		"primary_conninfo", "repo1-s3-key",
	}
	for _, fk := range forbiddenKeys {
		if !IsForbiddenServerConfigKey(fk) {
			t.Errorf("expected %q to match forbidden key pattern", fk)
		}
	}

	// Reject forbidden key nested in redis settings.
	badRedis := validServerConfigsTarget()
	badRedis.Redis.Settings["requirepass"] = "never"
	if issues := ValidateServerConfigs(badRedis); len(issues) == 0 {
		t.Fatal("expected requirepass in redis.settings to fail validation")
	}

	// Reject forbidden key nested in prometheus.config.
	badProm := validServerConfigsTarget()
	badProm.Prometheus.Config = map[string]any{
		"scrape_configs": []any{map[string]any{"repo1-s3-key": "nope"}},
	}
	if issues := ValidateServerConfigs(badProm); len(issues) == 0 {
		t.Fatal("expected repo1-s3-key in prometheus.config to fail validation")
	}

	// [M-1] Hyphen/underscore equivalence for forbidden secret keys.
	for _, eqKey := range []string{"api-key", "bearer-token", "auth-token", "cipher_pass", "secret-key", "jwt-secret", "primary-conninfo", "fernet-key", "repo2_s3_key", "redis-password"} {
		if !IsForbiddenServerConfigKey(eqKey) {
			t.Errorf("expected hyphen/underscore variant %q to match forbidden key pattern", eqKey)
		}
	}

	// Reject ForbiddenKeys forwarded from raw YAML scanner.
	badRaw := validServerConfigsTarget()
	badRaw.ForbiddenKeys = []string{"server_configs.redis.requirepass"}
	if issues := ValidateServerConfigs(badRaw); len(issues) != 1 || !strings.Contains(issues[0].Target, "requirepass") {
		t.Fatalf("expected ForbiddenKeys issue, got %v", issues)
	}

	// Reject non-allowlisted Airflow env key.
	badAF := validServerConfigsTarget()
	badAF.Airflow.NonSecretEnv["AIRFLOW__CORE__FERNET_KEY"] = "nope"
	if issues := ValidateServerConfigs(badAF); len(issues) == 0 {
		t.Fatal("expected non-allowlisted Airflow env key to fail validation")
	}

	// Reject non-audit_only manage_mode and unmasked ACL.
	badMode := validServerConfigsTarget()
	badMode.Redis.ManageMode = "managed"
	badMode.Redis.ACLRulesRedacted = []string{"user default on >plaintext ~*"}
	badMode.UFW.ManageMode = "managed"
	badMode.Airflow.ManageMode = "managed"
	if issues := ValidateServerConfigs(badMode); len(issues) < 4 {
		t.Fatalf("expected >=4 issues for manage_mode/ACL violations, got %v", issues)
	}
}

func TestServerConfigsMaskingAndParsers(t *testing.T) {
	redisRaw := "bind 127.0.0.1\nrequirepass supersecret\nuser default on >abc123def456 ~* +@all\n"
	maskedRedis := MaskRedisConfig(redisRaw)
	if strings.Contains(maskedRedis, "supersecret") || strings.Contains(maskedRedis, "abc123def456") {
		t.Fatalf("redis secret leaked in masked output: %q", maskedRedis)
	}
	kv, acls := ParseRedisKV(maskedRedis)
	if kv["bind"] != "127.0.0.1" || kv["requirepass"] != "<REDACTED>" || len(acls) != 1 || !strings.Contains(acls[0], "><REDACTED>") {
		t.Fatalf("unexpected parsed redis kv=%v acls=%v", kv, acls)
	}

	// [B-2] Redis ACL masking & parsing across tabs, leading spaces, mixed case, quoted passwords, and SHA-256 hashes.
	aclCases := []struct {
		line string
		leak string
		want string
	}{
		{"user\tdefault\ton\t>TAB_SEC\t~*", "TAB_SEC", "><REDACTED>"},
		{"  user\tadmin\ton\t>LWTAB_SEC\t~*", "LWTAB_SEC", "><REDACTED>"},
		{"USER\tdefault\ton\t>UTAB_SEC\t~*", "UTAB_SEC", "><REDACTED>"},
		{"user default on >\"QUOTED SECRET\" ~*", "QUOTED SECRET", "><REDACTED>"},
		{"user default on #abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789 ~*", "abcdef0123456789", "#<REDACTED>"},
	}
	for _, tc := range aclCases {
		got := MaskRedisConfig(tc.line)
		if strings.Contains(got, tc.leak) {
			t.Errorf("redis ACL leak for %q: got %q", tc.line, got)
		}
		if !strings.Contains(got, tc.want) {
			t.Errorf("redis ACL missing %q for %q: got %q", tc.want, tc.line, got)
		}
		_, parsedACLs := ParseRedisKV(got)
		if len(parsedACLs) != 1 {
			t.Errorf("expected ParseRedisKV(%q) to emit 1 ACL rule, got %v", got, parsedACLs)
		}
	}

	pgbRaw := "[global]\nrepo1-path = /backup\nrepo1-s3-key = mykey123\nrepo1-cipher-pass = mycipher\nrecovery-option = primary_conninfo='host=db password=pw'\n"
	maskedPGB := MaskPgBackRestConfig(pgbRaw)
	if strings.Contains(maskedPGB, "mykey123") || strings.Contains(maskedPGB, "mycipher") || strings.Contains(maskedPGB, "primary_conninfo") {
		t.Fatalf("pgbackrest secret leaked: %q", maskedPGB)
	}
	ini := ParsePgBackRestINI(maskedPGB)
	if ini["global"]["repo1-path"] != "/backup" || ini["global"]["repo1-s3-key"] != "<REDACTED>" {
		t.Fatalf("unexpected parsed ini: %v", ini)
	}

	promRaw := "scrape_configs:\n  - job_name: app\n    password: topsecretvalue\n"
	if strings.Contains(MaskPrometheusConfig(promRaw), "topsecretvalue") {
		t.Fatalf("prometheus secret leaked")
	}

	// [M-2] Multi-line indented YAML scalar after secret key must be masked without touching authorization mapping.
	promML := "scrape_configs:\n  - job_name: app\n    password:\n      PROM_ML_SEC\n    authorization:\n      type: Bearer\n      credentials_file: /etc/prometheus/p021.token\n"
	maskedPromML := MaskPrometheusConfig(promML)
	if strings.Contains(maskedPromML, "PROM_ML_SEC") {
		t.Fatalf("prometheus multi-line secret leaked: %q", maskedPromML)
	}
	if !strings.Contains(maskedPromML, "credentials_file: /etc/prometheus/p021.token") {
		t.Fatalf("prometheus authorization mapping was wrongly masked: %q", maskedPromML)
	}

	defRaw := "REDIS_PASSWORD=secretpass\nARGS=\"--listen=127.0.0.1:9121\"\n"
	maskedDef := MaskDefaultEnvConfig(defRaw)
	if strings.Contains(maskedDef, "secretpass") {
		t.Fatalf("default env secret leaked: %q", maskedDef)
	}

	vecRaw := `{"endpoint": "http://user:pw@127.0.0.1:3100", "api_key": "tok123456"}`
	maskedVec := MaskVectorConfig(vecRaw)
	if strings.Contains(maskedVec, "user:pw") || strings.Contains(maskedVec, "tok123456") {
		t.Fatalf("vector secret leaked: %q", maskedVec)
	}

	// [B-3] Escaped quotes and expanded secret keys in Vector JSON masking.
	for _, tc := range []struct {
		raw  string
		leak string
	}{
		{`{"api_key":"pre\"ESCAPED_LEAK"}`, "ESCAPED_LEAK"},
		{`{"auth_token":"AUTH_TOK_LEAK"}`, "AUTH_TOK_LEAK"},
		{`{"passwd":"PASSWD_LEAK"}`, "PASSWD_LEAK"},
	} {
		got := MaskVectorConfig(tc.raw)
		if strings.Contains(got, tc.leak) {
			t.Errorf("vector JSON leak for %s: got %s", tc.raw, got)
		}
	}

	afRaw := "AIRFLOW__CORE__EXECUTOR=LocalExecutor\nAIRFLOW__CORE__FERNET_KEY=topsecret\nAIRFLOW__DATABASE__SQL_ALCHEMY_CONN=postgresql://u:p@h/db\n"
	afEnv := FilterAirflowAllowedEnv(afRaw)
	if len(afEnv) != 1 || afEnv["AIRFLOW__CORE__EXECUTOR"] != "LocalExecutor" {
		t.Fatalf("unexpected filtered airflow env: %v", afEnv)
	}

	status, rules := ParseUFWStatus("Status: active\n[ 1] 443/tcp                    ALLOW IN    Anywhere                   # tls\n")
	if status != "active" || len(rules) != 1 || rules[0].To != "443/tcp" || rules[0].Action != "ALLOW IN" || rules[0].From != "Anywhere" {
		t.Fatalf("unexpected parsed ufw: status=%q rules=%v", status, rules)
	}
}

func TestCompareServerConfigsCleanDriftAndMissingSnapshot(t *testing.T) {
	target := validServerConfigsTarget()

	// Missing snapshot -> SyncUnknown / HealthUnknown.
	unk := CompareServerConfigs(target, nil)
	if unk.SyncStatus != SyncUnknown || unk.HealthStatus != HealthUnknown {
		t.Fatalf("expected Unknown/Unknown for nil snapshot, got %s/%s", unk.SyncStatus, unk.HealthStatus)
	}

	cleanSnap := &ServerConfigsSnapshot{
		Redis: &RedisConfigActual{
			Meta:             &FileMetaActual{Path: "/etc/redis/app.conf", Owner: "root", Group: "redis", Mode: "640"},
			Settings:         map[string]string{"bind": "127.0.0.1", "protected-mode": "yes"},
			ACLRulesRedacted: []string{"user default on ><REDACTED> ~* &* +@all -flushall"},
		},
		PgBackRest: &PgBackRestActual{
			DirEntries: []string{"pgbackrest.conf", "standby.conf"},
			FileMeta: map[string]FileMetaActual{
				"pgbackrest.conf": {Path: "/etc/pgbackrest/pgbackrest.conf", Owner: "postgres", Group: "postgres", Mode: "640"},
				"standby.conf":    {Path: "/etc/pgbackrest/standby.conf", Owner: "postgres", Group: "postgres", Mode: "640"},
			},
			Files: map[string]map[string]map[string]string{
				"pgbackrest.conf": {"global": {"repo1-path": "/backup/pgbackrest", "compress-type": "zst"}},
				"standby.conf":    {"global": {"archive-async": "y"}},
			},
		},
		Prometheus: &PrometheusActual{
			DirEntries: []string{"hub.yml", "minio.token"},
			HubMeta:    &FileMetaActual{Path: "/etc/prometheus/hub.yml", Owner: "root", Group: "root", Mode: "644"},
			ExternalSecretStats: map[string]FileMetaActual{
				"/etc/prometheus/minio.token": {Path: "/etc/prometheus/minio.token", Owner: "prometheus", Group: "prometheus", Mode: "400"},
			},
			// Float64 mimics encoding/json decoding vs YAML int(200).
			Config: map[string]any{
				"global": map[string]any{"scrape_interval": "30s"},
				"scrape_configs": []any{
					map[string]any{"job_name": "app", "sample_limit": float64(200)},
				},
			},
			DefaultsMeta: map[string]FileMetaActual{
				"prometheus": {Path: "/etc/default/prometheus", Owner: "root", Group: "prometheus", Mode: "640"},
			},
			Defaults: map[string]map[string]string{
				"prometheus": {"ARGS": `""`},
			},
		},
		Vector: &VectorActual{
			Meta:   &FileMetaActual{Path: "/etc/vector/vector.json", Owner: "root", Group: "root", Mode: "644"},
			Config: map[string]any{"data_dir": "/var/lib/vector"},
		},
		Sysctl: &SysctlActual{
			DirEntries: []string{"99-db.conf", "README.sysctl"},
			FileMeta:   map[string]FileMetaActual{"99-db.conf": {Path: "/etc/sysctl.d/99-db.conf", Owner: "root", Group: "root", Mode: "644"}},
			Files:      map[string]map[string]string{"99-db.conf": {"vm.swappiness": "1"}},
			Live:       map[string]string{"vm.swappiness": "1"},
		},
		Logrotate: &LogrotateActual{
			FileMeta: map[string]FileMetaActual{"app": {Path: "/etc/logrotate.d/app", Owner: "root", Group: "root", Mode: "644"}},
			Files:    map[string]string{"app": "/var/log/app/*.log {\n  daily\n}\n"},
		},
		UFW: &UFWActual{
			Status: "active",
			Rules:  []UFWRuleTarget{{To: "443/tcp", Action: "ALLOW IN", From: "Anywhere"}},
		},
		Airflow: &AirflowActual{
			NonSecretEnv: map[string]string{"AIRFLOW__CORE__EXECUTOR": "LocalExecutor"},
			Pools:        map[string]int{"default_pool": 4},
		},
	}

	cleanRes := CompareServerConfigs(target, cleanSnap)
	if cleanRes.SyncStatus != SyncSynced || cleanRes.HealthStatus != HealthHealthy || cleanRes.HasDrift() {
		t.Fatalf("expected Synced/Healthy clean server_configs, got %+v", cleanRes)
	}

	// Drift secret file mode, live sysctl, extra UFW rule, and airflow pool slot count.
	cleanSnap.Prometheus.ExternalSecretStats["/etc/prometheus/minio.token"] = FileMetaActual{
		Path: "/etc/prometheus/minio.token", Owner: "prometheus", Group: "prometheus", Mode: "644",
	}
	cleanSnap.Sysctl.Live["vm.swappiness"] = "60"
	cleanSnap.UFW.Rules = append(cleanSnap.UFW.Rules, UFWRuleTarget{To: "9999/tcp", Action: "ALLOW IN", From: "Anywhere"})
	cleanSnap.Airflow.Pools["default_pool"] = 8

	drifted := CompareServerConfigs(target, cleanSnap)
	if drifted.SyncStatus != SyncOutOfSync || len(drifted.Diffs) != 4 {
		t.Fatalf("expected OutOfSync with 4 diffs, got %+v", drifted)
	}

	// [B-1] Missing Meta / empty FileMeta when owner/group/mode is declared must emit missing metadata diff (never Synced).
	missingMeta := *cleanSnap
	missingMeta.Redis = &RedisConfigActual{
		Meta:             nil,
		Settings:         cleanSnap.Redis.Settings,
		ACLRulesRedacted: cleanSnap.Redis.ACLRulesRedacted,
	}
	missingMeta.PgBackRest = &PgBackRestActual{
		DirEntries: cleanSnap.PgBackRest.DirEntries,
		FileMeta:   map[string]FileMetaActual{},
		Files:      cleanSnap.PgBackRest.Files,
	}
	missingMeta.Prometheus = &PrometheusActual{
		DirEntries:          cleanSnap.Prometheus.DirEntries,
		HubMeta:             nil,
		ExternalSecretStats: cleanSnap.Prometheus.ExternalSecretStats,
		Config:              cleanSnap.Prometheus.Config,
		DefaultsMeta:        map[string]FileMetaActual{},
		Defaults:            cleanSnap.Prometheus.Defaults,
	}
	missingMeta.Vector = &VectorActual{Meta: nil, Config: cleanSnap.Vector.Config}
	missingMeta.Sysctl = &SysctlActual{
		DirEntries: cleanSnap.Sysctl.DirEntries,
		FileMeta:   map[string]FileMetaActual{},
		Files:      cleanSnap.Sysctl.Files,
		Live:       cleanSnap.Sysctl.Live,
	}
	missingMeta.Logrotate = &LogrotateActual{
		FileMeta: map[string]FileMetaActual{},
		Files:    cleanSnap.Logrotate.Files,
	}
	metaRes := CompareServerConfigs(target, &missingMeta)
	if metaRes.SyncStatus != SyncOutOfSync {
		t.Fatalf("expected OutOfSync when metadata is missing, got %s", metaRes.SyncStatus)
	}
	metaMissingCount := 0
	for _, d := range metaRes.Diffs {
		if d.Field == "metadata" && d.Status == "missing" {
			metaMissingCount++
		}
	}
	if metaMissingCount != 8 {
		t.Fatalf("expected 8 missing metadata diffs (redis, 2 pgbackrest, prom hub, prom default, vector, sysctl, logrotate), got %d: %+v", metaMissingCount, metaRes.Diffs)
	}
}
