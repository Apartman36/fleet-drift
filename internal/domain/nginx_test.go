package domain

import "testing"

func validNginxTarget() *NginxTarget {
	return &NginxTarget{
		ConfDir:    "/etc/nginx/conf.d",
		MainConfig: "/etc/nginx/nginx.conf",
		ManagedFiles: []NginxFileTarget{
			{
				Src:            "nginx.conf",
				Dest:           "/etc/nginx/nginx.conf",
				Owner:          "root",
				Group:          "root",
				Mode:           "0600",
				ExpectedSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
			{
				Src:            "conf.d/app.conf",
				Dest:           "/etc/nginx/conf.d/app.conf",
				Owner:          "root",
				Group:          "root",
				Mode:           "0644",
				ExpectedSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			},
		},
		ExternalSecretFiles: []StatOnlyFile{
			{
				Path:   "/etc/nginx/conf.d/internal-push.inc",
				Owner:  "root",
				Group:  "www-data",
				Mode:   "0640",
				Reason: "Contains external push token; stat-only check.",
			},
		},
		IgnoredSecretPatterns: []string{"*.htpasswd", "tls/*", "backup-*"},
	}
}

func TestNginxValidationAndSecretScanner(t *testing.T) {
	if issues := ValidateNginx(validNginxTarget()); len(issues) != 0 {
		t.Fatalf("expected valid Nginx target, got %v", issues)
	}

	// Red mutation: forbidden .key file in managed_files.
	badKey := validNginxTarget()
	badKey.ManagedFiles = append(badKey.ManagedFiles, NginxFileTarget{
		Src: "conf.d/server.key", Dest: "/etc/nginx/conf.d/server.key", Owner: "root", Group: "root", Mode: "0600",
	})
	if issues := ValidateNginx(badKey); len(issues) == 0 {
		t.Fatal("expected .key file in managed_files to fail validation")
	}

	// Red mutation: backup marker and path traversal.
	badTrav := validNginxTarget()
	badTrav.ManagedFiles[0].Src = "../nginx.conf"
	badTrav.ManagedFiles[1].Dest = "/etc/nginx/conf.d/app.conf.bak"
	if issues := ValidateNginx(badTrav); len(issues) < 2 {
		t.Fatalf("expected traversal + backup violations, got %v", issues)
	}

	// Red mutation: overlap between managed and external_secret_files.
	overlap := validNginxTarget()
	overlap.ExternalSecretFiles[0].Path = "/etc/nginx/conf.d/app.conf"
	if issues := ValidateNginx(overlap); len(issues) == 0 {
		t.Fatal("expected managed/external overlap to fail validation")
	}

	// Secret scanner checks.
	if got := ScanNginxSecretsContent("app.conf", "proxy_set_header Authorization $http_authorization;\n# note: basic auth enabled\n"); len(got) != 0 {
		t.Fatalf("expected clean nginx config to have 0 secret findings, got %v", got)
	}
	if got := ScanNginxSecretsContent("bad.conf", "proxy_set_header Authorization \"Bearer super_secret_token_value\";\n"); len(got) == 0 {
		t.Fatal("expected bearer token finding")
	}
	if got := ScanNginxSecretsContent("suppressed.conf", "proxy_set_header Authorization \"Bearer super_secret_token_value\"; # secret-scan: ignore\n"); len(got) != 0 {
		t.Fatalf("expected suppressable bearer token to honor ignore marker, got %v", got)
	}
	// PEM private key is UNSUPPRESSABLE even with # secret-scan: ignore (case-insensitive [N-8])!
	pemHeader := "-----BEGIN " + "RSA PRIVATE KEY-----"
	if got := ScanNginxSecretsContent("key.conf", pemHeader+" # secret-scan: ignore\n"); len(got) == 0 {
		t.Fatal("expected PEM private key to remain unsuppressable")
	}
	if got := ScanNginxSecretsContent("key-lower.conf", "-----begin "+"ec private key-----\n"); len(got) == 0 {
		t.Fatal("expected lowercase PEM private key to be detected")
	}
	// [N-8] Reject bare "*" in ignored_entries / ignored_secret_patterns.
	badWild := validNginxTarget()
	badWild.IgnoredEntries = []string{"*"}
	badWild.IgnoredSecretPatterns = []string{"*"}
	if issues := ValidateNginx(badWild); len(issues) < 2 {
		t.Fatalf("expected bare '*' ignore patterns to fail validation, got %v", issues)
	}
	if got := ScanNginxSecretsContent("basic.conf", "if ($http_authorization ~ \"^Basic ZGVtbzpwYXNz\") {}\n"); len(got) == 0 {
		t.Fatal("expected basic auth literal finding")
	}
}

func TestNginxCompare(t *testing.T) {
	tgt := validNginxTarget()

	unk := CompareNginx(tgt, nil)
	if unk.SyncStatus != SyncUnknown || unk.HealthStatus != HealthUnknown {
		t.Fatalf("expected Unknown/Unknown on nil snapshot, got %s/%s", unk.SyncStatus, unk.HealthStatus)
	}

	rcOK := 0
	cleanSnap := &NginxSnapshot{
		Files: map[string]NginxFileActual{
			"/etc/nginx/nginx.conf":               {Path: "/etc/nginx/nginx.conf", Mode: "0600", Owner: "root", Group: "root", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			"/etc/nginx/conf.d/app.conf":          {Path: "/etc/nginx/conf.d/app.conf", Mode: "644", Owner: "root", Group: "root", SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			"/etc/nginx/conf.d/internal-push.inc": {Path: "/etc/nginx/conf.d/internal-push.inc", Mode: "640", Owner: "root", Group: "www-data"},
		},
		ConfDirEntries: []string{"app.conf", "internal-push.inc", "users.htpasswd"},
		NginxTRC:       &rcOK,
		NginxTOutput:   "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful",
	}
	cleanRes := CompareNginx(tgt, cleanSnap)
	if cleanRes.SyncStatus != SyncSynced || cleanRes.HealthStatus != HealthHealthy || cleanRes.HasDrift() {
		t.Fatalf("expected Synced/Healthy clean nginx result, got %+v", cleanRes)
	}

	// Failing nginx -t sets HealthDegraded; unexpected conf.d entry and hash mismatch set OutOfSync.
	rcBad := 1
	badSnap := &NginxSnapshot{
		Files: map[string]NginxFileActual{
			"/etc/nginx/nginx.conf":               {Path: "/etc/nginx/nginx.conf", Mode: "0600", Owner: "root", Group: "root", SHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
			"/etc/nginx/conf.d/app.conf":          {Path: "/etc/nginx/conf.d/app.conf", Mode: "644", Owner: "root", Group: "root", SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			"/etc/nginx/conf.d/internal-push.inc": {Path: "/etc/nginx/conf.d/internal-push.inc", Mode: "644", Owner: "root", Group: "www-data"},
		},
		ConfDirEntries: []string{"app.conf", "internal-push.inc", "rogue.conf"},
		NginxTRC:       &rcBad,
		NginxTOutput:   "nginx: [emerg] unknown directive",
	}
	badRes := CompareNginx(tgt, badSnap)
	if badRes.SyncStatus != SyncOutOfSync || badRes.HealthStatus != HealthDegraded {
		t.Fatalf("expected OutOfSync/Degraded, got %s/%s (%+v)", badRes.SyncStatus, badRes.HealthStatus, badRes.Diffs)
	}
}
