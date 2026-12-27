package domain

import (
	"math"
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func TestRedactStripsSecrets(t *testing.T) {
	// Assemble synthetic test literals at runtime so secret scanners stay clean.
	ghFake := "gh" + "p_" + strings.Repeat("a1b2c3", 6)
	ghFineFake := "github" + "_pat_" + strings.Repeat("11AAbb_", 4)
	glFake := "gl" + "pat-" + strings.Repeat("xy", 10)
	glRunnerFake := "gl" + "rt-" + strings.Repeat("zr", 10)
	awsFake := "AK" + "IA" + "IOSFODNN7EXAMPLE"
	awsTempFake := "AS" + "IA" + "IOSFODNN7EXAMPLE"
	pemBegin := "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
	pemEnd := "-----END " + "OPENSSH PRIVATE KEY-----"
	tgSecret := "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
	bearerSecret := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
	basicSecret := "dXNlcjpTdXBlclNlY3JldA=="
	scramSalt := "4096:salt=="

	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"url_basic_auth", "postgres://appuser:SuperSecretPass123@127.0.0.1:5432/db", "SuperSecretPass123"},
		{"bearer_mixed_case", "Authorization: bearer " + bearerSecret, bearerSecret},
		{"basic_auth", "Authorization: Basic " + basicSecret, basicSecret},
		{"telegram_token", "BOT=123456789:" + tgSecret, tgSecret},
		{"github_token", "token=" + ghFake, ghFake},
		{"github_fine_grained_pat", ghFineFake, ghFineFake},
		{"gitlab_token", glFake, glFake},
		{"gitlab_runner_token", glRunnerFake, glRunnerFake},
		{"aws_key", "key=" + awsFake, awsFake},
		{"aws_asia_key", "key=" + awsTempFake, awsTempFake},
		{"pem_key", pemBegin + "\nabc123secretbody\n" + pemEnd, "abc123secretbody"},
		{"redis_requirepass_space", "RequirePass MyRedisPass42", "MyRedisPass42"},
		{"redis_requirepass_equals", "requirepass=MyRedisPassEq99", "MyRedisPassEq99"},
		{"inline_password_lower", "db_password=hunter2supersecret", "hunter2supersecret"},
		{"inline_password_quoted_multiword", `password="my secret pass"`, "my secret pass"},
		{"inline_api_key_upper", "API_KEY: topsecretvalue999", "topsecretvalue999"},
		{"inline_x_api_key_hyphen", "X-API-KEY: hyphenSecretValue88", "hyphenSecretValue88"},
		{"scram_hash", "SCRAM-SHA-256$" + scramSalt + "$storedkey:serverkey", scramSalt},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Redact(tc.input)
			if strings.Contains(got, tc.secret) {
				t.Errorf("Redact(%q) leaked secret %q -> %q", tc.input, tc.secret, got)
			}
			if !HasSecret(tc.input) {
				t.Errorf("HasSecret(%q) = false, want true", tc.input)
			}
		})
	}

	clean := "postgresql@18-main.service slice=oltp.slice memory_max=40G"
	if got := Redact(clean); got != clean {
		t.Errorf("Redact modified clean string: got %q want %q", got, clean)
	}
}

func TestPGDGPinPolicyHardening(t *testing.T) {
	t.Run("valid_db01_baseline", func(t *testing.T) {
		pref := `
Package: *
Pin: origin apt.postgresql.org
Pin-Priority: 100

Package: pgbouncer
Pin: origin apt.postgresql.org
Pin-Priority: 900

Package: postgresql-18 postgresql-client-18 pgbackrest
Pin: origin apt.postgresql.org
Pin-Priority: 900

Package: libpq5
Pin: version 18.*
Pin-Priority: 950

Package: libpq5
Pin: version 19.*
Pin-Priority: -1
`
		stanzas, errs := ParseAndValidatePrefFile(pref, "pgdg-valid.pref")
		if len(errs) != 0 {
			t.Fatalf("expected valid baseline, got errors: %v", errs)
		}
		if len(stanzas) != 5 {
			t.Fatalf("expected 5 stanzas, got %d", len(stanzas))
		}
		// Confirm PG 18 versions containing "19" in minor/patch stay allowed.
		ok18 := "Package: libpq5\nPin: version 18.19-1\nPin-Priority: 950\n\nPackage: postgresql-18\nPin: version 18.7-1.pgdg13+5\nPin-Priority: 950\n"
		if _, errs := ParseAndValidatePrefFile(ok18, "ok18.pref"); len(errs) != 0 {
			t.Fatalf("expected PG 18 versions to stay allowed, got: %v", errs)
		}
	})

	badPrefs := []struct {
		name string
		text string
		want string
	}{
		{
			name: "duplicate_key_in_stanza",
			text: "Package: pgbouncer\nPackage: *\nPin: origin apt.postgresql.org\nPin-Priority: 900\n",
			want: "duplicate key",
		},
		{
			name: "duplicate_pin_priority_in_stanza",
			text: "Package: pgbouncer\nPin: origin apt.postgresql.org\nPin-Priority: 100\nPin-Priority: 999\n",
			want: "duplicate key",
		},
		{
			name: "empty_package_list",
			text: "Package:   \nPin: origin apt.postgresql.org\nPin-Priority: 100\n",
			want: "empty package list",
		},
		{
			name: "wildcard_star_elevated",
			text: "Package: *\nPin: origin apt.postgresql.org\nPin-Priority: 500\n",
			want: "PGDG",
		},
		{
			name: "wildcard_postgresql_star_elevated",
			text: "Package: postgresql*\nPin: origin apt.postgresql.org\nPin-Priority: 900\n",
			want: "postgresql*",
		},
		{
			name: "wildcard_postgresql_18_star_elevated",
			text: "Package: postgresql-18*\nPin: origin apt.postgresql.org\nPin-Priority: 900\n",
			want: "postgresql-18*",
		},
		{
			name: "postgresql_17_elevated",
			text: "Package: postgresql-17\nPin: origin apt.postgresql.org\nPin-Priority: 900\n",
			want: "postgresql-17",
		},
		{
			name: "postgresql_client_17_elevated",
			text: "Package: postgresql-client-17\nPin: origin apt.postgresql.org\nPin-Priority: 900\n",
			want: "postgresql-client-17",
		},
		{
			name: "libpq5_pgdg_origin_elevated",
			text: "Package: libpq5\nPin: origin apt.postgresql.org\nPin-Priority: 900\n",
			want: "libpq5",
		},
		{
			name: "non_allowlisted_pgdg_pkg_elevated",
			text: "Package: curl\nPin: origin apt.postgresql.org\nPin-Priority: 101\n",
			want: "curl",
		},
		{
			name: "libpq5_version_19_elevated",
			text: "Package: libpq5\nPin: version 19.*\nPin-Priority: 950\n",
			want: "version",
		},
		{
			name: "postgresql_version_19_elevated",
			text: "Package: postgresql-19\nPin: version 19.*\nPin-Priority: 500\n",
			want: "version",
		},
		{
			name: "version_pin_with_wildcard_star",
			text: "Package: *\nPin: version 18.*\nPin-Priority: 50\n",
			want: "wildcard package",
		},
		{
			name: "libpq_wildcard_version_19",
			text: "Package: libpq*\nPin: version 19.*\nPin-Priority: 950\n",
			want: "wildcard package",
		},
		{
			name: "libpq5_amd64_version_19",
			text: "Package: libpq5:amd64\nPin: version 19.*\nPin-Priority: 950\n",
			want: "version",
		},
		{
			name: "libpq5_regex_version_19",
			text: "Package: libpq5\nPin: version /19\\..*/\nPin-Priority: 950\n",
			want: "version",
		},
		{
			name: "libpq5_regex_anchor_19",
			text: "Package: libpq5\nPin: version /^19/\nPin-Priority: 950\n",
			want: "version",
		},
		{
			name: "libpq5_regex_exact_anchor_19",
			text: "Package: libpq5\nPin: version /^19$/\nPin-Priority: 950\n",
			want: "version",
		},
		{
			name: "libpq5_tilde_version_19rc1",
			text: "Package: libpq5\nPin: version 19~rc1\nPin-Priority: 950\n",
			want: "version",
		},
		{
			name: "pgdg_release_spaces_around_equals",
			text: "Package: *\nPin: release o = PostgreSQL\nPin-Priority: 900\n",
			want: "PGDG",
		},
		{
			name: "pgdg_release_bookworm_pgdg",
			text: "Package: *\nPin: release n=bookworm-pgdg\nPin-Priority: 900\n",
			want: "PGDG",
		},
		{
			name: "non_integer_priority",
			text: "Package: pgbouncer\nPin: origin apt.postgresql.org\nPin-Priority: high\n",
			want: "non-integer",
		},
	}

	for _, tc := range badPrefs {
		t.Run(tc.name, func(t *testing.T) {
			_, errs := ParseAndValidatePrefFile(tc.text, tc.name+".pref")
			if len(errs) == 0 {
				t.Fatalf("expected policy error containing %q, got none for:\n%s", tc.want, tc.text)
			}
			joined := strings.Join(errs, "; ")
			if !strings.Contains(strings.ToLower(joined), strings.ToLower(tc.want)) {
				t.Errorf("expected error containing %q, got %q", tc.want, joined)
			}
		})
	}
}

func TestHostTopologyValidationAndCompare(t *testing.T) {
	target := &HostTopologyTarget{
		LANIPs: []string{"10.10.0.10"},
		Listeners: []Listener{
			{Scope: ScopePublic, Addr: "0.0.0.0", Port: 443, Process: "nginx"},
			{Scope: ScopeLAN, Addr: "10.10.0.10", Port: 5432, Process: "postgres"},
			{Scope: ScopeLoopback, Addr: "127.0.0.1", Port: 6379, Process: "redis-server"},
		},
		FstabMounts: []FstabMount{
			{Target: "/", Source: "/dev/mapper/lg_ssd-lv_root", FSType: "xfs", Options: "defaults"},
		},
		ExcludedFSTypes:        []string{"tmpfs", "proc"},
		ExcludedTargetPrefixes: []string{"/run/credentials/"},
		LiveMounts: []LiveMount{
			{Target: "/", Source: "/dev/mapper/lg_ssd-lv_root", FSType: "xfs", RequiredOptions: []string{"rw", "relatime"}},
		},
		SwapDevices: []SwapDevice{
			{Name: "/dev/mapper/lg_ssd-lv_swap", Type: "partition", MinSizeGB: 29},
		},
		DockerVolumes: []DockerVolume{
			{Name: "app_data", Driver: "local"},
		},
	}

	if issues := ValidateHostTopology(target); len(issues) != 0 {
		t.Fatalf("unexpected validation issues: %v", issues)
	}

	// Clean live parse & compare (with swap resolved via /dev/dm-3 symlink).
	ssOut := `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=10,fd=6),("nginx",pid=11,fd=6))
LISTEN 0 128 10.10.0.10:5432 0.0.0.0:* users:(("postgres",pid=20,fd=7))
LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* users:(("redis-server",pid=30,fd=8))
`
	listeners, err := ParseSSTlnp(ssOut, target.LANIPs)
	if err != nil {
		t.Fatalf("ParseSSTlnp: %v", err)
	}
	fstab, err := ParseFstab("/dev/mapper/lg_ssd-lv_root / xfs defaults 0 0\n/dev/cdrom /media/cdrom0 iso9660 noauto 0 0\n")
	if err != nil {
		t.Fatalf("ParseFstab: %v", err)
	}
	live, err := ParseFindmnt("/ /dev/mapper/lg_ssd-lv_root xfs rw,relatime,attr2\ntmpfs /run tmpfs rw\n", target.ExcludedFSTypes, target.ExcludedTargetPrefixes)
	if err != nil {
		t.Fatalf("ParseFindmnt: %v", err)
	}
	swap, err := ParseSwapon("NAME TYPE SIZE USED PRIO\n/dev/dm-3 partition 32212254720 0 -2\n")
	if err != nil {
		t.Fatalf("ParseSwapon: %v", err)
	}
	vols, err := ParseDockerVolumes("app_data\tlocal\n")
	if err != nil {
		t.Fatalf("ParseDockerVolumes: %v", err)
	}
	cleanSnap := &HostTopologySnapshot{
		Listeners:     listeners,
		FstabMounts:   fstab,
		LiveMounts:    live,
		SwapDevices:   swap,
		SwapLinks:     map[string]string{"/dev/mapper/lg_ssd-lv_swap": "/dev/dm-3"},
		DockerVolumes: vols,
	}
	cleanRes := CompareHostTopology(target, cleanSnap)
	if cleanRes.HasDrift() {
		t.Fatalf("expected zero drift, got: %+v", cleanRes.Diffs)
	}
	if cleanRes.Matched != 7 {
		t.Fatalf("expected 7 matched items, got %d", cleanRes.Matched)
	}

	// Mutate snapshot to prove red capability.
	driftedSnap := &HostTopologySnapshot{
		Listeners: []Listener{
			{Scope: ScopePublic, Addr: "0.0.0.0", Port: 443, Process: "caddy"},
			{Scope: ScopePublic, Addr: "0.0.0.0", Port: 9999, Process: "rogue"},
		},
		FstabMounts:   []FstabMount{},
		LiveMounts:    []LiveMountActual{{Target: "/", Source: "/dev/mapper/lg_ssd-lv_root", FSType: "xfs", Options: []string{"ro"}}},
		SwapDevices:   []SwapActual{{Name: "/dev/dm-3", Type: "partition", SizeBytes: 1024}},
		SwapLinks:     map[string]string{"/dev/mapper/lg_ssd-lv_swap": "/dev/dm-3"},
		DockerVolumes: []DockerVolume{{Name: "app_data", Driver: "nfs"}},
	}
	driftedRes := CompareHostTopology(target, driftedSnap)
	if !driftedRes.HasDrift() || len(driftedRes.Diffs) < 6 {
		t.Fatalf("expected >= 6 diffs on drifted host_topology snapshot, got %+v", driftedRes.Diffs)
	}

	// Validation catches duplicate listener, out-of-range port, and noauto fstab.
	badTarget := &HostTopologyTarget{
		Listeners: []Listener{
			{Scope: ScopePublic, Addr: "0.0.0.0", Port: 70000, Process: "bad"},
			{Scope: ScopePublic, Addr: "0.0.0.0", Port: 80, Process: "nginx"},
			{Scope: ScopePublic, Addr: "0.0.0.0", Port: 80, Process: "nginx"},
		},
		FstabMounts: []FstabMount{{Target: "/mnt", Source: "/dev/sdb", FSType: "xfs", Options: "noauto"}},
	}
	if issues := ValidateHostTopology(badTarget); len(issues) < 3 {
		t.Fatalf("expected >= 3 validation issues, got %v", issues)
	}
}

func TestHostTopologyNftablesParseValidateAndCompare(t *testing.T) {
	baseRules := []string{
		`iifname "lo" accept`,
		`ct state established,related accept`,
		`ct state invalid drop`,
		`ip protocol icmp accept`,
		`ip6 nexthdr ipv6-icmp accept`,
		`iifname "docker0" accept`,
		`iifname "br-*" accept`,
		`iifname "eth0" udp sport 67 udp dport 68 accept`,
		`iifname "eth0" udp sport 547 udp dport 546 accept`,
		`tcp dport 22 accept`,
		`tcp dport { 80, 443 } accept`,
		`udp dport 443 accept`,
		`ip saddr { 192.0.2.10, 192.0.2.11, 192.0.2.12 } tcp dport 10050 accept`,
	}
	target := &HostTopologyTarget{
		FstabMounts: []FstabMount{{Target: "/", Source: "/dev/sda1", FSType: "ext4", Options: "defaults"}},
		LiveMounts:  []LiveMount{{Target: "/", Source: "/dev/sda1", FSType: "ext4", RequiredOptions: []string{"rw"}}},
		Nftables: &NftablesTarget{
			Table:     "inet host_firewall",
			Chain:     "input",
			ChainType: "filter",
			Hook:      "input",
			Priority:  "filter",
			Policy:    "drop",
			Rules:     baseRules,
		},
	}
	if issues := ValidateHostTopology(target); len(issues) != 0 {
		t.Fatalf("unexpected validation issues: %v", issues)
	}

	rawTable := `
# top-level comment
table inet host_firewall { # handle 1
	chain forward {
		type filter hook forward priority filter; policy accept;
		drop
	}

	chain input { # base chain
		type filter hook input priority filter; policy drop; # enforce default drop
		iifname "lo"   accept; # loopback
		ct state established,related accept
		ct state invalid drop
		ip protocol icmp accept
		ip6 nexthdr ipv6-icmp accept
		iifname "docker0" accept
		iifname "br-*" accept
		# dhcp
		iifname "eth0" udp sport 67 udp dport 68 accept
		iifname "eth0" udp sport 547 udp dport 546 accept
		tcp dport 22 accept ;
		tcp dport { 80, 443 } accept
		udp dport 443 accept
		ip saddr {
			192.0.2.10, 192.0.2.11, 192.0.2.12
		} tcp dport 10050 accept;
	}
}
`
	parsed, err := ParseNftListTable(rawTable, "inet host_firewall", "input")
	if err != nil {
		t.Fatalf("ParseNftListTable valid: %v", err)
	}
	if parsed.ChainType != "filter" || parsed.Hook != "input" || parsed.Priority != "filter" || parsed.Policy != "drop" {
		t.Fatalf("unexpected base-chain header: %+v", parsed)
	}
	if len(parsed.Rules) != len(baseRules) {
		t.Fatalf("expected %d rules, got %d: %#v", len(baseRules), len(parsed.Rules), parsed.Rules)
	}

	cleanSnap := &HostTopologySnapshot{
		FstabMounts: target.FstabMounts,
		LiveMounts:  []LiveMountActual{{Target: "/", Source: "/dev/sda1", FSType: "ext4", Options: []string{"rw"}}},
		Nftables:    parsed,
	}
	cleanRes := CompareHostTopology(target, cleanSnap)
	if cleanRes.HasDrift() {
		t.Fatalf("expected zero drift for matching nftables baseline, got %+v", cleanRes.Diffs)
	}
	if cleanRes.Matched != 3 {
		t.Fatalf("expected 3 matched items (fstab + live + nftables), got %d", cleanRes.Matched)
	}

	// Optional trailing semicolon and preserved spaces/# inside quotes.
	quotedRaw := `
table inet host_firewall {
	chain input {
		type filter hook input priority filter; policy drop
		log prefix "drop   #tag"   drop ;
	}
}
`
	quoted, err := ParseNftListTable(quotedRaw, "inet host_firewall", "input")
	if err != nil {
		t.Fatalf("ParseNftListTable quoted: %v", err)
	}
	if len(quoted.Rules) != 1 || quoted.Rules[0] != `log prefix "drop   #tag" drop` {
		t.Fatalf("unexpected normalized quoted rule: %#v", quoted.Rules)
	}

	// Parser failure cases.
	badInputs := []struct {
		name  string
		raw   string
		table string
		chain string
	}{
		{"invalid_table_arg", rawTable, "bad;table", "input"},
		{"invalid_chain_arg", rawTable, "inet host_firewall", "in;put"},
		{"unterminated_quote", "table inet host_firewall {\n chain input {\n type filter hook input priority filter; policy drop;\n log prefix \"oops\n }\n}\n", "inet host_firewall", "input"},
		{"unbalanced_open_brace", "table inet host_firewall {\n chain input {\n type filter hook input priority filter; policy drop;\n}\n", "inet host_firewall", "input"},
		{"unbalanced_close_brace", "table inet host_firewall {\n chain input {\n type filter hook input priority filter; policy drop;\n }\n}\n}\n", "inet host_firewall", "input"},
		{"duplicate_table", "table inet host_firewall {\n chain input {\n type filter hook input priority filter; policy drop;\n }\n}\ntable inet host_firewall {\n chain input {\n type filter hook input priority filter; policy drop;\n }\n}\n", "inet host_firewall", "input"},
		{"duplicate_chain", "table inet host_firewall {\n chain input {\n type filter hook input priority filter; policy drop;\n }\n chain input {\n type filter hook input priority filter; policy drop;\n }\n}\n", "inet host_firewall", "input"},
		{"duplicate_base_header", "table inet host_firewall {\n chain input {\n type filter hook input priority filter; policy drop;\n type filter hook input priority filter; policy drop;\n }\n}\n", "inet host_firewall", "input"},
		{"malformed_base_header", "table inet host_firewall {\n chain input {\n type filter hook input priority;\n }\n}\n", "inet host_firewall", "input"},
		{"unclosed_multiline_rule", "table inet host_firewall {\n chain input {\n type filter hook input priority filter; policy drop;\n ip saddr {\n }\n}\n", "inet host_firewall", "input"},
		{"missing_table", "table inet other {\n chain input {\n type filter hook input priority filter; policy drop;\n }\n}\n", "inet host_firewall", "input"},
		{"missing_chain", "table inet host_firewall {\n chain output {\n type filter hook output priority filter; policy drop;\n }\n}\n", "inet host_firewall", "input"},
		{"missing_base_header", "table inet host_firewall {\n chain input {\n tcp dport 22 accept\n }\n}\n", "inet host_firewall", "input"},
	}
	for _, tc := range badInputs {
		t.Run("parse_err/"+tc.name, func(t *testing.T) {
			if _, err := ParseNftListTable(tc.raw, tc.table, tc.chain); err == nil {
				t.Fatalf("expected ParseNftListTable error for %s", tc.name)
			}
		})
	}

	// Validation rejects leading '-' or '.' in table/chain names (e.g. option injection).
	for _, badTbl := range []string{"inet --help", "inet -fw", "inet .hidden"} {
		if IsValidNftablesTable(badTbl) {
			t.Errorf("expected IsValidNftablesTable(%q) == false", badTbl)
		}
	}
	for _, badCh := range []string{"--help", "-input", ".input"} {
		if IsValidNftablesChain(badCh) {
			t.Errorf("expected IsValidNftablesChain(%q) == false", badCh)
		}
	}

	// Validation rejects policy accept and invalid fields.
	badVal := *target
	badVal.Nftables = &NftablesTarget{
		Table:     "badfamily fw",
		Chain:     "bad chain",
		ChainType: "raw",
		Hook:      "bogus",
		Priority:  "filter;drop",
		Policy:    "accept",
		Rules:     []string{"   "},
	}
	valIssues := ValidateHostTopology(&badVal)
	if len(valIssues) != 7 {
		t.Fatalf("expected 7 nftables validation issues, got %d: %v", len(valIssues), valIssues)
	}
	emptyRules := *target
	emptyRules.Nftables = &NftablesTarget{
		Table: "inet host_firewall", Chain: "input", ChainType: "filter", Hook: "input", Priority: "filter", Policy: "drop",
	}
	if issues := ValidateHostTopology(&emptyRules); len(issues) != 1 {
		t.Fatalf("expected 1 issue for empty nftables rules, got %v", issues)
	}

	// Compare: missing nftables snapshot.
	missingSnap := *cleanSnap
	missingSnap.Nftables = nil
	missingRes := CompareHostTopology(target, &missingSnap)
	if len(missingRes.Diffs) != 1 || missingRes.Diffs[0].Section != "nftables" ||
		missingRes.Diffs[0].Target != "inet host_firewall.input" || missingRes.Diffs[0].Status != "missing" {
		t.Fatalf("unexpected missing nftables diff: %+v", missingRes.Diffs)
	}

	// Compare: RawError -> failed + HealthDegraded.
	errSnap := *cleanSnap
	errSnap.Nftables = &NftablesActual{Table: "inet host_firewall", Chain: "input", RawError: "unbalanced braces"}
	errRes := CompareHostTopology(target, &errSnap)
	if errRes.HealthStatus != HealthDegraded || len(errRes.Diffs) != 1 || errRes.Diffs[0].Status != "failed" {
		t.Fatalf("expected HealthDegraded failed diff on RawError, got %+v", errRes)
	}

	// Compare: header drift, policy accept drift, missing rule, unexpected rule, duplicate rule.
	driftedRules := append([]string(nil), baseRules[1:]...) // drop rule[0]
	driftedRules = append(driftedRules, baseRules[1])       // duplicate rule[1]
	driftedRules = append(driftedRules, "tcp dport 8080 accept")
	driftedSnap := *cleanSnap
	driftedSnap.Nftables = &NftablesActual{
		Table:     "inet host_firewall",
		Chain:     "input",
		ChainType: "nat",
		Hook:      "output",
		Priority:  "100",
		Policy:    "accept",
		Rules:     driftedRules,
	}
	driftRes := CompareHostTopology(target, &driftedSnap)
	fields := make(map[string]bool, len(driftRes.Diffs))
	for _, d := range driftRes.Diffs {
		fields[d.Field] = true
	}
	for _, want := range []string{"chain_type", "hook", "priority", "policy", "missing_rule", "duplicate_rule", "unexpected_rule"} {
		if !fields[want] {
			t.Errorf("expected diff field %q, got diffs: %+v", want, driftRes.Diffs)
		}
	}

	// Compare: decoy table/chain name must drift even when header and rules match.
	decoySnap := *cleanSnap
	decoySnap.Nftables = &NftablesActual{
		Table:     "inet decoy_fw",
		Chain:     "decoy_input",
		ChainType: "filter",
		Hook:      "input",
		Priority:  "filter",
		Policy:    "drop",
		Rules:     append([]string(nil), baseRules...),
	}
	decoyRes := CompareHostTopology(target, &decoySnap)
	if decoyRes.SyncStatus != SyncOutOfSync || len(decoyRes.Diffs) != 2 {
		t.Fatalf("expected 2 drifted diffs (table + chain) for decoy snapshot, got %+v", decoyRes)
	}
	if decoyRes.Diffs[0].Field != "chain" || decoyRes.Diffs[1].Field != "table" {
		t.Fatalf("expected chain and table diffs, got %+v", decoyRes.Diffs)
	}

	// Compare: rule_order drift when multiset matches.
	reordered := append([]string(nil), baseRules...)
	reordered[0], reordered[1] = reordered[1], reordered[0]
	orderSnap := *cleanSnap
	orderSnap.Nftables = &NftablesActual{
		Table:     "inet host_firewall",
		Chain:     "input",
		ChainType: "filter",
		Hook:      "input",
		Priority:  "filter",
		Policy:    "drop",
		Rules:     reordered,
	}
	orderRes := CompareHostTopology(target, &orderSnap)
	if len(orderRes.Diffs) != 1 || orderRes.Diffs[0].Field != "rule_order" {
		t.Fatalf("expected single rule_order diff, got %+v", orderRes.Diffs)
	}
}

func TestHostTopologyMultiSchemaAdapter(t *testing.T) {
	anon := true
	target := &HostTopologyTarget{
		LANIPs: []string{"172.17.0.1"},
		Listeners: []Listener{
			{Scope: ScopeLoopback, Addr: "127.0.0.53%lo", Port: 53, Process: "systemd-resolve"},
			{Scope: ScopeLAN, Addr: "172.17.0.1", Port: 9000, Process: "python3"},
			{Scope: ScopeWildcard, Addr: "0.0.0.0", Port: 22, Process: "sshd"},
			{Scope: ScopeWildcard, Addr: "::", Port: 22, Process: "sshd"},
			{Scope: ScopeWildcard, Addr: "*", Port: 443, Process: "caddy"},
		},
		FstabMounts: []FstabMount{
			{Target: "/", Source: "LABEL=root", FSType: "ext4", Options: "defaults"},
		},
		LiveMounts: []LiveMount{
			{Target: "/", Source: "/dev/sda1", FSType: "ext4", RequiredOptions: []string{"rw"}},
		},
		SwapDevices: []SwapDevice{
			{Name: "/swapfile", Type: "file", MinSizeGiB: 3.95, NominalSizeGiB: 4.0},
		},
		DockerVolumes: []DockerVolume{
			{Name: "vol_active", Driver: "local", Lifecycle: VolumeLifecycleActive, OwnerContainer: "app"},
			{Name: "vol_rollback", Driver: "local", Lifecycle: VolumeLifecycleRollbackRetained, OwnerContainer: "old-db", Anonymous: &anon, RetainUntil: "2027-01-02"},
			{Name: "vol_unmounted", Driver: "local", Lifecycle: VolumeLifecycleUnmountedReview},
			{Name: "vol_legacy", Driver: "local"},
		},
	}

	if issues := ValidateHostTopology(target); len(issues) != 0 {
		t.Fatalf("unexpected validation issues for multi-schema target: %v", issues)
	}
	const wantMinBytes int64 = 4241280204 // int64(3.95 * 1024^3)
	if got := target.SwapDevices[0].effectiveMinSizeBytes(); got != wantMinBytes {
		t.Fatalf("effectiveMinSizeBytes(3.95) = %d, want %d", got, wantMinBytes)
	}
	if got := ClassifyScope("127.0.0.53%lo", nil); got != ScopeLoopback {
		t.Fatalf("ClassifyScope(127.0.0.53%%lo) = %q, want %q", got, ScopeLoopback)
	}

	ssOut := `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=100,fd=14))
LISTEN 0 128 172.17.0.1:9000 0.0.0.0:* users:(("python3",pid=101,fd=3))
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=102,fd=3))
LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=102,fd=4))
LISTEN 0 4096 *:443 *:* users:(("caddy",pid=103,fd=7))
`
	listeners, err := ParseSSTlnp(ssOut, target.LANIPs)
	if err != nil {
		t.Fatalf("ParseSSTlnp: %v", err)
	}
	snap := &HostTopologySnapshot{
		Listeners:   listeners,
		FstabMounts: target.FstabMounts,
		LiveMounts:  []LiveMountActual{{Target: "/", Source: "/dev/sda1", FSType: "ext4", Options: []string{"rw", "relatime"}}},
		SwapDevices: []SwapActual{{Name: "/swapfile", Type: "file", SizeBytes: 4294963200}}, // 4 GiB - 4 KiB header
		DockerVolumes: []DockerVolume{
			{Name: "vol_active", Driver: "local"},
			{Name: "vol_rollback", Driver: "local"},
			{Name: "vol_unmounted", Driver: "local"},
			{Name: "vol_legacy", Driver: "local"},
		},
	}
	cleanRes := CompareHostTopology(target, snap)
	if cleanRes.HasDrift() {
		t.Fatalf("expected zero drift matching wildcard and %%lo zone listeners, got: %+v", cleanRes.Diffs)
	}
	if cleanRes.Matched != 12 {
		t.Fatalf("expected 12 matched items, got %d", cleanRes.Matched)
	}

	// Mutate swap below 3.95 GiB and wildcard process to verify red detection (not missing+unexpected).
	drifted := *snap
	drifted.SwapDevices = []SwapActual{{Name: "/swapfile", Type: "file", SizeBytes: wantMinBytes - 1}}
	drifted.Listeners = append([]Listener(nil), snap.Listeners...)
	for i := range drifted.Listeners {
		if drifted.Listeners[i].Addr == "0.0.0.0" && drifted.Listeners[i].Port == 22 {
			drifted.Listeners[i].Process = "rogue-sshd"
		}
	}
	driftedRes := CompareHostTopology(target, &drifted)
	if len(driftedRes.Diffs) != 2 {
		t.Fatalf("expected exactly 2 diffs (wildcard process + swap size), got %+v", driftedRes.Diffs)
	}

	// Invalid inputs must produce validation issues.
	bad := &HostTopologyTarget{
		LANIPs: []string{"172.17.0.1"},
		Listeners: []Listener{
			{Scope: ScopeLoopback, Addr: "127.0.0.53%", Port: 53, Process: "a"},
			{Scope: ScopeLoopback, Addr: "%lo", Port: 54, Process: "a"},
			{Scope: ScopeLoopback, Addr: "127.0.0.53%lo%eth0", Port: 55, Process: "a"},
			{Scope: ScopeWildcard, Addr: "127.0.0.1", Port: 22, Process: "a"},
			{Scope: ScopeWildcard, Addr: "0.0.0.0%lo", Port: 23, Process: "a"},
			{Scope: ScopePublic, Addr: "0.0.0.0", Port: 80, Process: "nginx"},
			{Scope: ScopeWildcard, Addr: "0.0.0.0", Port: 80, Process: "nginx"},
			{Scope: ScopeLoopback, Addr: "127.0.0.53%lo", Port: 5353, Process: "dns"},
			{Scope: ScopeLoopback, Addr: "127.0.0.53", Port: 5353, Process: "dns"},
		},
		FstabMounts: []FstabMount{{Target: "/", Source: "LABEL=root", FSType: "ext4", Options: "defaults"}},
		LiveMounts:  []LiveMount{{Target: "/", Source: "/dev/sda1", FSType: "ext4"}},
		SwapDevices: []SwapDevice{
			{Name: "/s1", Type: "file", MinSizeGiB: -1},
			{Name: "/s2", Type: "file", MinSizeGiB: math.NaN()},
			{Name: "/s3", Type: "file", MinSizeGiB: math.Inf(1)},
			{Name: "/s4", Type: "file", MinSizeGiB: math.Inf(-1)},
			{Name: "/s5", Type: "file", MinSizeGB: 4, MinSizeGiB: 3.95},
			{Name: "/s6", Type: "file"},
			{Name: "/s7", Type: "file", MinSizeGiB: 1, NominalSizeGiB: -0.5},
		},
		DockerVolumes: []DockerVolume{
			{Name: "v1", Driver: "local", Lifecycle: "bogus"},
			{Name: "v2", Driver: "local", Lifecycle: VolumeLifecycleRollbackRetained, RetainUntil: "2027/01/02"},
		},
	}
	issues := ValidateHostTopology(bad)
	if len(issues) < 16 {
		t.Fatalf("expected >= 16 validation issues, got %d: %v", len(issues), issues)
	}
}

func TestSystemdValidationAndCompare(t *testing.T) {
	b, inf, err := ParseIECBytes("6G")
	if err != nil || inf || b != 6*1024*1024*1024 {
		t.Fatalf("ParseIECBytes(6G) = %d, %v, %v", b, inf, err)
	}
	us, err := ParseSystemdDurationUS("2min")
	if err != nil || us != 120_000_000 {
		t.Fatalf("ParseSystemdDurationUS(2min) = %d, %v", us, err)
	}

	bad := &SystemdTarget{
		Units: []SystemdUnit{
			{Name: "app.service", MemoryHigh: "4G", MemoryMax: "2G", SecurityProfile: "nonexistent"},
		},
	}
	if issues := ValidateSystemd(bad); len(issues) != 2 {
		t.Fatalf("expected 2 issues (mem pair + profile), got %v", issues)
	}

	target := &SystemdTarget{
		Units: []SystemdUnit{
			{
				Name:            "hub-api.service",
				Slice:           "apis.slice",
				CPUWeight:       300,
				MemoryHigh:      "768M",
				MemoryMax:       "1G",
				TimeoutStopSec:  "30s",
				NoNewPrivileges: boolPtr(true),
				SecurityProfile: "batch-guarded",
			},
		},
	}
	snap := &SystemdSnapshot{
		FailedUnits: []string{"broken.service"},
		Units: []SystemdUnitActual{
			{
				Name: "hub-api.service",
				Properties: map[string]string{
					"LoadState":               "loaded",
					"Slice":                   "apis.slice",
					"CPUWeight":               "300",
					"MemoryHigh":              "805306368", // 768M
					"MemoryMax":               "1073741824",
					"TimeoutStopUSec":         "30s",
					"NoNewPrivileges":         "yes",
					"PrivateDevices":          "no", // drifted hardening flag
					"ProtectKernelTunables":   "yes",
					"ProtectKernelModules":    "yes",
					"ProtectKernelLogs":       "yes",
					"ProtectClock":            "yes",
					"ProtectHostname":         "yes",
					"RestrictRealtime":        "yes",
					"LockPersonality":         "yes",
					"SystemCallArchitectures": "native",
				},
			},
		},
	}
	res := CompareSystemd(target, snap)
	if len(res.Diffs) != 2 {
		t.Fatalf("expected 2 diffs (failed unit + PrivateDevices), got %+v", res.Diffs)
	}
}

func TestPkgCompare(t *testing.T) {
	target := &PkgTarget{
		Repos: []AptRepo{
			{Name: "pgdg", Types: "deb", URIs: "https://apt.postgresql.org/pub/repos/apt", Suites: "trixie-pgdg", Components: "main", SignedBy: "/key.asc"},
		},
		Pins: []AptPin{
			{Name: "pgdg-pgbouncer", Stanzas: []PinStanza{{Package: "pgbouncer", Pin: "origin apt.postgresql.org", PinPriority: 900}}},
		},
		Packages: []DeclaredPackage{
			{Name: "pgbouncer", Version: "1.26.2-1.pgdg13+1"},
		},
	}
	snap := &PkgSnapshot{
		Packages: []PkgActualPackage{
			{Name: "pgbouncer", Version: "1.25.0-1", Status: "install ok installed"},
		},
		Sources: map[string]string{
			"dup.sources": "Types: deb\nURIs: https://example.com\nURIs: https://evil.com\n",
		},
		Pins: map[string]string{
			"pgdg-pgbouncer.pref": "Package: pgbouncer\nPin: origin apt.postgresql.org\nPin-Priority: 900\n",
			"rogue.pref":          "Package: *\nPin: origin apt.postgresql.org\nPin-Priority: 999\n",
		},
		SecurityUpgradable: []string{"openssl"},
	}
	res := ComparePkg(target, snap)
	if len(res.Diffs) != 4 {
		t.Fatalf("expected 4 diffs (pkg drift, missing repo, rogue pin policy, security upgrade), got %+v", res.Diffs)
	}
	if _, err := normalizeDEB822Fields("Types: deb\nURIs: https://a\nURIs: https://b\n"); err == nil {
		t.Fatalf("expected duplicate DEB822 key error")
	}
	missingRes := ComparePkg(target, nil)
	if missingRes.SyncStatus != SyncUnknown || missingRes.HealthStatus != HealthUnknown {
		t.Fatalf("missing snapshot should be Unknown/Unknown, got %s/%s", missingRes.SyncStatus, missingRes.HealthStatus)
	}
}

func TestDockerValidationAndCompare(t *testing.T) {
	digest := "ghcr.io/org/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if !CheckImageDigestPinned(digest) {
		t.Fatalf("expected digest %q to pass CheckImageDigestPinned", digest)
	}
	if CheckImageDigestPinned("nginx:latest") {
		t.Fatalf("expected tag-only image to fail CheckImageDigestPinned")
	}

	target := &DockerTarget{
		Containers: []DockerContainerTarget{
			{
				Name:               "web",
				Image:              digest,
				RequireDigestPin:   true,
				ExpectedState:      "running",
				RequireHealthcheck: true,
				ExpectedHealth:     "healthy",
				RestartPolicy:      "unless-stopped",
				MemoryBytes:        536870912,
				NanoCPUs:           1000000000,
			},
		},
	}
	if issues := ValidateDocker(target); len(issues) != 0 {
		t.Fatalf("unexpected docker validation issues: %v", issues)
	}

	badSnap := &DockerSnapshot{
		Containers: []DockerContainerActual{
			{
				ID:            "abcdef012345",
				Name:          "web",
				Image:         "ghcr.io/org/app:latest",
				State:         "running",
				Status:        "Up 1 hour",
				Health:        "",
				RestartPolicy: "no",
				MemoryBytes:   0,
				NanoCPUs:      0,
			},
		},
	}
	res := CompareDocker(target, badSnap)
	if len(res.Diffs) < 5 {
		t.Fatalf("expected >= 5 diffs for unpinned/unhealthy/uncapped container, got %+v", res.Diffs)
	}

	exitedRes := CompareDocker(&DockerTarget{
		Containers: []DockerContainerTarget{{Name: "db", Image: digest, ExpectedState: "running"}},
	}, &DockerSnapshot{
		Containers: []DockerContainerActual{{ID: "abcdef012345", Name: "db", Image: digest, State: "exited"}},
	})
	if exitedRes.HealthStatus != HealthDegraded {
		t.Fatalf("exited container should set HealthDegraded, got %s (diffs=%+v)", exitedRes.HealthStatus, exitedRes.Diffs)
	}

	swapExp := int64(768 * 1024 * 1024)
	swapAct := int64(512 * 1024 * 1024)
	pidsExp := int64(256)
	oomExp := -800
	oomAct := 0
	stopExp := 60
	extTarget := &DockerTarget{
		Containers: []DockerContainerTarget{{
			Name:               "pg",
			RequireDigestPin:   true,
			MemoryBytes:        512 * 1024 * 1024,
			MemorySwapBytes:    &swapExp,
			PidsLimit:          &pidsExp,
			CgroupParent:       "data.slice",
			OomScoreAdj:        &oomExp,
			StopTimeoutSeconds: &stopExp,
		}},
	}
	if issues := ValidateDocker(extTarget); len(issues) != 0 {
		t.Fatalf("expected image-less policy target to validate, got %v", issues)
	}
	badOOM := 1001
	negPids := int64(-1)
	negStop := -5
	badSwap := int64(256 * 1024 * 1024)
	badTargets := &DockerTarget{
		Containers: []DockerContainerTarget{
			{Name: "empty"},
			{Name: "bad-oom", OomScoreAdj: &badOOM},
			{Name: "bad-pids", PidsLimit: &negPids},
			{Name: "bad-stop", StopTimeoutSeconds: &negStop},
			{Name: "bad-swap", MemoryBytes: 512 * 1024 * 1024, MemorySwapBytes: &badSwap},
		},
	}
	if issues := ValidateDocker(badTargets); len(issues) != 5 {
		t.Fatalf("expected 5 validation issues, got %d: %v", len(issues), issues)
	}
	extRes := CompareDocker(extTarget, &DockerSnapshot{
		Containers: []DockerContainerActual{{
			ID:                 "abcdef012345",
			Name:               "pg",
			Image:              digest,
			State:              "running",
			MemoryBytes:        512 * 1024 * 1024,
			MemorySwapBytes:    &swapAct,
			PidsLimit:          nil,
			CgroupParent:       "system.slice",
			OomScoreAdj:        &oomAct,
			StopTimeoutSeconds: nil,
		}},
	})
	if len(extRes.Diffs) != 5 {
		t.Fatalf("expected 5 extended docker diffs (swap, pids, slice, oom, stop_timeout), got %d: %+v", len(extRes.Diffs), extRes.Diffs)
	}
	extClean := CompareDocker(extTarget, &DockerSnapshot{
		Containers: []DockerContainerActual{{
			ID:                 "abcdef012345",
			Name:               "pg",
			Image:              digest,
			State:              "running",
			MemoryBytes:        512 * 1024 * 1024,
			MemorySwapBytes:    &swapExp,
			PidsLimit:          &pidsExp,
			CgroupParent:       "data.slice",
			OomScoreAdj:        &oomExp,
			StopTimeoutSeconds: &stopExp,
		}},
	})
	if extClean.SyncStatus != SyncSynced || extClean.Matched != 1 || len(extClean.Diffs) != 0 {
		t.Fatalf("expected clean extended docker match, got %+v", extClean)
	}
}

func TestReportComputeTotalsMixedUnknownAndDrift(t *testing.T) {
	// N-19: missing snapshot alongside clean domain must be Unknown/Unknown (not OutOfSync).
	unknownOnly := &Report{
		Domains: []DomainResult{
			ComparePkg(&PkgTarget{Packages: []DeclaredPackage{{Name: "nginx", Version: "1.30"}}}, nil),
			{Domain: DomainDocker, Matched: 1, Diffs: []Diff{}},
		},
	}
	unknownOnly.ComputeTotals()
	if unknownOnly.SyncStatus != SyncUnknown || unknownOnly.HealthStatus != HealthUnknown {
		t.Fatalf("unknown+clean report = %s/%s, want Unknown/Unknown", unknownOnly.SyncStatus, unknownOnly.HealthStatus)
	}

	// Concrete missing container alongside missing pkg snapshot must be OutOfSync/Unknown (not Unknown).
	missingContainer := CompareDocker(&DockerTarget{
		Containers: []DockerContainerTarget{{Name: "web", Image: "nginx:1.30"}},
	}, &DockerSnapshot{Containers: []DockerContainerActual{}})
	mixedMissing := &Report{
		Domains: []DomainResult{
			ComparePkg(&PkgTarget{Packages: []DeclaredPackage{{Name: "nginx", Version: "1.30"}}}, nil),
			missingContainer,
		},
	}
	mixedMissing.ComputeTotals()
	if mixedMissing.SyncStatus != SyncOutOfSync || mixedMissing.HealthStatus != HealthUnknown {
		t.Fatalf("unknown+missing-resource report = %s/%s, want OutOfSync/Unknown", mixedMissing.SyncStatus, mixedMissing.HealthStatus)
	}

	// Degraded wins over Unknown.
	degradedRes := DomainResult{Domain: DomainSystemd}
	addDiff(&degradedRes, "failed_units", "app.service", "ActiveState", "failed", "active", "failed")
	degradedAndUnknown := &Report{
		Domains: []DomainResult{
			ComparePkg(&PkgTarget{Packages: []DeclaredPackage{{Name: "nginx", Version: "1.30"}}}, nil),
			degradedRes,
		},
	}
	degradedAndUnknown.ComputeTotals()
	if degradedAndUnknown.SyncStatus != SyncOutOfSync || degradedAndUnknown.HealthStatus != HealthDegraded {
		t.Fatalf("unknown+degraded report = %s/%s, want OutOfSync/Degraded", degradedAndUnknown.SyncStatus, degradedAndUnknown.HealthStatus)
	}

	// DomainResult with both missing snapshot and expired_ignore stays OutOfSync/Degraded.
	domBoth := DomainResult{Domain: DomainPkg}
	addDiff(&domBoth, "snapshot", "pkg", "snapshot", "missing", "present", "<missing>")
	addDiff(&domBoth, "ignore_rule", "pkg/packages/old", "expires", "expired_ignore", ">=2026-12-27", "2026-12-01")
	domBoth.ComputeStatus()
	if domBoth.SyncStatus != SyncOutOfSync || domBoth.HealthStatus != HealthDegraded {
		t.Fatalf("domain unknown+expired_ignore = %s/%s, want OutOfSync/Degraded", domBoth.SyncStatus, domBoth.HealthStatus)
	}
}
