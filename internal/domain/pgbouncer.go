package domain

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// DefaultPgBouncerFDOverhead reserves FDs for sockets, logs, pipes, and control connections.
	DefaultPgBouncerFDOverhead = 32
	// DefaultPgBouncerFDLimitSoft is the fallback soft RLIMIT_NOFILE when omitted.
	DefaultPgBouncerFDLimitSoft = 1024
)

var (
	pbAliasRe      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)
	pbSettingKeyRe = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
	pbOwnerRe      = regexp.MustCompile(`^[a-z_][a-z0-9_-]*\$?$`)
	pbModeRe       = regexp.MustCompile(`^0?[0-7]{3,4}$`)
	pbSOPSFileRe   = regexp.MustCompile(`^secrets/[A-Za-z0-9._/-]+\.sops\.ya?ml$`)
	pbSHA256Re     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var pbHBATypes = map[string]bool{
	"local":     true,
	"host":      true,
	"hostssl":   true,
	"hostnossl": true,
}

var pbPoolModes = map[string]bool{
	"":            true,
	"session":     true,
	"transaction": true,
	"statement":   true,
}

var pbTLSSSLModes = map[string]bool{
	"require":     true,
	"verify-ca":   true,
	"verify-full": true,
}

// PgBouncerDBTarget declares one [databases] entry in pgbouncer.ini.
type PgBouncerDBTarget struct {
	Name             string `json:"name"`
	Host             string `json:"host"`
	Port             int    `json:"port"`
	DBName           string `json:"dbname"`
	PoolSize         int    `json:"pool_size"`
	MaxDBConnections int    `json:"max_db_connections"`
	ReservePoolSize  int    `json:"reserve_pool_size"`
	PoolMode         string `json:"pool_mode,omitempty"`
	Comment          string `json:"comment,omitempty"`
}

// ExpectedKV returns the canonical key-value representation for pgbouncer.ini comparison.
func (d PgBouncerDBTarget) ExpectedKV() map[string]string {
	kv := map[string]string{
		"host":               d.Host,
		"port":               strconv.Itoa(d.Port),
		"dbname":             d.DBName,
		"pool_size":          strconv.Itoa(d.PoolSize),
		"max_db_connections": strconv.Itoa(d.MaxDBConnections),
		"reserve_pool_size":  strconv.Itoa(d.ReservePoolSize),
	}
	if d.PoolMode != "" {
		kv["pool_mode"] = d.PoolMode
	}
	return kv
}

// PgBouncerHBARule declares one pgbouncer_hba.conf entry.
type PgBouncerHBARule struct {
	Type     string `json:"type"`
	Database string `json:"database"`
	User     string `json:"user"`
	Address  string `json:"address,omitempty"`
	Method   string `json:"method"`
	Comment  string `json:"comment,omitempty"`
}

// CanonicalLine formats the rule without comments for order-sensitive comparison.
func (r PgBouncerHBARule) CanonicalLine() string {
	if r.Type == "local" {
		return fmt.Sprintf("%s %s %s %s", r.Type, r.Database, r.User, r.Method)
	}
	return fmt.Sprintf("%s %s %s %s %s", r.Type, r.Database, r.User, r.Address, r.Method)
}

// PgBouncerTarget declares the expected PgBouncer configuration and metadata policy.
type PgBouncerTarget struct {
	Description            string              `json:"description,omitempty"`
	EtcDir                 string              `json:"etc_dir"`
	Owner                  string              `json:"owner"`
	Group                  string              `json:"group"`
	Mode                   string              `json:"mode"`
	UserlistMode           string              `json:"userlist_mode"`
	TLSDir                 string              `json:"tls_dir"`
	TLSDirMode             string              `json:"tls_dir_mode"`
	TLSFileMode            string              `json:"tls_file_mode"`
	TLSFiles               []string            `json:"tls_files,omitempty"`
	UserlistSopsFile       string              `json:"userlist_sops_file,omitempty"`
	UserlistExpectedCount  int                 `json:"userlist_expected_count"`
	UserlistExpectedRoles  []string            `json:"userlist_expected_roles,omitempty"`
	ExpectedUserlistSHA256 string              `json:"expected_userlist_sha256,omitempty"`
	FDLimitSoft            int                 `json:"fd_limit_soft"`
	Databases              []PgBouncerDBTarget `json:"databases"`
	Settings               map[string]string   `json:"settings"`
	HBARules               []PgBouncerHBARule  `json:"hba_rules"`
}

// FileStatMeta holds stat-only file or directory metadata (never file contents).
type FileStatMeta struct {
	Path  string `json:"path"`
	Type  string `json:"type"` // "regular file", "directory", or "MISSING"
	Mode  string `json:"mode"`
	Owner string `json:"owner"`
	Group string `json:"group"`
}

// PgBouncerSnapshot holds the read-only observed PgBouncer state.
// Userlist passwords/hashes and server.key contents are never stored here.
type PgBouncerSnapshot struct {
	Stats             map[string]FileStatMeta      `json:"stats,omitempty"`
	EtcEntries        []string                     `json:"etc_entries,omitempty"`
	TLSCertMeta       map[string]map[string]string `json:"tls_cert_meta,omitempty"`
	INIText           string                       `json:"ini_text,omitempty"`
	HBAText           string                       `json:"hba_text,omitempty"`
	UserlistLineCount *int                         `json:"userlist_line_count,omitempty"`
	UserlistRoles     []string                     `json:"userlist_roles,omitempty"`
	UserlistSHA256    string                       `json:"userlist_sha256,omitempty"`
}

// NormalizeFileMode trims a single leading zero from 4-digit octal modes ("0640" -> "640").
func NormalizeFileMode(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 4 && strings.HasPrefix(s, "0") {
		return s[1:]
	}
	return s
}

// ValidatePgBouncer validates PgBouncer configuration, modes, TLS paths, and FD budget.
func ValidatePgBouncer(target *PgBouncerTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainPgBouncer, Target: t, Message: msg})
	}

	if !isCanonicalAbsPath(target.EtcDir) {
		add("etc_dir", fmt.Sprintf("must be a canonical absolute path, got %q", target.EtcDir))
	}
	if !isCanonicalAbsPath(target.TLSDir) {
		add("tls_dir", fmt.Sprintf("must be a canonical absolute path, got %q", target.TLSDir))
	}
	if !pbOwnerRe.MatchString(target.Owner) {
		add("owner", fmt.Sprintf("invalid owner %q", target.Owner))
	}
	if !pbOwnerRe.MatchString(target.Group) {
		add("group", fmt.Sprintf("invalid group %q", target.Group))
	}
	for name, val := range map[string]string{
		"mode":          target.Mode,
		"userlist_mode": target.UserlistMode,
		"tls_dir_mode":  target.TLSDirMode,
		"tls_file_mode": target.TLSFileMode,
	} {
		if !pbModeRe.MatchString(val) {
			add(name, fmt.Sprintf("invalid octal mode %q", val))
		}
	}
	if pbModeRe.MatchString(target.UserlistMode) && NormalizeFileMode(target.UserlistMode) != "600" {
		add("userlist_mode", fmt.Sprintf("must be 0600, got %q", target.UserlistMode))
	}
	if pbModeRe.MatchString(target.TLSDirMode) && NormalizeFileMode(target.TLSDirMode) != "700" {
		add("tls_dir_mode", fmt.Sprintf("must be 0700, got %q", target.TLSDirMode))
	}
	if pbModeRe.MatchString(target.TLSFileMode) && NormalizeFileMode(target.TLSFileMode) != "600" {
		add("tls_file_mode", fmt.Sprintf("must be 0600, got %q", target.TLSFileMode))
	}

	if target.UserlistSopsFile != "" {
		if !pbSOPSFileRe.MatchString(target.UserlistSopsFile) || strings.Contains(target.UserlistSopsFile, "..") || strings.Contains(target.UserlistSopsFile, "//") {
			add("userlist_sops_file", fmt.Sprintf("invalid SOPS path %q", target.UserlistSopsFile))
		}
	}
	if target.ExpectedUserlistSHA256 != "" && !pbSHA256Re.MatchString(strings.ToLower(target.ExpectedUserlistSHA256)) {
		add("expected_userlist_sha256", fmt.Sprintf("invalid sha256 digest %q", target.ExpectedUserlistSHA256))
	}

	tlsPrefix := strings.TrimRight(target.TLSDir, "/") + "/"
	for _, p := range target.TLSFiles {
		if !isCanonicalAbsPath(p) {
			add("tls_files", fmt.Sprintf("invalid canonical absolute path %q", p))
		} else if isCanonicalAbsPath(target.TLSDir) && !strings.HasPrefix(p, tlsPrefix) {
			add("tls_files", fmt.Sprintf("tls file %q must reside under tls_dir %q", p, target.TLSDir))
		}
	}

	if target.UserlistExpectedCount < 1 {
		add("userlist_expected_count", fmt.Sprintf("must be >= 1, got %d", target.UserlistExpectedCount))
	}
	if len(target.UserlistExpectedRoles) > 0 && len(target.UserlistExpectedRoles) != target.UserlistExpectedCount {
		add("userlist_expected_roles", fmt.Sprintf("length (%d) must match userlist_expected_count (%d)",
			len(target.UserlistExpectedRoles), target.UserlistExpectedCount))
	}

	seenAliases := make(map[string]bool, len(target.Databases))
	const maxInt64 = int64(1<<63 - 1)
	var sumMaxDB int64
	fdOverflow := false
	for _, db := range target.Databases {
		if seenAliases[db.Name] {
			add("databases/"+db.Name, "duplicate database alias")
		}
		seenAliases[db.Name] = true
		if !pbAliasRe.MatchString(db.Name) {
			add("databases/"+db.Name, fmt.Sprintf("invalid alias %q", db.Name))
		}
		if db.Host == "" || strings.ContainsAny(db.Host, " \t\r\n#;=") {
			add("databases/"+db.Name, fmt.Sprintf("invalid host %q", db.Host))
		}
		if db.Port < 1 || db.Port > 65535 {
			add("databases/"+db.Name, fmt.Sprintf("port %d must be in 1..65535", db.Port))
		}
		if !pbAliasRe.MatchString(db.DBName) {
			add("databases/"+db.Name, fmt.Sprintf("invalid dbname %q", db.DBName))
		}
		if !pbPoolModes[db.PoolMode] {
			add("databases/"+db.Name, fmt.Sprintf("invalid pool_mode %q", db.PoolMode))
		}
		if db.PoolSize < 1 {
			add("databases/"+db.Name, fmt.Sprintf("pool_size must be >= 1, got %d", db.PoolSize))
		}
		if db.MaxDBConnections < db.PoolSize {
			add("databases/"+db.Name, fmt.Sprintf("max_db_connections (%d) must be >= pool_size (%d)", db.MaxDBConnections, db.PoolSize))
		}
		if db.ReservePoolSize < 0 {
			add("databases/"+db.Name, fmt.Sprintf("reserve_pool_size must be >= 0, got %d", db.ReservePoolSize))
		}
		if hasControlChars(db.Comment) {
			add("databases/"+db.Name, "comment contains forbidden control character")
		}
		if db.MaxDBConnections > 0 {
			if sumMaxDB > maxInt64-int64(db.MaxDBConnections) {
				fdOverflow = true
			} else {
				sumMaxDB += int64(db.MaxDBConnections)
			}
		}
	}

	for k, v := range target.Settings {
		if !pbSettingKeyRe.MatchString(k) {
			add("settings/"+k, fmt.Sprintf("invalid setting key %q", k))
		}
		if hasControlChars(v) {
			add("settings/"+k, "setting value contains forbidden control character")
		}
		if HasSecret(v) {
			add("settings/"+k, "setting value contains inline secret material")
		}
	}

	if target.Settings["auth_type"] != "hba" {
		add("settings/auth_type", fmt.Sprintf("must be 'hba', got %q", target.Settings["auth_type"]))
	}
	if !pbTLSSSLModes[target.Settings["client_tls_sslmode"]] {
		add("settings/client_tls_sslmode", fmt.Sprintf("must be one of require, verify-ca, verify-full; got %q", target.Settings["client_tls_sslmode"]))
	}

	fdLimit := int64(target.FDLimitSoft)
	if fdLimit == 0 {
		fdLimit = DefaultPgBouncerFDLimitSoft
	}
	maxClientStr := strings.TrimSpace(target.Settings["max_client_conn"])
	maxClient, err := strconv.ParseInt(maxClientStr, 10, 64)
	if err != nil || maxClient <= 0 {
		add("settings/max_client_conn", fmt.Sprintf("must be a positive integer, got %q", maxClientStr))
	} else if fdOverflow || maxClient > maxInt64-DefaultPgBouncerFDOverhead || maxClient+DefaultPgBouncerFDOverhead > maxInt64-sumMaxDB {
		add("fd_budget", fmt.Sprintf("FD budget overflow (max_client_conn=%s, sum_max_db=%d, overhead=%d, limit=%d)",
			maxClientStr, sumMaxDB, DefaultPgBouncerFDOverhead, fdLimit))
	} else {
		fdTotal := maxClient + sumMaxDB + DefaultPgBouncerFDOverhead
		if fdTotal > fdLimit {
			add("fd_budget", fmt.Sprintf("FD budget exceeded (%d + %d + %d = %d > %d)",
				maxClient, sumMaxDB, DefaultPgBouncerFDOverhead, fdTotal, fdLimit))
		}
	}

	for i, r := range target.HBARules {
		label := fmt.Sprintf("hba_rules[%d]", i)
		if !pbHBATypes[r.Type] {
			add(label, fmt.Sprintf("invalid HBA type %q", r.Type))
		}
		if r.Database == "" || strings.ContainsAny(r.Database, " \t\r\n#") {
			add(label, fmt.Sprintf("invalid database %q", r.Database))
		}
		if r.User == "" || strings.ContainsAny(r.User, " \t\r\n#") {
			add(label, fmt.Sprintf("invalid user %q", r.User))
		}
		if r.Method == "" || strings.ContainsAny(r.Method, " \t\r\n#") {
			add(label, fmt.Sprintf("invalid method %q", r.Method))
		}
		if r.Type != "local" && (r.Address == "" || strings.ContainsAny(r.Address, " \t\r\n#")) {
			add(label, fmt.Sprintf("invalid address %q", r.Address))
		}
		if hasControlChars(r.Comment) {
			add(label, "comment contains forbidden control character")
		}
	}

	return issues
}

// ParsePgBouncerINI parses [databases] and [pgbouncer] sections from pgbouncer.ini text.
func ParsePgBouncerINI(text string) (databases map[string]map[string]string, settings map[string]string) {
	databases = make(map[string]map[string]string)
	settings = make(map[string]string)
	section := ""
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch section {
		case "databases":
			kv := make(map[string]string)
			for _, tok := range strings.Fields(val) {
				if tk, tv, ok := strings.Cut(tok, "="); ok {
					kv[strings.TrimSpace(tk)] = strings.TrimSpace(tv)
				}
			}
			databases[key] = kv
		case "pgbouncer":
			settings[key] = val
		}
	}
	return databases, settings
}

// ParsePgBouncerHBA parses pgbouncer_hba.conf lines into canonical normalized rule strings.
func ParsePgBouncerHBA(text string) []string {
	var rules []string
	for _, rawLine := range strings.Split(text, "\n") {
		body, _, _ := strings.Cut(rawLine, "#")
		body = strings.TrimSpace(body)
		if body == "" {
			continue
		}
		fields := strings.Fields(body)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "local" && len(fields) == 4 {
			rules = append(rules, strings.Join(fields, " "))
		} else if fields[0] != "local" && len(fields) == 5 {
			rules = append(rules, strings.Join(fields, " "))
		} else {
			rules = append(rules, "MALFORMED "+body)
		}
	}
	return rules
}

func formatKVCanonical(m map[string]string) string {
	keys := slices.Sorted(maps.Keys(m))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, " ")
}

// ComparePgBouncer compares expected PgBouncer state against a metadata-safe live snapshot.
func ComparePgBouncer(target *PgBouncerTarget, actual *PgBouncerSnapshot) DomainResult {
	res := DomainResult{Domain: DomainPgBouncer, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "pgbouncer", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	etc := strings.TrimRight(target.EtcDir, "/")
	iniPath := etc + "/pgbouncer.ini"
	hbaPath := etc + "/pgbouncer_hba.conf"
	userlistPath := etc + "/userlist.txt"

	// 1. Stat-only ownership/mode verification (including TLS dir/files and userlist.txt).
	type statExpect struct {
		path  string
		ftype string
		mode  string
	}
	expectedStats := []statExpect{
		{target.TLSDir, "directory", target.TLSDirMode},
		{iniPath, "regular file", target.Mode},
		{hbaPath, "regular file", target.Mode},
		{userlistPath, "regular file", target.UserlistMode},
	}
	for _, p := range target.TLSFiles {
		expectedStats = append(expectedStats, statExpect{p, "regular file", target.TLSFileMode})
	}
	for _, exp := range expectedStats {
		meta, ok := actual.Stats[exp.path]
		if !ok || meta.Type == "MISSING" || meta.Type == "" {
			addDiff(&res, "files", exp.path, "exists", "missing", exp.ftype, "MISSING")
			continue
		}
		fileClean := true
		if meta.Type != exp.ftype {
			addDiff(&res, "files", exp.path, "type", "drifted", exp.ftype, meta.Type)
			fileClean = false
		}
		if meta.Owner != target.Owner {
			addDiff(&res, "files", exp.path, "owner", "drifted", target.Owner, meta.Owner)
			fileClean = false
		}
		if meta.Group != target.Group {
			addDiff(&res, "files", exp.path, "group", "drifted", target.Group, meta.Group)
			fileClean = false
		}
		wantMode := NormalizeFileMode(exp.mode)
		gotMode := NormalizeFileMode(meta.Mode)
		if gotMode != wantMode {
			addDiff(&res, "files", exp.path, "mode", "policy_violation", wantMode, gotMode)
			fileClean = false
		}
		if fileClean {
			res.Matched++
		}
	}

	// 2. Unmanaged backup files in etc_dir.
	for _, entry := range actual.EtcEntries {
		if strings.Contains(entry, ".bak") || strings.Contains(entry, "backup-") {
			addDiff(&res, "etc_dir", etc+"/"+entry, "unmanaged_backup", "unexpected", "absent", "present")
		}
	}

	// 3. pgbouncer.ini [databases] and [pgbouncer]
	liveDBs, liveSettings := ParsePgBouncerINI(actual.INIText)
	expDBs := make(map[string]map[string]string, len(target.Databases))
	for _, db := range target.Databases {
		expDBs[db.Name] = db.ExpectedKV()
	}
	allAliases := make(map[string]bool, len(expDBs)+len(liveDBs))
	for k := range expDBs {
		allAliases[k] = true
	}
	for k := range liveDBs {
		allAliases[k] = true
	}
	for _, alias := range slices.Sorted(maps.Keys(allAliases)) {
		ekv, eok := expDBs[alias]
		akv, aok := liveDBs[alias]
		if !aok {
			addDiff(&res, "databases", alias, "present", "missing", "present", "<missing>")
			continue
		}
		if !eok {
			addDiff(&res, "databases", alias, "present", "unexpected", "<absent>", "present")
			continue
		}
		if !maps.Equal(ekv, akv) {
			addDiff(&res, "databases", alias, "options", "drifted", formatKVCanonical(ekv), formatKVCanonical(akv))
			continue
		}
		res.Matched++
	}

	allSettingKeys := make(map[string]bool, len(target.Settings)+len(liveSettings))
	for k := range target.Settings {
		allSettingKeys[k] = true
	}
	for k := range liveSettings {
		allSettingKeys[k] = true
	}
	for _, k := range slices.Sorted(maps.Keys(allSettingKeys)) {
		ev, eok := target.Settings[k]
		av, aok := liveSettings[k]
		if !eok {
			addDiff(&res, "settings", k, "value", "unexpected", "<missing>", av)
			continue
		}
		if !aok {
			addDiff(&res, "settings", k, "value", "missing", ev, "<missing>")
			continue
		}
		if ev != av {
			addDiff(&res, "settings", k, "value", "drifted", ev, av)
			continue
		}
		res.Matched++
	}

	// 4. pgbouncer_hba.conf (order-sensitive)
	expHBA := make([]string, len(target.HBARules))
	for i, r := range target.HBARules {
		expHBA[i] = r.CanonicalLine()
	}
	liveHBA := ParsePgBouncerHBA(actual.HBAText)
	if !slices.Equal(expHBA, liveHBA) {
		maxLen := max(len(expHBA), len(liveHBA))
		for i := range maxLen {
			ev := "<absent>"
			if i < len(expHBA) {
				ev = expHBA[i]
			}
			av := "<missing>"
			if i < len(liveHBA) {
				av = liveHBA[i]
			}
			if ev != av {
				addDiff(&res, "hba_rules", fmt.Sprintf("rule[%d]", i+1), "rule", "drifted", ev, av)
			}
		}
	} else if len(expHBA) > 0 {
		res.Matched += len(expHBA)
	}

	// 5. userlist.txt metadata-only verification (fail-closed; NEVER passwords or hashes).
	if target.UserlistExpectedCount > 0 {
		if actual.UserlistLineCount == nil {
			addDiff(&res, "userlist", userlistPath, "line_count", "missing",
				strconv.Itoa(target.UserlistExpectedCount), "<missing>")
		} else if *actual.UserlistLineCount != target.UserlistExpectedCount {
			addDiff(&res, "userlist", userlistPath, "line_count", "drifted",
				strconv.Itoa(target.UserlistExpectedCount), strconv.Itoa(*actual.UserlistLineCount))
		} else {
			res.Matched++
		}
	}
	if len(target.UserlistExpectedRoles) > 0 {
		want := slices.Clone(target.UserlistExpectedRoles)
		slices.Sort(want)
		if len(actual.UserlistRoles) == 0 {
			addDiff(&res, "userlist", userlistPath, "roles", "missing", strings.Join(want, ","), "<missing>")
		} else {
			got := slices.Clone(actual.UserlistRoles)
			slices.Sort(got)
			if !slices.Equal(want, got) {
				addDiff(&res, "userlist", userlistPath, "roles", "drifted", strings.Join(want, ","), strings.Join(got, ","))
			} else {
				res.Matched++
			}
		}
	}
	if target.ExpectedUserlistSHA256 != "" {
		wantSHA := strings.ToLower(target.ExpectedUserlistSHA256)
		gotSHA := strings.ToLower(actual.UserlistSHA256)
		if gotSHA == "" {
			addDiff(&res, "userlist", userlistPath, "sha256", "missing", "sha256:"+shortHex(wantSHA), "<missing>")
		} else if gotSHA != wantSHA {
			addDiff(&res, "userlist", userlistPath, "sha256", "drifted", "sha256:"+shortHex(wantSHA), "sha256:"+shortHex(gotSHA))
		} else {
			res.Matched++
		}
	}

	res.ComputeStatus()
	return res
}

func shortHex(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
