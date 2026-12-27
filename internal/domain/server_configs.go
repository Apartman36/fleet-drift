package domain

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	scFilenameRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	scSysctlKeyRe  = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]*$`)
	scPromHubRe    = regexp.MustCompile(`^/etc/prometheus/[A-Za-z0-9._-]+\.yml$`)
	scVectorPathRe = regexp.MustCompile(`^/etc/vector/[A-Za-z0-9._-]+\.json$`)
	scDBNameRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
	scUFWRuleRe    = regexp.MustCompile(`^\[\s*\d+\]\s+(.+?)\s+(ALLOW IN|DENY IN|REJECT IN|LIMIT IN|ALLOW OUT|DENY OUT|REJECT OUT|LIMIT OUT|ALLOW FWD|DENY FWD)\s+(.+?)(?:\s+#.*)?$`)

	// ServerConfigsForbiddenKeyRe matches secret-bearing config keys forbidden in declarative server_configs YAML.
	// Pure RE2 (no lookaheads or backreferences).
	ServerConfigsForbiddenKeyRe = regexp.MustCompile(
		`(?i)(?:^|[_-])(?:requirepass|masterauth|redis[-_]password|fernet[-_]key|sql[-_]alchemy[-_]conn|` +
			`secret[-_]key|jwt[-_]secret|cipher[-_]pass|password|passwd|api[-_]key|bearer[-_]token|auth[-_]token|` +
			`primary[-_]conninfo)(?:$|[_-])|repo\d+[-_]s3[-_]key`,
	)

	scRedisSecretLineRe  = regexp.MustCompile(`(?i)^([[:space:]]*(?:requirepass|masterauth)[[:space:]]+).*$`)
	scRedisACLSecretRe   = regexp.MustCompile(`(?i)>(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s]+)|#[0-9a-f]{64}\b`)
	scINISecretLineRe    = regexp.MustCompile(`(?i)^([[:space:]]*[^#;]*(?:pass|key|secret|token)[^=]*=).*$`)
	scEnvSecretLineRe    = regexp.MustCompile(`(?i)^([[:space:]]*[^#]*(?:PASS|PASSWORD|TOKEN|SECRET|KEY)[^=]*=).*$`)
	scPromSecretLineRe   = regexp.MustCompile(`(?i)(^|[[:space:]])(api[-_]key|access[-_]key|auth[-_]token|credentials|authorization|bearer[-_]token|private[-_]key|secret[-_]key|password|passwd|token|secret)([[:space:]]*:[[:space:]]+)[^\s#].*$`)
	scPromSecretHeaderRe = regexp.MustCompile(`(?i)^([[:space:]]*(?:-\s+)?)(api[-_]key|access[-_]key|auth[-_]token|credentials|bearer[-_]token|private[-_]key|secret[-_]key|password|passwd|token|secret)[[:space:]]*:[[:space:]]*(?:[|>][-+]?[0-9]*[[:space:]]*)?(?:#.*)?$`)
	scJSONSecretRe       = regexp.MustCompile(`(?i)"(api[-_]key|access[-_]key|auth[-_]token|bearer[-_]token|cipher[-_]pass|credentials|authorization|fernet[-_]key|jwt[-_]secret|masterauth|password|passwd|primary[-_]conninfo|private[-_]key|redis[-_]password|requirepass|secret[-_]key|sql[-_]alchemy[-_]conn|token|secret|bearer|repo\d+[-_]s3[-_]key)"[[:space:]]*:[[:space:]]*"(?:\\.|[^"\\])*"`)
)

// airflowAllowedEnvKeys is the strict allowlist of non-secret Airflow environment variables.
var airflowAllowedEnvKeys = map[string]bool{
	"AIRFLOW__CORE__EXECUTOR":                       true,
	"AIRFLOW__CORE__DAGS_FOLDER":                    true,
	"AIRFLOW__CORE__LOAD_EXAMPLES":                  true,
	"AIRFLOW__CORE__DAGS_ARE_PAUSED_AT_CREATION":    true,
	"AIRFLOW__CORE__PARALLELISM":                    true,
	"AIRFLOW__CORE__MAX_ACTIVE_TASKS_PER_DAG":       true,
	"AIRFLOW__CORE__MAX_ACTIVE_RUNS_PER_DAG":        true,
	"AIRFLOW__CORE__DEFAULT_POOL_TASK_SLOT_COUNT":   true,
	"AIRFLOW__CORE__AUTH_MANAGER":                   true,
	"AIRFLOW__API__HOST":                            true,
	"AIRFLOW__API__PORT":                            true,
	"AIRFLOW__SCHEDULER__ENABLE_HEALTH_CHECK":       true,
	"AIRFLOW__SCHEDULER__PARSING_PROCESSES":         true,
	"AIRFLOW__SCHEDULER__MIN_FILE_PROCESS_INTERVAL": true,
	"AIRFLOW__LOGGING__BASE_LOG_FOLDER":             true,
	"AIRFLOW__WEBSERVER__WEB_SERVER_HOST":           true,
	"AIRFLOW__WEBSERVER__WEB_SERVER_PORT":           true,
	"AIRFLOW__METRICS__STATSD_ON":                   true,
}

// IsAirflowAllowedEnvKey reports whether key is in the non-secret Airflow env allowlist.
func IsAirflowAllowedEnvKey(key string) bool {
	return airflowAllowedEnvKeys[key]
}

// IsForbiddenServerConfigKey reports whether key matches a forbidden secret key name.
func IsForbiddenServerConfigKey(key string) bool {
	return ServerConfigsForbiddenKeyRe.MatchString(key)
}

// IsSafeServerConfigFilename validates a plain config filename (no slash, "..", or ".bak").
func IsSafeServerConfigFilename(name string) bool {
	if name == "" || !scFilenameRe.MatchString(name) || strings.Contains(name, "..") || strings.Contains(name, ".bak") {
		return false
	}
	return true
}

// IsSafeSysctlKey validates a sysctl parameter key.
func IsSafeSysctlKey(key string) bool {
	return scSysctlKeyRe.MatchString(key)
}

// IsSafeDBName validates a PostgreSQL database name used for Airflow pool inspection.
func IsSafeDBName(name string) bool {
	return scDBNameRe.MatchString(name)
}

// MaskRedisConfig masks ACL passwords (quoted/unquoted and SHA-256 hashes), requirepass/masterauth, and URL credentials.
func MaskRedisConfig(text string) string {
	lines := strings.Split(text, "\n")
	for i, raw := range lines {
		ln := scRedisSecretLineRe.ReplaceAllString(raw, "${1}<REDACTED>")
		fields := strings.Fields(ln)
		if len(fields) > 0 && strings.EqualFold(fields[0], "user") {
			ln = scRedisACLSecretRe.ReplaceAllStringFunc(ln, func(tok string) string {
				if strings.HasPrefix(tok, "#") {
					return "#<REDACTED>"
				}
				return "><REDACTED>"
			})
		}
		lines[i] = Redact(ln)
	}
	return strings.Join(lines, "\n")
}

// MaskPgBackRestConfig masks secret-bearing INI values and drops recovery-option lines.
func MaskPgBackRestConfig(text string) string {
	var out []string
	for _, raw := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(strings.ToLower(trimmed), "recovery-option") {
			continue
		}
		ln := scINISecretLineRe.ReplaceAllString(raw, "${1}<REDACTED>")
		out = append(out, Redact(ln))
	}
	return strings.Join(out, "\n")
}

func leadingIndent(s string) int {
	return len(s) - len(strings.TrimLeft(s, " \t"))
}

// MaskPrometheusConfig masks inline and next-line indented YAML secret assignments and URL credentials.
func MaskPrometheusConfig(text string) string {
	lines := strings.Split(text, "\n")
	inSecretBlock := false
	secretIndent := 0
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if inSecretBlock {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				lines[i] = raw
				continue
			}
			ind := leadingIndent(raw)
			if ind > secretIndent {
				lines[i] = raw[:ind] + "<REDACTED>"
				continue
			}
			inSecretBlock = false
		}
		if scPromSecretHeaderRe.MatchString(raw) {
			lines[i] = raw
			inSecretBlock = true
			secretIndent = leadingIndent(raw)
			continue
		}
		ln := scPromSecretLineRe.ReplaceAllString(raw, "${1}${2}${3}<REDACTED>")
		lines[i] = Redact(ln)
	}
	return strings.Join(lines, "\n")
}

// MaskDefaultEnvConfig masks env file keys containing PASS/PASSWORD/TOKEN/SECRET/KEY.
func MaskDefaultEnvConfig(text string) string {
	lines := strings.Split(text, "\n")
	for i, raw := range lines {
		ln := scEnvSecretLineRe.ReplaceAllString(raw, "${1}<REDACTED>")
		lines[i] = Redact(ln)
	}
	return strings.Join(lines, "\n")
}

// MaskVectorConfig masks JSON secret fields and URL credentials.
func MaskVectorConfig(text string) string {
	ln := scJSONSecretRe.ReplaceAllString(text, `"${1}": "<REDACTED>"`)
	return Redact(ln)
}

// FilterAirflowAllowedEnv parses an Airflow env file and retains ONLY allowlisted non-secret keys.
func FilterAirflowAllowedEnv(text string) map[string]string {
	out := make(map[string]string)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if !IsAirflowAllowedEnvKey(k) {
			continue
		}
		out[k] = Redact(strings.TrimSpace(v))
	}
	return out
}

// ServerConfigsRedisTarget declares audit-only non-secret Redis configuration.
type ServerConfigsRedisTarget struct {
	ConfPath         string            `json:"conf_path"`
	Owner            string            `json:"owner"`
	Group            string            `json:"group"`
	Mode             string            `json:"mode"`
	ManageMode       string            `json:"manage_mode"`
	Settings         map[string]string `json:"settings,omitempty"`
	ACLRulesRedacted []string          `json:"acl_rules_redacted,omitempty"`
}

// PgBackRestFileTarget declares one managed or audit-only pgBackRest INI file.
type PgBackRestFileTarget struct {
	Filename   string                       `json:"filename"`
	Owner      string                       `json:"owner"`
	Group      string                       `json:"group"`
	Mode       string                       `json:"mode"`
	ManageMode string                       `json:"manage_mode,omitempty"`
	Reason     string                       `json:"reason,omitempty"`
	Sections   map[string]map[string]string `json:"sections,omitempty"`
}

// ServerConfigsPgBackRestTarget declares pgBackRest configuration files.
type ServerConfigsPgBackRestTarget struct {
	Dir            string                 `json:"dir"`
	ManagedFiles   []PgBackRestFileTarget `json:"managed_files,omitempty"`
	AuditOnlyFiles []PgBackRestFileTarget `json:"audit_only_files,omitempty"`
}

// PrometheusDefaultTarget declares one /etc/default/<name> env baseline.
type PrometheusDefaultTarget struct {
	Name       string            `json:"name"`
	Owner      string            `json:"owner"`
	Group      string            `json:"group"`
	Mode       string            `json:"mode"`
	ManageMode string            `json:"manage_mode"`
	Comment    string            `json:"comment,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
}

// ServerConfigsPrometheusTarget declares Prometheus hub config, stat-only secret files, and defaults.
type ServerConfigsPrometheusTarget struct {
	Dir                 string                    `json:"dir"`
	HubConfigPath       string                    `json:"hub_config_path"`
	Owner               string                    `json:"owner"`
	Group               string                    `json:"group"`
	Mode                string                    `json:"mode"`
	ExternalSecretFiles []StatOnlyFile            `json:"external_secret_files,omitempty"`
	IgnoredDirEntries   []string                  `json:"ignored_dir_entries,omitempty"`
	Config              map[string]any            `json:"config,omitempty"`
	Defaults            []PrometheusDefaultTarget `json:"defaults,omitempty"`
}

// ServerConfigsVectorTarget declares Vector non-secret JSON configuration.
type ServerConfigsVectorTarget struct {
	ConfigPath string         `json:"config_path"`
	Owner      string         `json:"owner"`
	Group      string         `json:"group"`
	Mode       string         `json:"mode"`
	ManageMode string         `json:"manage_mode"`
	Config     map[string]any `json:"config,omitempty"`
}

// SysctlFileTarget declares one /etc/sysctl.d/*.conf file and its expected live settings.
type SysctlFileTarget struct {
	Filename string            `json:"filename"`
	Owner    string            `json:"owner"`
	Group    string            `json:"group"`
	Mode     string            `json:"mode"`
	Comment  string            `json:"comment,omitempty"`
	Settings map[string]string `json:"settings,omitempty"`
}

// ServerConfigsSysctlTarget declares sysctl drop-in files and live values.
type ServerConfigsSysctlTarget struct {
	Dir               string             `json:"dir"`
	IgnoredDirEntries []string           `json:"ignored_dir_entries,omitempty"`
	ManagedFiles      []SysctlFileTarget `json:"managed_files,omitempty"`
}

// LogrotateFileTarget declares one /etc/logrotate.d/<name> file.
type LogrotateFileTarget struct {
	Name    string `json:"name"`
	Owner   string `json:"owner"`
	Group   string `json:"group"`
	Mode    string `json:"mode"`
	Content string `json:"content"`
}

// ServerConfigsLogrotateTarget declares logrotate drop-in files.
type ServerConfigsLogrotateTarget struct {
	Dir          string                `json:"dir"`
	ManagedFiles []LogrotateFileTarget `json:"managed_files,omitempty"`
}

// UFWRuleTarget declares one expected UFW firewall rule tuple.
type UFWRuleTarget struct {
	To     string `json:"to"`
	Action string `json:"action"`
	From   string `json:"from"`
}

// ServerConfigsUFWTarget declares the audit-only UFW baseline.
type ServerConfigsUFWTarget struct {
	ManageMode     string          `json:"manage_mode"`
	ExpectedStatus string          `json:"expected_status"`
	Rules          []UFWRuleTarget `json:"rules,omitempty"`
}

// ServerConfigsAirflowTarget declares allowlisted non-secret Airflow env keys and pool slot counts.
type ServerConfigsAirflowTarget struct {
	ManageMode   string            `json:"manage_mode"`
	EnvPath      string            `json:"env_path"`
	DBPort       int               `json:"db_port"`
	DBName       string            `json:"db_name"`
	NonSecretEnv map[string]string `json:"non_secret_env,omitempty"`
	Pools        map[string]int    `json:"pools,omitempty"`
}

// ServerConfigsTarget holds all declarative non-secret server_configs baselines.
type ServerConfigsTarget struct {
	Redis         *ServerConfigsRedisTarget      `json:"redis,omitempty"`
	PgBackRest    *ServerConfigsPgBackRestTarget `json:"pgbackrest,omitempty"`
	Prometheus    *ServerConfigsPrometheusTarget `json:"prometheus,omitempty"`
	Vector        *ServerConfigsVectorTarget     `json:"vector,omitempty"`
	Sysctl        *ServerConfigsSysctlTarget     `json:"sysctl,omitempty"`
	Logrotate     *ServerConfigsLogrotateTarget  `json:"logrotate,omitempty"`
	UFW           *ServerConfigsUFWTarget        `json:"ufw,omitempty"`
	Airflow       *ServerConfigsAirflowTarget    `json:"airflow,omitempty"`
	ForbiddenKeys []string                       `json:"forbidden_keys,omitempty"`
}

// FileMetaActual holds observed stat metadata ONLY (no contents or hashes).
type FileMetaActual struct {
	Path  string `json:"path"`
	Mode  string `json:"mode"`
	Owner string `json:"owner"`
	Group string `json:"group"`
}

// RedisConfigActual holds masked non-secret Redis config state.
type RedisConfigActual struct {
	Meta             *FileMetaActual   `json:"meta,omitempty"`
	Settings         map[string]string `json:"settings,omitempty"`
	ACLRulesRedacted []string          `json:"acl_rules_redacted,omitempty"`
}

// PgBackRestActual holds pgBackRest directory entries and masked INI sections.
type PgBackRestActual struct {
	DirEntries []string                                `json:"dir_entries,omitempty"`
	FileMeta   map[string]FileMetaActual               `json:"file_meta,omitempty"`
	Files      map[string]map[string]map[string]string `json:"files,omitempty"`
}

// PrometheusActual holds Prometheus directory entries, stat-only secret file metadata, parsed hub config, and defaults.
type PrometheusActual struct {
	DirEntries          []string                     `json:"dir_entries,omitempty"`
	HubMeta             *FileMetaActual              `json:"hub_meta,omitempty"`
	ExternalSecretStats map[string]FileMetaActual    `json:"external_secret_stats,omitempty"`
	Config              map[string]any               `json:"config,omitempty"`
	DefaultsMeta        map[string]FileMetaActual    `json:"defaults_meta,omitempty"`
	Defaults            map[string]map[string]string `json:"defaults,omitempty"`
}

// VectorActual holds Vector file metadata and parsed non-secret JSON config.
type VectorActual struct {
	Meta   *FileMetaActual `json:"meta,omitempty"`
	Config map[string]any  `json:"config,omitempty"`
}

// SysctlActual holds sysctl.d directory entries, file settings, metadata, and live sysctl -n values.
type SysctlActual struct {
	DirEntries []string                     `json:"dir_entries,omitempty"`
	FileMeta   map[string]FileMetaActual    `json:"file_meta,omitempty"`
	Files      map[string]map[string]string `json:"files,omitempty"`
	Live       map[string]string            `json:"live,omitempty"`
}

// LogrotateActual holds logrotate.d file metadata and contents.
type LogrotateActual struct {
	FileMeta map[string]FileMetaActual `json:"file_meta,omitempty"`
	Files    map[string]string         `json:"files,omitempty"`
}

// UFWActual holds observed UFW status and parsed rules.
type UFWActual struct {
	Status string          `json:"status"`
	Rules  []UFWRuleTarget `json:"rules,omitempty"`
}

// AirflowActual holds allowlisted non-secret env keys and slot_pool counts.
type AirflowActual struct {
	NonSecretEnv map[string]string `json:"non_secret_env,omitempty"`
	Pools        map[string]int    `json:"pools,omitempty"`
}

// ServerConfigsSnapshot is the read-only host snapshot for the server_configs domain.
type ServerConfigsSnapshot struct {
	Redis      *RedisConfigActual `json:"redis,omitempty"`
	PgBackRest *PgBackRestActual  `json:"pgbackrest,omitempty"`
	Prometheus *PrometheusActual  `json:"prometheus,omitempty"`
	Vector     *VectorActual      `json:"vector,omitempty"`
	Sysctl     *SysctlActual      `json:"sysctl,omitempty"`
	Logrotate  *LogrotateActual   `json:"logrotate,omitempty"`
	UFW        *UFWActual         `json:"ufw,omitempty"`
	Airflow    *AirflowActual     `json:"airflow,omitempty"`
}

func checkForbiddenAnyKeys(val any, curPath string, add func(target, msg string)) {
	switch typed := val.(type) {
	case map[string]any:
		keys := slices.Sorted(maps.Keys(typed))
		for _, k := range keys {
			next := k
			if curPath != "" {
				next = curPath + "." + k
			}
			if IsForbiddenServerConfigKey(k) {
				add(next, "forbidden secret key in declarative server_configs")
			}
			checkForbiddenAnyKeys(typed[k], next, add)
		}
	case []any:
		for i, item := range typed {
			checkForbiddenAnyKeys(item, fmt.Sprintf("%s[%d]", curPath, i), add)
		}
	}
}

func checkForbiddenStringMapKeys(m map[string]string, prefix string, add func(target, msg string)) {
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if IsForbiddenServerConfigKey(k) {
			add(prefix+"."+k, "forbidden secret key in declarative server_configs")
		}
	}
}

func validateFileMeta(label, owner, group, mode string, add func(target, msg string)) {
	if owner != "" && !pbOwnerRe.MatchString(owner) {
		add(label, fmt.Sprintf("invalid owner %q", owner))
	}
	if group != "" && !pbOwnerRe.MatchString(group) {
		add(label, fmt.Sprintf("invalid group %q", group))
	}
	if mode != "" && !pbModeRe.MatchString(mode) {
		add(label, fmt.Sprintf("invalid mode %q", mode))
	}
}

// ValidateServerConfigs validates all server_configs policy invariants and rejects secret keys.
func ValidateServerConfigs(target *ServerConfigsTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainServerConfigs, Target: t, Message: msg})
	}

	// Keys caught while walking raw YAML (including unknown/extra fields).
	for _, keyPath := range target.ForbiddenKeys {
		add(keyPath, "forbidden secret key in declarative server_configs")
	}

	if r := target.Redis; r != nil {
		if r.ManageMode != "audit_only" {
			add("redis.manage_mode", fmt.Sprintf("must be 'audit_only' (got %q)", r.ManageMode))
		}
		if r.ConfPath == "" || !isCanonicalAbsPath(r.ConfPath) {
			add("redis.conf_path", fmt.Sprintf("must be a canonical absolute path (got %q)", r.ConfPath))
		}
		validateFileMeta("redis", r.Owner, r.Group, r.Mode, add)
		checkForbiddenStringMapKeys(r.Settings, "redis.settings", add)
		for i, acl := range r.ACLRulesRedacted {
			if !strings.Contains(acl, "><REDACTED>") {
				add(fmt.Sprintf("redis.acl_rules_redacted[%d]", i), "ACL rule must mask password as '><REDACTED>'")
			}
		}
	}

	if p := target.PgBackRest; p != nil {
		if p.Dir == "" || !isCanonicalAbsPath(p.Dir) {
			add("pgbackrest.dir", fmt.Sprintf("must be a canonical absolute path (got %q)", p.Dir))
		}
		seen := make(map[string]bool)
		for _, f := range p.ManagedFiles {
			label := "pgbackrest.managed_files." + f.Filename
			if !IsSafeServerConfigFilename(f.Filename) {
				add(label, fmt.Sprintf("invalid or forbidden filename %q", f.Filename))
			} else if seen[f.Filename] {
				add(label, "duplicate filename")
			}
			seen[f.Filename] = true
			if f.ManageMode != "" && f.ManageMode != "managed" {
				add(label, fmt.Sprintf("managed_files entry must have manage_mode='managed' (got %q)", f.ManageMode))
			}
			validateFileMeta(label, f.Owner, f.Group, f.Mode, add)
			for sec, kv := range f.Sections {
				checkForbiddenStringMapKeys(kv, label+".["+sec+"]", add)
			}
		}
		for _, f := range p.AuditOnlyFiles {
			label := "pgbackrest.audit_only_files." + f.Filename
			if !IsSafeServerConfigFilename(f.Filename) {
				add(label, fmt.Sprintf("invalid or forbidden filename %q", f.Filename))
			} else if seen[f.Filename] {
				add(label, "duplicate filename")
			}
			seen[f.Filename] = true
			validateFileMeta(label, f.Owner, f.Group, f.Mode, add)
			for sec, kv := range f.Sections {
				checkForbiddenStringMapKeys(kv, label+".["+sec+"]", add)
			}
		}
	}

	if pr := target.Prometheus; pr != nil {
		if pr.Dir == "" || !isCanonicalAbsPath(pr.Dir) {
			add("prometheus.dir", fmt.Sprintf("must be a canonical absolute path (got %q)", pr.Dir))
		}
		if !scPromHubRe.MatchString(pr.HubConfigPath) || strings.Contains(pr.HubConfigPath, "..") {
			add("prometheus.hub_config_path", fmt.Sprintf("invalid hub_config_path %q", pr.HubConfigPath))
		}
		validateFileMeta("prometheus", pr.Owner, pr.Group, pr.Mode, add)
		checkForbiddenAnyKeys(pr.Config, "prometheus.config", add)
		seenSecret := make(map[string]bool)
		for _, s := range pr.ExternalSecretFiles {
			if !isCanonicalAbsPath(s.Path) {
				add("prometheus.external_secret_files", fmt.Sprintf("invalid path %q", s.Path))
				continue
			}
			if seenSecret[s.Path] {
				add(s.Path, "duplicate external_secret_files path")
				continue
			}
			seenSecret[s.Path] = true
			validateFileMeta(s.Path, s.Owner, s.Group, s.Mode, add)
			if strings.TrimSpace(s.Reason) == "" {
				add(s.Path, "external_secret_files entry requires explanatory reason")
			}
		}
		for _, d := range pr.Defaults {
			label := "prometheus.defaults." + d.Name
			if !IsSafeServerConfigFilename(d.Name) {
				add(label, fmt.Sprintf("invalid or forbidden filename %q", d.Name))
			}
			validateFileMeta(label, d.Owner, d.Group, d.Mode, add)
			checkForbiddenStringMapKeys(d.Env, label+".env", add)
		}
	}

	if v := target.Vector; v != nil {
		if !scVectorPathRe.MatchString(v.ConfigPath) || strings.Contains(v.ConfigPath, "..") {
			add("vector.config_path", fmt.Sprintf("invalid vector config_path %q", v.ConfigPath))
		}
		validateFileMeta("vector", v.Owner, v.Group, v.Mode, add)
		checkForbiddenAnyKeys(v.Config, "vector.config", add)
	}

	if s := target.Sysctl; s != nil {
		if s.Dir == "" || !isCanonicalAbsPath(s.Dir) {
			add("sysctl.dir", fmt.Sprintf("must be a canonical absolute path (got %q)", s.Dir))
		}
		for _, f := range s.ManagedFiles {
			label := "sysctl." + f.Filename
			if !IsSafeServerConfigFilename(f.Filename) || !strings.HasSuffix(f.Filename, ".conf") {
				add(label, fmt.Sprintf("invalid sysctl filename %q (must end with .conf)", f.Filename))
			}
			validateFileMeta(label, f.Owner, f.Group, f.Mode, add)
			if len(f.Settings) == 0 {
				add(label, "sysctl settings must be non-empty")
			}
			for _, k := range slices.Sorted(maps.Keys(f.Settings)) {
				if !IsSafeSysctlKey(k) {
					add(label, fmt.Sprintf("invalid sysctl key %q", k))
				}
			}
			checkForbiddenStringMapKeys(f.Settings, label+".settings", add)
		}
	}

	if lr := target.Logrotate; lr != nil {
		if lr.Dir == "" || !isCanonicalAbsPath(lr.Dir) {
			add("logrotate.dir", fmt.Sprintf("must be a canonical absolute path (got %q)", lr.Dir))
		}
		for _, f := range lr.ManagedFiles {
			label := "logrotate." + f.Name
			if !IsSafeServerConfigFilename(f.Name) {
				add(label, fmt.Sprintf("invalid or forbidden filename %q", f.Name))
			}
			validateFileMeta(label, f.Owner, f.Group, f.Mode, add)
			if strings.TrimSpace(f.Content) == "" {
				add(label, "logrotate content must be non-empty")
			}
		}
	}

	if u := target.UFW; u != nil {
		if u.ManageMode != "audit_only" {
			add("ufw.manage_mode", fmt.Sprintf("must be 'audit_only' (got %q)", u.ManageMode))
		}
		if u.ExpectedStatus != "active" && u.ExpectedStatus != "inactive" {
			add("ufw.expected_status", fmt.Sprintf("must be 'active' or 'inactive' (got %q)", u.ExpectedStatus))
		}
		if len(u.Rules) == 0 {
			add("ufw.rules", "rules must be non-empty")
		}
		for i, rule := range u.Rules {
			if strings.TrimSpace(rule.To) == "" || strings.TrimSpace(rule.Action) == "" || strings.TrimSpace(rule.From) == "" {
				add(fmt.Sprintf("ufw.rules[%d]", i), "rule requires non-empty to, action, and from")
			}
		}
	}

	if af := target.Airflow; af != nil {
		if af.ManageMode != "audit_only" {
			add("airflow.manage_mode", fmt.Sprintf("must be 'audit_only' (got %q)", af.ManageMode))
		}
		if af.EnvPath != "" && !isCanonicalAbsPath(af.EnvPath) {
			add("airflow.env_path", fmt.Sprintf("must be a canonical absolute path (got %q)", af.EnvPath))
		}
		if af.DBPort < 0 || af.DBPort > 65535 {
			add("airflow.db_port", fmt.Sprintf("invalid db_port %d", af.DBPort))
		}
		if af.DBName != "" && !IsSafeDBName(af.DBName) {
			add("airflow.db_name", fmt.Sprintf("invalid db_name %q", af.DBName))
		}
		for _, k := range slices.Sorted(maps.Keys(af.NonSecretEnv)) {
			if !IsAirflowAllowedEnvKey(k) {
				add("airflow.non_secret_env."+k, "non-allowlisted key in airflow.non_secret_env")
			}
		}
		for _, pname := range slices.Sorted(maps.Keys(af.Pools)) {
			if af.Pools[pname] < 1 {
				add("airflow.pools."+pname, fmt.Sprintf("pool slots must be >= 1 (got %d)", af.Pools[pname]))
			}
		}
	}

	return issues
}

// ParseRedisKV parses masked Redis configuration lines into key/value settings and ACL rules.
func ParseRedisKV(text string) (map[string]string, []string) {
	settings := make(map[string]string)
	var acls []string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.EqualFold(fields[0], "user") {
			acls = append(acls, line)
			continue
		}
		if len(fields) >= 2 {
			idx := strings.IndexAny(line, " \t")
			if idx > 0 {
				settings[line[:idx]] = strings.TrimSpace(line[idx:])
			}
		}
	}
	return settings, acls
}

// ParsePgBackRestINI parses masked pgBackRest INI sections, skipping recovery-option keys.
func ParsePgBackRestINI(text string) map[string]map[string]string {
	out := make(map[string]map[string]string)
	var section string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			if _, ok := out[section]; !ok {
				out[section] = make(map[string]string)
			}
			continue
		}
		if section == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if strings.EqualFold(k, "recovery-option") {
			continue
		}
		out[section][k] = strings.TrimSpace(v)
	}
	return out
}

// ParseEnvKV parses simple KEY=VALUE lines (skipping blanks and comments).
func ParseEnvKV(text string) map[string]string {
	out := make(map[string]string)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

// ParseUFWStatus parses `ufw status numbered` output into status and rule tuples.
func ParseUFWStatus(text string) (string, []UFWRuleTarget) {
	status := "unknown"
	var rules []UFWRuleTarget
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Status:") {
			_, rest, _ := strings.Cut(line, ":")
			status = strings.ToLower(strings.TrimSpace(rest))
			continue
		}
		m := scUFWRuleRe.FindStringSubmatch(line)
		if len(m) == 4 {
			rules = append(rules, UFWRuleTarget{
				To:     normalizeSpaces(m[1]),
				Action: normalizeSpaces(m[2]),
				From:   normalizeSpaces(m[3]),
			})
		}
	}
	return status, rules
}

func normalizeSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func ruleKey(r UFWRuleTarget) string {
	return normalizeSpaces(r.To) + " " + normalizeSpaces(r.Action) + " " + normalizeSpaces(r.From)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float64:
		return n, true
	case float32:
		return float64(n), true
	default:
		return 0, false
	}
}

func compareAnyDiffs(res *DomainResult, section, target, pathPrefix string, want, got any) {
	if want == nil && got == nil {
		return
	}
	if wm, ok := want.(map[string]any); ok {
		gm, ok2 := got.(map[string]any)
		if !ok2 {
			addDiff(res, section, target, pathPrefix, "drifted", fmt.Sprintf("%v", want), fmt.Sprintf("%v", got))
			return
		}
		keySet := make(map[string]bool, len(wm)+len(gm))
		for k := range wm {
			keySet[k] = true
		}
		for k := range gm {
			keySet[k] = true
		}
		for _, k := range slices.Sorted(maps.Keys(keySet)) {
			next := k
			if pathPrefix != "" {
				next = pathPrefix + "." + k
			}
			wv, hasW := wm[k]
			gv, hasG := gm[k]
			if !hasG {
				addDiff(res, section, target, next, "missing", fmt.Sprintf("%v", wv), "<missing>")
			} else if !hasW {
				addDiff(res, section, target, next, "unexpected", "<absent>", fmt.Sprintf("%v", gv))
			} else {
				compareAnyDiffs(res, section, target, next, wv, gv)
			}
		}
		return
	}
	if ws, ok := want.([]any); ok {
		gs, ok2 := got.([]any)
		if !ok2 {
			addDiff(res, section, target, pathPrefix, "drifted", fmt.Sprintf("%v", want), fmt.Sprintf("%v", got))
			return
		}
		if len(ws) != len(gs) {
			addDiff(res, section, target, pathPrefix+".len", "drifted", strconv.Itoa(len(ws)), strconv.Itoa(len(gs)))
		}
		n := len(ws)
		if len(gs) < n {
			n = len(gs)
		}
		for i := 0; i < n; i++ {
			compareAnyDiffs(res, section, target, fmt.Sprintf("%s[%d]", pathPrefix, i), ws[i], gs[i])
		}
		return
	}
	if wf, ok := toFloat(want); ok {
		if gf, ok2 := toFloat(got); ok2 && wf == gf {
			return
		}
	}
	ws := fmt.Sprintf("%v", want)
	gs := fmt.Sprintf("%v", got)
	if ws != gs {
		addDiff(res, section, target, pathPrefix, "drifted", ws, gs)
	}
}

func compareMeta(res *DomainResult, section, target, wantOwner, wantGroup, wantMode string, act *FileMetaActual, modeStatus string) bool {
	if wantOwner == "" && wantGroup == "" && wantMode == "" {
		return true
	}
	if act == nil {
		addDiff(res, section, target, "metadata", "missing", "present", "<missing>")
		return false
	}
	clean := true
	if wantMode != "" && NormalizeFileMode(act.Mode) != NormalizeFileMode(wantMode) {
		addDiff(res, section, target, "mode", modeStatus, NormalizeFileMode(wantMode), NormalizeFileMode(act.Mode))
		clean = false
	}
	if wantOwner != "" && act.Owner != wantOwner {
		addDiff(res, section, target, "owner", "drifted", wantOwner, act.Owner)
		clean = false
	}
	if wantGroup != "" && act.Group != wantGroup {
		addDiff(res, section, target, "group", "drifted", wantGroup, act.Group)
		clean = false
	}
	return clean
}

// CompareServerConfigs compares declarative server_configs targets against a read-only host snapshot.
func CompareServerConfigs(target *ServerConfigsTarget, actual *ServerConfigsSnapshot) DomainResult {
	res := DomainResult{Domain: DomainServerConfigs, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "server_configs", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	// 1. Redis
	if r := target.Redis; r != nil {
		if actual.Redis == nil {
			addDiff(&res, "redis", r.ConfPath, "exists", "missing", "present", "<missing>")
		} else {
			clean := compareMeta(&res, "redis", r.ConfPath, r.Owner, r.Group, r.Mode, actual.Redis.Meta, "drifted")
			for _, k := range slices.Sorted(maps.Keys(r.Settings)) {
				got, ok := actual.Redis.Settings[k]
				if !ok {
					addDiff(&res, "redis", r.ConfPath, k, "missing", r.Settings[k], "<missing>")
					clean = false
				} else if got != r.Settings[k] {
					addDiff(&res, "redis", r.ConfPath, k, "drifted", r.Settings[k], got)
					clean = false
				}
			}
			if !slices.Equal(actual.Redis.ACLRulesRedacted, r.ACLRulesRedacted) {
				addDiff(&res, "redis", r.ConfPath, "acl_rules", "drifted",
					strings.Join(r.ACLRulesRedacted, "; "),
					strings.Join(actual.Redis.ACLRulesRedacted, "; "))
				clean = false
			}
			if clean {
				res.Matched++
			}
		}
	}

	// 2. pgBackRest
	if p := target.PgBackRest; p != nil {
		if actual.PgBackRest == nil {
			addDiff(&res, "pgbackrest", p.Dir, "exists", "missing", "present", "<missing>")
		} else {
			expectedNames := make(map[string]bool)
			allSpecs := append(slices.Clone(p.ManagedFiles), p.AuditOnlyFiles...)
			for _, spec := range allSpecs {
				expectedNames[spec.Filename] = true
			}
			for _, entry := range actual.PgBackRest.DirEntries {
				if !expectedNames[entry] {
					addDiff(&res, "pgbackrest", entry, "unmanaged_file", "unexpected", "<absent>", entry)
				}
			}
			for _, spec := range allSpecs {
				clean := true
				actualINI, exists := actual.PgBackRest.Files[spec.Filename]
				if !exists {
					addDiff(&res, "pgbackrest", spec.Filename, "exists", "missing", "present", "<missing>")
					continue
				}
				var metaPtr *FileMetaActual
				if meta, ok := actual.PgBackRest.FileMeta[spec.Filename]; ok {
					m := meta
					metaPtr = &m
				}
				if !compareMeta(&res, "pgbackrest", spec.Filename, spec.Owner, spec.Group, spec.Mode, metaPtr, "drifted") {
					clean = false
				}
				for _, sec := range slices.Sorted(maps.Keys(spec.Sections)) {
					kv := spec.Sections[sec]
					for _, k := range slices.Sorted(maps.Keys(kv)) {
						got, ok := actualINI[sec][k]
						if !ok {
							addDiff(&res, "pgbackrest", spec.Filename+":["+sec+"]", k, "missing", kv[k], "<missing>")
							clean = false
						} else if got != kv[k] {
							addDiff(&res, "pgbackrest", spec.Filename+":["+sec+"]", k, "drifted", kv[k], got)
							clean = false
						}
					}
				}
				if clean {
					res.Matched++
				}
			}
		}
	}

	// 3. Prometheus + stat-only secret files + /etc/default/prometheus*
	if pr := target.Prometheus; pr != nil {
		if actual.Prometheus == nil {
			addDiff(&res, "prometheus", pr.HubConfigPath, "exists", "missing", "present", "<missing>")
		} else {
			expectedEntries := map[string]bool{path.Base(pr.HubConfigPath): true}
			for _, e := range pr.IgnoredDirEntries {
				expectedEntries[e] = true
			}
			for _, entry := range actual.Prometheus.DirEntries {
				if !expectedEntries[entry] {
					addDiff(&res, "prometheus", entry, "unmanaged_file", "unexpected", "<absent>", entry)
				}
			}
			for _, sf := range pr.ExternalSecretFiles {
				meta, ok := actual.Prometheus.ExternalSecretStats[sf.Path]
				if !ok {
					addDiff(&res, "prometheus", sf.Path, "exists", "missing", "present", "<missing>")
					continue
				}
				m := meta
				if compareMeta(&res, "prometheus", sf.Path, sf.Owner, sf.Group, sf.Mode, &m, "policy_violation") {
					res.Matched++
				}
			}
			if pr.Config != nil {
				before := len(res.Diffs)
				compareMeta(&res, "prometheus", pr.HubConfigPath, pr.Owner, pr.Group, pr.Mode, actual.Prometheus.HubMeta, "drifted")
				if actual.Prometheus.Config == nil {
					addDiff(&res, "prometheus", pr.HubConfigPath, "config", "missing", "present", "<missing>")
				} else {
					compareAnyDiffs(&res, "prometheus", pr.HubConfigPath, "config", pr.Config, actual.Prometheus.Config)
				}
				if len(res.Diffs) == before {
					res.Matched++
				}
			}
			for _, def := range pr.Defaults {
				clean := true
				gotEnv, exists := actual.Prometheus.Defaults[def.Name]
				if !exists {
					addDiff(&res, "default_prometheus", def.Name, "exists", "missing", "present", "<missing>")
					continue
				}
				var metaPtr *FileMetaActual
				if meta, ok := actual.Prometheus.DefaultsMeta[def.Name]; ok {
					m := meta
					metaPtr = &m
				}
				if !compareMeta(&res, "default_prometheus", def.Name, def.Owner, def.Group, def.Mode, metaPtr, "drifted") {
					clean = false
				}
				for _, k := range slices.Sorted(maps.Keys(def.Env)) {
					got, ok := gotEnv[k]
					if !ok {
						addDiff(&res, "default_prometheus", def.Name, k, "missing", def.Env[k], "<missing>")
						clean = false
					} else if got != def.Env[k] {
						addDiff(&res, "default_prometheus", def.Name, k, "drifted", def.Env[k], got)
						clean = false
					}
				}
				if clean {
					res.Matched++
				}
			}
		}
	}

	// 4. Vector
	if v := target.Vector; v != nil {
		if actual.Vector == nil {
			addDiff(&res, "vector", v.ConfigPath, "exists", "missing", "present", "<missing>")
		} else {
			before := len(res.Diffs)
			compareMeta(&res, "vector", v.ConfigPath, v.Owner, v.Group, v.Mode, actual.Vector.Meta, "drifted")
			if v.Config != nil {
				if actual.Vector.Config == nil {
					addDiff(&res, "vector", v.ConfigPath, "config", "missing", "present", "<missing>")
				} else {
					compareAnyDiffs(&res, "vector", v.ConfigPath, "config", v.Config, actual.Vector.Config)
				}
			}
			if len(res.Diffs) == before {
				res.Matched++
			}
		}
	}

	// 5. sysctl (dir entries + files + live sysctl -n)
	if s := target.Sysctl; s != nil {
		if actual.Sysctl == nil {
			addDiff(&res, "sysctl", s.Dir, "exists", "missing", "present", "<missing>")
		} else {
			expectedEntries := make(map[string]bool)
			for _, f := range s.ManagedFiles {
				expectedEntries[f.Filename] = true
			}
			for _, e := range s.IgnoredDirEntries {
				expectedEntries[e] = true
			}
			for _, entry := range actual.Sysctl.DirEntries {
				if !expectedEntries[entry] {
					addDiff(&res, "sysctl", entry, "unmanaged_file", "unexpected", "<absent>", entry)
				}
			}
			for _, f := range s.ManagedFiles {
				clean := true
				fileKV, exists := actual.Sysctl.Files[f.Filename]
				if !exists {
					addDiff(&res, "sysctl", f.Filename, "exists", "missing", "present", "<missing>")
					clean = false
				} else {
					var metaPtr *FileMetaActual
					if meta, ok := actual.Sysctl.FileMeta[f.Filename]; ok {
						m := meta
						metaPtr = &m
					}
					if !compareMeta(&res, "sysctl", f.Filename, f.Owner, f.Group, f.Mode, metaPtr, "drifted") {
						clean = false
					}
				}
				for _, k := range slices.Sorted(maps.Keys(f.Settings)) {
					want := f.Settings[k]
					if exists {
						gotFile, ok := fileKV[k]
						if !ok {
							addDiff(&res, "sysctl", f.Filename, "file:"+k, "missing", want, "<missing>")
							clean = false
						} else if gotFile != want {
							addDiff(&res, "sysctl", f.Filename, "file:"+k, "drifted", want, gotFile)
							clean = false
						}
					}
					gotLive, ok := actual.Sysctl.Live[k]
					if !ok {
						addDiff(&res, "sysctl", f.Filename, "live:"+k, "missing", want, "<missing>")
						clean = false
					} else if gotLive != want {
						addDiff(&res, "sysctl", f.Filename, "live:"+k, "drifted", want, gotLive)
						clean = false
					}
				}
				if clean {
					res.Matched++
				}
			}
		}
	}

	// 6. logrotate
	if lr := target.Logrotate; lr != nil {
		if actual.Logrotate == nil {
			addDiff(&res, "logrotate", lr.Dir, "exists", "missing", "present", "<missing>")
		} else {
			for _, f := range lr.ManagedFiles {
				full := strings.TrimRight(lr.Dir, "/") + "/" + f.Name
				clean := true
				got, exists := actual.Logrotate.Files[f.Name]
				if !exists {
					addDiff(&res, "logrotate", full, "exists", "missing", "present", "<missing>")
					continue
				}
				var metaPtr *FileMetaActual
				if meta, ok := actual.Logrotate.FileMeta[f.Name]; ok {
					m := meta
					metaPtr = &m
				}
				if !compareMeta(&res, "logrotate", full, f.Owner, f.Group, f.Mode, metaPtr, "drifted") {
					clean = false
				}
				wantText := strings.TrimRight(f.Content, "\n")
				gotText := strings.TrimRight(got, "\n")
				if gotText != wantText {
					addDiff(&res, "logrotate", full, "content", "drifted",
						fmt.Sprintf("%dB", len(wantText)), fmt.Sprintf("%dB", len(gotText)))
					clean = false
				}
				if clean {
					res.Matched++
				}
			}
		}
	}

	// 7. UFW baseline
	if u := target.UFW; u != nil {
		if actual.UFW == nil {
			addDiff(&res, "ufw", "status", "exists", "missing", "present", "<missing>")
		} else {
			before := len(res.Diffs)
			if strings.ToLower(actual.UFW.Status) != u.ExpectedStatus {
				addDiff(&res, "ufw", "status", "state", "drifted", u.ExpectedStatus, actual.UFW.Status)
			}
			expCount := make(map[string]int, len(u.Rules))
			for _, r := range u.Rules {
				expCount[ruleKey(r)]++
			}
			actCount := make(map[string]int, len(actual.UFW.Rules))
			for _, r := range actual.UFW.Rules {
				actCount[ruleKey(r)]++
			}
			allKeys := make(map[string]bool, len(expCount)+len(actCount))
			for k := range expCount {
				allKeys[k] = true
			}
			for k := range actCount {
				allKeys[k] = true
			}
			for _, k := range slices.Sorted(maps.Keys(allKeys)) {
				ec, ac := expCount[k], actCount[k]
				if ec > ac {
					addDiff(&res, "ufw", k, "missing_rule", "missing", strconv.Itoa(ec), strconv.Itoa(ac))
				} else if ac > ec {
					addDiff(&res, "ufw", k, "extra_rule", "unexpected", strconv.Itoa(ec), strconv.Itoa(ac))
				}
			}
			if len(res.Diffs) == before {
				res.Matched++
			}
		}
	}

	// 8. Airflow non-secret env & pools
	if af := target.Airflow; af != nil {
		if actual.Airflow == nil {
			addDiff(&res, "airflow", af.EnvPath, "exists", "missing", "present", "<missing>")
		} else {
			envClean := true
			for _, k := range slices.Sorted(maps.Keys(af.NonSecretEnv)) {
				got, ok := actual.Airflow.NonSecretEnv[k]
				if !ok {
					addDiff(&res, "airflow_env", af.EnvPath, k, "missing", af.NonSecretEnv[k], "<missing>")
					envClean = false
				} else if got != af.NonSecretEnv[k] {
					addDiff(&res, "airflow_env", af.EnvPath, k, "drifted", af.NonSecretEnv[k], got)
					envClean = false
				}
			}
			if envClean && len(af.NonSecretEnv) > 0 {
				res.Matched++
			}
			poolKeys := make(map[string]bool, len(af.Pools)+len(actual.Airflow.Pools))
			for k := range af.Pools {
				poolKeys[k] = true
			}
			for k := range actual.Airflow.Pools {
				poolKeys[k] = true
			}
			poolsClean := true
			for _, pname := range slices.Sorted(maps.Keys(poolKeys)) {
				expSlots, hasExp := af.Pools[pname]
				actSlots, hasAct := actual.Airflow.Pools[pname]
				if hasExp && !hasAct {
					addDiff(&res, "airflow_pools", pname, "slots", "missing", strconv.Itoa(expSlots), "<missing>")
					poolsClean = false
				} else if !hasExp && hasAct {
					addDiff(&res, "airflow_pools", pname, "extra_pool", "unexpected", "<absent>", strconv.Itoa(actSlots))
					poolsClean = false
				} else if expSlots != actSlots {
					addDiff(&res, "airflow_pools", pname, "slots", "drifted", strconv.Itoa(expSlots), strconv.Itoa(actSlots))
					poolsClean = false
				}
			}
			if poolsClean && len(af.Pools) > 0 {
				res.Matched++
			}
		}
	}

	res.ComputeStatus()
	return res
}
