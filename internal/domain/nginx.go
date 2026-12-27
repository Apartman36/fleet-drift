package domain

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

var (
	nginxSafeRelRe = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	nginxSafeAbsRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	nginxSHA256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var nginxForbiddenExts = []string{".htpasswd", ".key", ".pem", ".crt", ".p12", ".pfx"}
var nginxForbiddenMarkers = []string{".bak", "backup-"}

const nginxSecretIgnoreMarker = "# secret-scan: ignore"

type nginxSecretRule struct {
	name           string
	re             *regexp.Regexp
	unsuppressable bool
	check          func(match string) bool
}

// Pure RE2 patterns (zero lookaheads or backreferences).
var nginxSecretRules = []nginxSecretRule{
	{
		name: "bearer_token",
		re:   regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._+/=-]{6,}`),
	},
	{
		name: "basic_auth_literal",
		re:   regexp.MustCompile(`(?i)\bbasic\s+\+?[A-Za-z0-9._+/=-]{6,}(?:\[[A-Za-z0-9_-]+\])?`),
		check: func(match string) bool {
			// Require base64-like token (uppercase, digit, +, /, =, leading +, or length >= 16)
			// so ordinary English prose like "basic auth" is not flagged.
			fields := strings.Fields(match)
			if len(fields) < 2 {
				return false
			}
			tok := fields[1]
			if strings.HasPrefix(tok, "+") || len(tok) >= 16 {
				return true
			}
			return strings.ContainsAny(tok, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=")
		},
	},
	{
		name: "http_auth_literal",
		re:   regexp.MustCompile(`(?i)\$http_(?:authorization|x_api_key)\s*(?:=|!=|~|~\*)\s*["']?[^"';)\s][^"';)]{5,}`),
	},
	{
		name: "auth_header_literal",
		re:   regexp.MustCompile(`(?i)\bproxy_set_header\s+(?:authorization|x-api-key)\s+(?:"[^";]*"|'[^';]*'|[^"'\s;][^;\s]*)`),
		check: func(match string) bool {
			fields := strings.Fields(match)
			if len(fields) < 3 {
				return false
			}
			val := strings.Trim(strings.Join(fields[2:], " "), `"' `)
			if val == "" || strings.HasPrefix(val, "$") {
				return false
			}
			return true
		},
	},
	{
		name: "auth_header_colon_literal",
		re:   regexp.MustCompile(`(?i)\b(?:authorization|x-api-key)\s*:\s*["']?(?:bearer|basic|token|apikey)\s+[A-Za-z0-9._+/=-]{6,}`),
	},
	{
		name:           "pem_private_key",
		re:             regexp.MustCompile(`(?i)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
		unsuppressable: true,
	},
}

// NginxFileTarget declares one managed non-secret Nginx config file.
type NginxFileTarget struct {
	Src            string `json:"src"`
	Dest           string `json:"dest"`
	Owner          string `json:"owner"`
	Group          string `json:"group"`
	Mode           string `json:"mode"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
}

// StatOnlyFile declares an external secret-bearing file checked by stat metadata ONLY.
// Its contents are never read, hashed, or serialized.
type StatOnlyFile struct {
	Path   string `json:"path"`
	Owner  string `json:"owner"`
	Group  string `json:"group"`
	Mode   string `json:"mode"`
	Reason string `json:"reason"`
}

// NginxTarget declares the expected Nginx configuration manifest.
type NginxTarget struct {
	ConfDir               string            `json:"conf_dir"`
	MainConfig            string            `json:"main_config"`
	ManagedFiles          []NginxFileTarget `json:"managed_files"`
	ExternalSecretFiles   []StatOnlyFile    `json:"external_secret_files,omitempty"`
	IgnoredEntries        []string          `json:"ignored_entries,omitempty"`
	IgnoredSecretPatterns []string          `json:"ignored_secret_patterns,omitempty"`
}

// NginxFileActual represents observed metadata (and optional SHA-256 for managed files only).
type NginxFileActual struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Owner  string `json:"owner"`
	Group  string `json:"group"`
	SHA256 string `json:"sha256,omitempty"`
}

// NginxSnapshot is the read-only snapshot for the nginx domain.
type NginxSnapshot struct {
	Files          map[string]NginxFileActual `json:"files,omitempty"`
	ConfDirEntries []string                   `json:"conf_dir_entries,omitempty"`
	NginxTRC       *int                       `json:"nginx_t_rc,omitempty"`
	NginxTOutput   string                     `json:"nginx_t_output,omitempty"`
}

// NginxForbiddenArtifactReason returns a reason string if p targets a forbidden secret, key, cert, TLS dir, or backup file.
func NginxForbiddenArtifactReason(p string) string {
	lower := strings.ToLower(p)
	parts := strings.Split(lower, "/")
	var last string
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		if seg == "tls" {
			return "references tls/ directory"
		}
		last = seg
	}
	for _, ext := range nginxForbiddenExts {
		if strings.HasSuffix(last, ext) || strings.Contains(last, ext+".") {
			return "forbidden extension " + ext
		}
	}
	for _, marker := range nginxForbiddenMarkers {
		if strings.Contains(last, marker) {
			return fmt.Sprintf("forbidden backup marker %q", marker)
		}
	}
	return ""
}

func isSafeNginxAbsPath(p string) bool {
	return nginxSafeAbsRe.MatchString(p) && isCanonicalAbsPath(p)
}

func isSafeNginxRelPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || !nginxSafeRelRe.MatchString(p) || strings.Contains(p, "//") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return false
		}
	}
	return path.Clean(p) == p
}

// ScanNginxSecretsContent scans one Nginx config file's text for inline secrets without echoing matched values.
func ScanNginxSecretsContent(relPath, content string) []string {
	var findings []string
	lines := strings.Split(content, "\n")
	for _, rule := range nginxSecretRules {
		locs := rule.re.FindAllStringIndex(content, -1)
		for _, loc := range locs {
			matched := content[loc[0]:loc[1]]
			if rule.check != nil && !rule.check(matched) {
				continue
			}
			lineno := strings.Count(content[:loc[0]], "\n") + 1
			line := ""
			if lineno >= 1 && lineno <= len(lines) {
				line = lines[lineno-1]
			}
			if !rule.unsuppressable && strings.Contains(line, nginxSecretIgnoreMarker) {
				continue
			}
			findings = append(findings, fmt.Sprintf("%s:%d: nginx secret pattern matched (%s)", relPath, lineno, rule.name))
		}
	}
	return findings
}

func matchIgnoredEntry(name string, patterns []string) bool {
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if ok, err := path.Match(pat, name); err == nil && ok {
			return true
		}
		if ok, err := path.Match(pat, "conf.d/"+name); err == nil && ok {
			return true
		}
	}
	return false
}

// ValidateNginx validates declarative Nginx config paths, forbidden artifacts, ownership/modes, and overlaps.
func ValidateNginx(target *NginxTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainNginx, Target: t, Message: msg})
	}

	if !isSafeNginxAbsPath(target.ConfDir) {
		add("conf_dir", fmt.Sprintf("must be a canonical safe absolute path, got %q", target.ConfDir))
	}
	if !isSafeNginxAbsPath(target.MainConfig) || !strings.HasPrefix(target.MainConfig, "/etc/nginx/") {
		add("main_config", fmt.Sprintf("must be a canonical path under /etc/nginx/, got %q", target.MainConfig))
	}
	if len(target.ManagedFiles) == 0 {
		add("managed_files", "managed_files must not be empty")
	}

	for i, pat := range target.IgnoredEntries {
		trimmed := strings.TrimSpace(pat)
		if trimmed == "" || trimmed == "*" {
			add(fmt.Sprintf("ignored_entries[%d]", i), fmt.Sprintf("invalid or overly broad ignore pattern %q", pat))
		}
	}
	for i, pat := range target.IgnoredSecretPatterns {
		trimmed := strings.TrimSpace(pat)
		if trimmed == "" || trimmed == "*" {
			add(fmt.Sprintf("ignored_secret_patterns[%d]", i), fmt.Sprintf("invalid or overly broad ignore pattern %q", pat))
		}
	}

	secretPaths := make(map[string]bool, len(target.ExternalSecretFiles))
	for _, sec := range target.ExternalSecretFiles {
		label := sec.Path
		if label == "" {
			label = "<empty>"
		}
		if !isSafeNginxAbsPath(sec.Path) {
			add(label, fmt.Sprintf("invalid external_secret_files path %q", sec.Path))
			continue
		}
		if secretPaths[sec.Path] {
			add(label, "duplicate external_secret_files path")
			continue
		}
		secretPaths[sec.Path] = true
		if !pbOwnerRe.MatchString(sec.Owner) {
			add(label, fmt.Sprintf("invalid owner %q", sec.Owner))
		}
		if !pbOwnerRe.MatchString(sec.Group) {
			add(label, fmt.Sprintf("invalid group %q", sec.Group))
		}
		if !pbModeRe.MatchString(sec.Mode) {
			add(label, fmt.Sprintf("invalid mode %q", sec.Mode))
		}
		if strings.TrimSpace(sec.Reason) == "" {
			add(label, "external_secret_files entry requires explanatory reason")
		}
	}

	seenSrc := make(map[string]bool, len(target.ManagedFiles))
	seenDest := make(map[string]bool, len(target.ManagedFiles))
	for _, entry := range target.ManagedFiles {
		label := entry.Dest
		if label == "" {
			label = entry.Src
		}
		if label == "" {
			label = "<empty>"
		}
		if !isSafeNginxRelPath(entry.Src) {
			add(label, fmt.Sprintf("invalid safe relative src %q", entry.Src))
		} else if seenSrc[entry.Src] {
			add(label, fmt.Sprintf("duplicate managed src %q", entry.Src))
		}
		seenSrc[entry.Src] = true

		if !isSafeNginxAbsPath(entry.Dest) || !strings.HasPrefix(entry.Dest, "/etc/nginx/") {
			add(label, fmt.Sprintf("invalid managed dest %q (must be under /etc/nginx/)", entry.Dest))
		} else {
			if seenDest[entry.Dest] {
				add(label, fmt.Sprintf("duplicate managed dest %q", entry.Dest))
			}
			seenDest[entry.Dest] = true
			if entry.Dest != target.MainConfig && path.Dir(entry.Dest) != target.ConfDir {
				add(label, fmt.Sprintf("managed dest %q must be %q or a direct child of %q", entry.Dest, target.MainConfig, target.ConfDir))
			}
			if secretPaths[entry.Dest] {
				add(label, "managed dest overlaps external_secret_files")
			}
		}

		if reason := NginxForbiddenArtifactReason(entry.Dest); reason != "" {
			add(label, fmt.Sprintf("forbidden managed dest %q (%s)", entry.Dest, reason))
		}
		if reason := NginxForbiddenArtifactReason(entry.Src); reason != "" {
			add(label, fmt.Sprintf("forbidden managed src %q (%s)", entry.Src, reason))
		}

		base := path.Base(entry.Dest)
		if matchIgnoredEntry(base, target.IgnoredSecretPatterns) {
			add(label, fmt.Sprintf("managed dest %q matches ignored_secret_patterns", entry.Dest))
		}
		if !pbOwnerRe.MatchString(entry.Owner) {
			add(label, fmt.Sprintf("invalid owner %q", entry.Owner))
		}
		if !pbOwnerRe.MatchString(entry.Group) {
			add(label, fmt.Sprintf("invalid group %q", entry.Group))
		}
		if !pbModeRe.MatchString(entry.Mode) {
			add(label, fmt.Sprintf("invalid mode %q", entry.Mode))
		}
		if entry.ExpectedSHA256 != "" && !nginxSHA256Re.MatchString(strings.ToLower(entry.ExpectedSHA256)) {
			add(label, fmt.Sprintf("invalid expected_sha256 %q", entry.ExpectedSHA256))
		}
	}

	return issues
}

// CompareNginx compares expected Nginx files, stat-only secret metadata, conf.d entries, and nginx -t output.
func CompareNginx(target *NginxTarget, actual *NginxSnapshot) DomainResult {
	res := DomainResult{Domain: DomainNginx, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "nginx", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	// 1. nginx -t syntax check
	if actual.NginxTRC != nil {
		outLower := strings.ToLower(actual.NginxTOutput)
		if *actual.NginxTRC != 0 || !strings.Contains(outLower, "syntax is ok") || !strings.Contains(outLower, "test is successful") {
			msg := strings.TrimSpace(actual.NginxTOutput)
			if msg == "" {
				msg = "no output"
			}
			addDiff(&res, "syntax_test", "nginx", "nginx_t", "failed", "rc=0 (syntax is ok; test is successful)", fmt.Sprintf("rc=%d (%s)", *actual.NginxTRC, Redact(msg)))
		} else {
			res.Matched++
		}
	}

	// 2. Managed non-secret files (owner/group/mode + optional SHA-256)
	managedDests := make(map[string]bool, len(target.ManagedFiles))
	for _, entry := range target.ManagedFiles {
		managedDests[entry.Dest] = true
		act, ok := actual.Files[entry.Dest]
		if !ok {
			addDiff(&res, "managed_files", entry.Dest, "exists", "missing", "present", "<missing>")
			continue
		}
		clean := true
		wantMode := NormalizeFileMode(entry.Mode)
		gotMode := NormalizeFileMode(act.Mode)
		if gotMode != wantMode {
			addDiff(&res, "managed_files", entry.Dest, "mode", "drifted", wantMode, gotMode)
			clean = false
		}
		if act.Owner != entry.Owner {
			addDiff(&res, "managed_files", entry.Dest, "owner", "drifted", entry.Owner, act.Owner)
			clean = false
		}
		if act.Group != entry.Group {
			addDiff(&res, "managed_files", entry.Dest, "group", "drifted", entry.Group, act.Group)
			clean = false
		}
		if entry.ExpectedSHA256 != "" {
			wantSHA := strings.ToLower(entry.ExpectedSHA256)
			gotSHA := strings.ToLower(act.SHA256)
			if gotSHA == "" {
				addDiff(&res, "managed_files", entry.Dest, "sha256", "missing", wantSHA, "<missing>")
				clean = false
			} else if gotSHA != wantSHA {
				addDiff(&res, "managed_files", entry.Dest, "content_sha256", "drifted", wantSHA, gotSHA)
				clean = false
			}
		}
		if clean {
			res.Matched++
		}
	}

	// 3. External secret files: stat-only (NEVER check or expect SHA-256/content!)
	secretPaths := make(map[string]bool, len(target.ExternalSecretFiles))
	for _, sec := range target.ExternalSecretFiles {
		secretPaths[sec.Path] = true
		act, ok := actual.Files[sec.Path]
		if !ok {
			addDiff(&res, "external_secret_files", sec.Path, "exists", "missing", "present", "<missing>")
			continue
		}
		clean := true
		wantMode := NormalizeFileMode(sec.Mode)
		gotMode := NormalizeFileMode(act.Mode)
		if gotMode != wantMode {
			addDiff(&res, "external_secret_files", sec.Path, "mode", "policy_violation", wantMode, gotMode)
			clean = false
		}
		if act.Owner != sec.Owner {
			addDiff(&res, "external_secret_files", sec.Path, "owner", "drifted", sec.Owner, act.Owner)
			clean = false
		}
		if act.Group != sec.Group {
			addDiff(&res, "external_secret_files", sec.Path, "group", "drifted", sec.Group, act.Group)
			clean = false
		}
		if clean {
			res.Matched++
		}
	}

	// 4. Unexpected conf.d entries
	ignorePatterns := make([]string, 0, len(target.IgnoredEntries)+len(target.IgnoredSecretPatterns))
	ignorePatterns = append(ignorePatterns, target.IgnoredEntries...)
	ignorePatterns = append(ignorePatterns, target.IgnoredSecretPatterns...)
	for _, name := range actual.ConfDirEntries {
		full := strings.TrimRight(target.ConfDir, "/") + "/" + name
		if managedDests[full] || secretPaths[full] {
			continue
		}
		if matchIgnoredEntry(name, ignorePatterns) {
			continue
		}
		addDiff(&res, "conf_dir", full, "unmanaged_file", "unexpected", "absent_or_declared", "present_unmanaged")
	}

	res.ComputeStatus()
	return res
}
