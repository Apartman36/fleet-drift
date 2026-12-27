package domain

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultTLSCertWarnDays is the default warning horizon for TLS certificate expiration.
	DefaultTLSCertWarnDays = 14
)

var (
	caddySafeAbsRe       = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	caddySHA256Re        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	caddyForbiddenExts   = []string{".key", ".pem", ".p12", ".pfx", ".bak"}
	caddyForbiddenKeyExt = []string{".key", ".p12", ".pfx"}
	caddyForbiddenMarks  = []string{".bak", "backup-"}
	caddyShellBins       = map[string]bool{
		"sh":            true,
		"bash":          true,
		"dash":          true,
		"zsh":           true,
		"/bin/sh":       true,
		"/bin/bash":     true,
		"/usr/bin/sh":   true,
		"/usr/bin/bash": true,
	}
)

// CaddyFileTarget declares one managed non-secret Caddyfile or fragment.
type CaddyFileTarget struct {
	Dest           string `json:"dest"`
	Owner          string `json:"owner"`
	Group          string `json:"group"`
	Mode           string `json:"mode"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
}

// TLSCertTarget declares one public TLS certificate checked strictly for expiration metadata.
type TLSCertTarget struct {
	Path     string `json:"path"`
	WarnDays int    `json:"warn_days,omitempty"`
}

// CaddyTarget declares the expected Caddy edge proxy configuration and optional TLS expiry checks.
type CaddyTarget struct {
	ConfDir      string            `json:"conf_dir"`
	MainConfig   string            `json:"main_config"`
	ManagedFiles []CaddyFileTarget `json:"managed_files"`
	ValidateCmd  []string          `json:"validate_cmd,omitempty"`
	TLSCerts     []TLSCertTarget   `json:"tls_certs,omitempty"`
}

// CaddyFileActual holds observed stat metadata and SHA-256 for a managed Caddyfile.
type CaddyFileActual struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Owner  string `json:"owner"`
	Group  string `json:"group"`
	SHA256 string `json:"sha256,omitempty"`
}

// TLSCertActual holds observed TLS certificate expiration metadata (never private keys or full cert dumps).
type TLSCertActual struct {
	Path          string `json:"path"`
	NotAfter      string `json:"not_after,omitempty"`
	DaysRemaining *int   `json:"days_remaining,omitempty"`
	Error         string `json:"error,omitempty"`
}

// CaddySnapshot is the read-only host snapshot for the caddy domain.
type CaddySnapshot struct {
	Files          map[string]CaddyFileActual `json:"files,omitempty"`
	ConfDirEntries []string                   `json:"conf_dir_entries,omitempty"`
	ValidateRC     *int                       `json:"validate_rc,omitempty"`
	ValidateOutput string                     `json:"validate_output,omitempty"`
	TLSCerts       map[string]TLSCertActual   `json:"tls_certs,omitempty"`
}

// CaddyForbiddenArtifactReason returns a reason string if p targets a key, cert bundle, or backup file.
func CaddyForbiddenArtifactReason(p string) string {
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
	for _, ext := range caddyForbiddenExts {
		if strings.HasSuffix(last, ext) || strings.Contains(last, ext+".") {
			return "forbidden extension " + ext
		}
	}
	for _, marker := range caddyForbiddenMarks {
		if strings.Contains(last, marker) {
			return fmt.Sprintf("forbidden backup marker %q", marker)
		}
	}
	return ""
}

// CaddyForbiddenCertKeyReason rejects private-key extensions in TLS cert expiry targets.
func CaddyForbiddenCertKeyReason(p string) string {
	lower := strings.ToLower(path.Base(p))
	for _, ext := range caddyForbiddenKeyExt {
		if strings.HasSuffix(lower, ext) || strings.Contains(lower, ext+".") {
			return "forbidden private key extension " + ext
		}
	}
	return ""
}

func isSafeCaddyAbsPath(p string) bool {
	return caddySafeAbsRe.MatchString(p) && isCanonicalAbsPath(p)
}

// ParseOpenSSLNotAfter parses an RFC3339 timestamp or OpenSSL `notAfter=` date string.
func ParseOpenSSLNotAfter(raw string) (time.Time, error) {
	text := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(text), "notafter=") {
		_, text, _ = strings.Cut(text, "=")
		text = strings.TrimSpace(text)
	}
	layouts := []string{
		time.RFC3339,
		"Jan _2 15:04:05 2006 MST",
		"Jan 2 15:04:05 2006 MST",
		"Jan 02 15:04:05 2006 MST",
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, text); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized certificate expiry timestamp %q", raw)
}

// ValidateCaddy validates Caddy config paths, forbidden artifact rules, file metadata, validate_cmd, and TLS cert targets.
func ValidateCaddy(target *CaddyTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainCaddy, Target: t, Message: msg})
	}

	if !isSafeCaddyAbsPath(target.ConfDir) {
		add("conf_dir", fmt.Sprintf("must be a canonical safe absolute path, got %q", target.ConfDir))
	}
	if !isSafeCaddyAbsPath(target.MainConfig) {
		add("main_config", fmt.Sprintf("must be a canonical safe absolute path, got %q", target.MainConfig))
	} else if reason := CaddyForbiddenArtifactReason(target.MainConfig); reason != "" {
		add("main_config", fmt.Sprintf("forbidden main_config %q (%s)", target.MainConfig, reason))
	}
	if len(target.ManagedFiles) == 0 {
		add("managed_files", "managed_files must not be empty")
	}

	if len(target.ValidateCmd) > 0 {
		bin := strings.TrimSpace(target.ValidateCmd[0])
		if bin == "" {
			add("validate_cmd", "validate_cmd[0] must be non-empty")
		} else if caddyShellBins[bin] || caddyShellBins[path.Base(bin)] {
			add("validate_cmd", fmt.Sprintf("shell binary %q is forbidden in validate_cmd", bin))
		} else if path.Base(bin) != "caddy" || (strings.HasPrefix(bin, "/") && !isSafeCaddyAbsPath(bin)) || (!strings.HasPrefix(bin, "/") && bin != "caddy") {
			add("validate_cmd", fmt.Sprintf("validate_cmd[0] must be caddy or a canonical absolute path to caddy, got %q", bin))
		}
		for i, arg := range target.ValidateCmd {
			if strings.TrimSpace(arg) == "" {
				add(fmt.Sprintf("validate_cmd[%d]", i), "argument must be non-empty")
			}
		}
	}

	seenDest := make(map[string]bool, len(target.ManagedFiles))
	for _, entry := range target.ManagedFiles {
		label := entry.Dest
		if label == "" {
			label = "<empty>"
		}
		if !isSafeCaddyAbsPath(entry.Dest) {
			add(label, fmt.Sprintf("invalid managed dest %q", entry.Dest))
		} else {
			if seenDest[entry.Dest] {
				add(label, fmt.Sprintf("duplicate managed dest %q", entry.Dest))
			}
			seenDest[entry.Dest] = true
		}
		if reason := CaddyForbiddenArtifactReason(entry.Dest); reason != "" {
			add(label, fmt.Sprintf("forbidden managed dest %q (%s)", entry.Dest, reason))
		}
		if entry.Owner != "" && !pbOwnerRe.MatchString(entry.Owner) {
			add(label, fmt.Sprintf("invalid owner %q", entry.Owner))
		}
		if entry.Group != "" && !pbOwnerRe.MatchString(entry.Group) {
			add(label, fmt.Sprintf("invalid group %q", entry.Group))
		}
		if entry.Mode != "" && !pbModeRe.MatchString(entry.Mode) {
			add(label, fmt.Sprintf("invalid mode %q", entry.Mode))
		}
		if entry.ExpectedSHA256 != "" && !caddySHA256Re.MatchString(strings.ToLower(entry.ExpectedSHA256)) {
			add(label, fmt.Sprintf("invalid expected_sha256 %q", entry.ExpectedSHA256))
		}
	}

	seenCert := make(map[string]bool, len(target.TLSCerts))
	for _, cert := range target.TLSCerts {
		label := cert.Path
		if label == "" {
			label = "<empty>"
		}
		if !isSafeCaddyAbsPath(cert.Path) {
			add(label, fmt.Sprintf("invalid tls_certs path %q", cert.Path))
		} else if seenCert[cert.Path] {
			add(label, fmt.Sprintf("duplicate tls_certs path %q", cert.Path))
		}
		seenCert[cert.Path] = true
		if reason := CaddyForbiddenCertKeyReason(cert.Path); reason != "" {
			add(label, fmt.Sprintf("forbidden tls_certs path %q (%s)", cert.Path, reason))
		}
		if cert.WarnDays < 0 || cert.WarnDays > 365 {
			add(label, fmt.Sprintf("warn_days must be in 0..365, got %d", cert.WarnDays))
		}
	}

	return issues
}

// CompareCaddy compares Caddy targets against a snapshot using time.Now().UTC().
func CompareCaddy(target *CaddyTarget, actual *CaddySnapshot) DomainResult {
	return CompareCaddyAt(target, actual, time.Now().UTC())
}

// CompareCaddyAt compares Caddy managed files, validate exit status, and TLS cert expiration at now.
func CompareCaddyAt(target *CaddyTarget, actual *CaddySnapshot, now time.Time) DomainResult {
	res := DomainResult{Domain: DomainCaddy, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "caddy", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	// 1. caddy validate result
	if actual.ValidateRC != nil {
		if *actual.ValidateRC != 0 {
			msg := strings.TrimSpace(actual.ValidateOutput)
			if msg == "" {
				msg = "no output"
			}
			addDiff(&res, "syntax_test", "caddy", "validate", "failed", "rc=0", fmt.Sprintf("rc=%d (%s)", *actual.ValidateRC, Redact(msg)))
		} else {
			res.Matched++
		}
	}

	// 2. Managed Caddyfile / fragments (owner/group/mode + optional SHA-256)
	for _, entry := range target.ManagedFiles {
		act, ok := actual.Files[entry.Dest]
		if !ok {
			addDiff(&res, "managed_files", entry.Dest, "exists", "missing", "present", "<missing>")
			continue
		}
		clean := true
		if entry.Mode != "" {
			wantMode := NormalizeFileMode(entry.Mode)
			gotMode := NormalizeFileMode(act.Mode)
			if gotMode != wantMode {
				addDiff(&res, "managed_files", entry.Dest, "mode", "drifted", wantMode, gotMode)
				clean = false
			}
		}
		if entry.Owner != "" && act.Owner != entry.Owner {
			addDiff(&res, "managed_files", entry.Dest, "owner", "drifted", entry.Owner, act.Owner)
			clean = false
		}
		if entry.Group != "" && act.Group != entry.Group {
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

	// 3. Optional TLS certificate expiry checks
	for _, cert := range target.TLSCerts {
		warnDays := cert.WarnDays
		if warnDays <= 0 {
			warnDays = DefaultTLSCertWarnDays
		}
		act, ok := actual.TLSCerts[cert.Path]
		if !ok {
			addDiff(&res, "tls_certs", cert.Path, "exists", "missing", "present", "<missing>")
			continue
		}
		if act.Error != "" {
			addDiff(&res, "tls_certs", cert.Path, "cert", "failed", "valid", Redact(act.Error))
			continue
		}
		var days int
		hasDays := false
		if act.DaysRemaining != nil {
			days = *act.DaysRemaining
			hasDays = true
		} else if act.NotAfter != "" {
			exp, err := ParseOpenSSLNotAfter(act.NotAfter)
			if err != nil {
				addDiff(&res, "tls_certs", cert.Path, "not_after", "failed", "valid timestamp", err.Error())
				continue
			}
			days = int(exp.Sub(now.UTC()).Hours() / 24)
			hasDays = true
		}
		if !hasDays {
			addDiff(&res, "tls_certs", cert.Path, "days_remaining", "missing", fmt.Sprintf(">=%d", warnDays), "<missing>")
			continue
		}
		if days <= 0 {
			addDiff(&res, "tls_certs", cert.Path, "days_remaining", "failed", ">0", strconv.Itoa(days))
		} else if days < warnDays {
			addDiff(&res, "tls_certs", cert.Path, "days_remaining", "unhealthy", fmt.Sprintf(">=%d", warnDays), strconv.Itoa(days))
		} else {
			res.Matched++
		}
	}

	res.ComputeStatus()
	return res
}
