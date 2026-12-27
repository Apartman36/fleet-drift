package domain

import (
	"fmt"
	"strings"
	"time"
)

const ignoreDateLayout = "2006-01-02"

// IgnoreRule suppresses a specific known drift entry until Expires (inclusive, UTC YYYY-MM-DD).
// Expired rules never suppress drift and emit an `expired_ignore` degrading diff.
type IgnoreRule struct {
	Key     string `json:"key"`
	Field   string `json:"field,omitempty"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
}

// ValidateIgnoreRules rejects rules with empty/broad wildcard keys, unknown domain prefixes,
// empty reasons, or missing/invalid YYYY-MM-DD expires.
func ValidateIgnoreRules(rules []IgnoreRule) []ValidationIssue {
	var issues []ValidationIssue
	for i, r := range rules {
		label := fmt.Sprintf("drift_ignores[%d]", i)
		key := strings.TrimSpace(r.Key)
		dom := ignoreRuleDomain(key)

		if key == "" {
			issues = append(issues, ValidationIssue{
				Domain:  DomainHostTopology,
				Target:  label,
				Message: "ignore rule key must be non-empty",
			})
		} else {
			label = fmt.Sprintf("drift_ignores[%d](%s)", i, key)
			if key == "*" || strings.HasPrefix(key, "*") {
				issues = append(issues, ValidationIssue{
					Domain:  DomainHostTopology,
					Target:  label,
					Message: "ignore rule key must not be a bare wildcard '*'",
				})
			} else {
				parts := strings.SplitN(key, "/", 3)
				if len(parts) < 3 {
					issues = append(issues, ValidationIssue{
						Domain:  dom,
						Target:  label,
						Message: "ignore rule key must have format <domain>/<kind>/<name-or-prefix>",
					})
				} else {
					if _, err := ParseDomain(parts[0]); err != nil {
						issues = append(issues, ValidationIssue{
							Domain:  DomainHostTopology,
							Target:  label,
							Message: fmt.Sprintf("ignore rule key has invalid domain prefix %q", parts[0]),
						})
					}
					kind := strings.TrimSpace(parts[1])
					name := strings.TrimSpace(parts[2])
					if kind == "" || kind == "*" {
						issues = append(issues, ValidationIssue{
							Domain:  dom,
							Target:  label,
							Message: "ignore rule key must specify a non-wildcard <kind>",
						})
					}
					if name == "" || name == "*" {
						issues = append(issues, ValidationIssue{
							Domain:  dom,
							Target:  label,
							Message: "ignore rule key must specify a non-empty <name> prefix before '*'",
						})
					}
				}
			}
		}

		if strings.TrimSpace(r.Reason) == "" {
			issues = append(issues, ValidationIssue{
				Domain:  dom,
				Target:  label,
				Message: "ignore rule reason must be non-empty",
			})
		}
		exp := strings.TrimSpace(r.Expires)
		if exp == "" {
			issues = append(issues, ValidationIssue{
				Domain:  dom,
				Target:  label,
				Message: "ignore rule expires (YYYY-MM-DD) is required",
			})
		} else if parsed, err := time.Parse(ignoreDateLayout, exp); err != nil || parsed.Format(ignoreDateLayout) != exp {
			issues = append(issues, ValidationIssue{
				Domain:  dom,
				Target:  label,
				Message: fmt.Sprintf("ignore rule expires %q must be a valid YYYY-MM-DD date", r.Expires),
			})
		}
	}
	return issues
}

// IgnoreRuleDomain extracts the domain prefix from an ignore rule key, if valid.
func IgnoreRuleDomain(key string) (Domain, bool) {
	prefix, _, ok := strings.Cut(strings.TrimSpace(key), "/")
	if !ok {
		return "", false
	}
	d, err := ParseDomain(prefix)
	if err != nil {
		return "", false
	}
	return d, true
}

func ignoreRuleDomain(key string) Domain {
	if d, ok := IgnoreRuleDomain(key); ok {
		return d
	}
	return DomainHostTopology
}

func isSafeIgnorePattern(pattern string) bool {
	if pattern == "" || pattern == "*" || strings.HasPrefix(pattern, "*") {
		return false
	}
	parts := strings.SplitN(pattern, "/", 3)
	if len(parts) < 3 {
		return false
	}
	if _, err := ParseDomain(parts[0]); err != nil {
		return false
	}
	kind := strings.TrimSpace(parts[1])
	name := strings.TrimSpace(parts[2])
	if kind == "" || kind == "*" || name == "" || name == "*" {
		return false
	}
	return true
}

func ignoreRuleMatches(rule IgnoreRule, d Diff) bool {
	// Never allow any ignore rule to suppress expired_ignore itself.
	if d.Status == "expired_ignore" {
		return false
	}
	pattern := strings.TrimSpace(rule.Key)
	if !isSafeIgnorePattern(pattern) {
		return false
	}
	keyStr := d.Key.String()
	matchedKey := false
	if prefix, isWild := strings.CutSuffix(pattern, "*"); isWild {
		if prefix == "" {
			return false
		}
		matchedKey = strings.HasPrefix(keyStr, prefix)
	} else {
		matchedKey = keyStr == pattern
	}
	if !matchedKey {
		return false
	}
	field := strings.TrimSpace(rule.Field)
	if field == "" {
		return true
	}
	return d.Field == field
}

func isIgnoreExpired(now time.Time, expires string) (today string, expired bool) {
	today = now.UTC().Format(ignoreDateLayout)
	exp := strings.TrimSpace(expires)
	parsed, err := time.Parse(ignoreDateLayout, exp)
	if err != nil || parsed.Format(ignoreDateLayout) != exp {
		return today, true
	}
	return today, today > exp
}

func expiredRuleKey(r IgnoreRule) string {
	return strings.TrimSpace(r.Key) + "|" + strings.TrimSpace(r.Field) + "|" + strings.TrimSpace(r.Expires)
}

// ApplyIgnores applies dated ignore rules to res.
// Active matching diffs move to IgnoredDiffs without triggering OutOfSync/exit 2.
// Expired rules leave matching diffs active and emit one `expired_ignore` diff per
// (key, field, expires) tuple AFTER suppression so no active rule can swallow it.
func ApplyIgnores(now time.Time, rules []IgnoreRule, res *DomainResult) {
	if res == nil {
		return
	}
	if len(rules) == 0 {
		res.ComputeStatus()
		return
	}

	today := now.UTC().Format(ignoreDateLayout)
	var activeRules []IgnoreRule
	var expiredRules []IgnoreRule

	for _, r := range rules {
		_, expired := isIgnoreExpired(now, r.Expires)
		if expired {
			expiredRules = append(expiredRules, r)
			continue
		}
		if isSafeIgnorePattern(strings.TrimSpace(r.Key)) {
			activeRules = append(activeRules, r)
		}
	}

	if len(activeRules) > 0 && len(res.Diffs) > 0 {
		kept := make([]Diff, 0, len(res.Diffs))
		for _, d := range res.Diffs {
			suppressed := false
			for _, r := range activeRules {
				if ignoreRuleMatches(r, d) {
					suppressed = true
					break
				}
			}
			if suppressed {
				res.IgnoredDiffs = append(res.IgnoredDiffs, d)
			} else {
				kept = append(kept, d)
			}
		}
		res.Diffs = kept
	}

	// Emit expired_ignore AFTER suppression so active rules can never swallow it.
	expiredEmitted := make(map[string]bool, len(expiredRules))
	for _, r := range expiredRules {
		if ignoreRuleDomain(r.Key) != res.Domain {
			continue
		}
		dedupKey := expiredRuleKey(r)
		if expiredEmitted[dedupKey] {
			continue
		}
		expiredEmitted[dedupKey] = true
		addDiff(res, "ignore_rule", strings.TrimSpace(r.Key), "expires", "expired_ignore", ">="+today, strings.TrimSpace(r.Expires))
	}

	res.ComputeStatus()
}
