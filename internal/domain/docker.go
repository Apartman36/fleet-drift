package domain

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var sha256DigestRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// DockerContainerTarget describes the expected non-secret state of a container.
// It intentionally contains no Env or secret fields.
type DockerContainerTarget struct {
	Name               string `json:"name"`
	Image              string `json:"image,omitempty"`
	RequireDigestPin   bool   `json:"require_digest_pin,omitempty"`
	ExpectedState      string `json:"expected_state,omitempty"`
	RequireHealthcheck bool   `json:"require_healthcheck,omitempty"`
	ExpectedHealth     string `json:"expected_health,omitempty"`
	RestartPolicy      string `json:"restart_policy,omitempty"`
	MemoryBytes        int64  `json:"memory_bytes,omitempty"`
	MemorySwapBytes    *int64 `json:"memory_swap_bytes,omitempty"`
	NanoCPUs           int64  `json:"nano_cpus,omitempty"`
	PidsLimit          *int64 `json:"pids_limit,omitempty"`
	CgroupParent       string `json:"cgroup_parent,omitempty"`
	OomScoreAdj        *int   `json:"oom_score_adj,omitempty"`
	StopTimeoutSeconds *int   `json:"stop_timeout_seconds,omitempty"`
}

// DockerTarget is the declarative Docker baseline.
type DockerTarget struct {
	Containers []DockerContainerTarget `json:"containers"`
}

// DockerContainerActual holds strictly non-secret container metadata.
// .Config.Env is never collected, stored, or serialized here.
type DockerContainerActual struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Image              string `json:"image"`
	State              string `json:"state"`
	Status             string `json:"status"`
	Health             string `json:"health,omitempty"`
	RestartPolicy      string `json:"restart_policy,omitempty"`
	MemoryBytes        int64  `json:"memory_bytes"`
	MemorySwapBytes    *int64 `json:"memory_swap_bytes,omitempty"`
	NanoCPUs           int64  `json:"nano_cpus"`
	PidsLimit          *int64 `json:"pids_limit,omitempty"`
	CgroupParent       string `json:"cgroup_parent,omitempty"`
	OomScoreAdj        *int   `json:"oom_score_adj,omitempty"`
	StopTimeoutSeconds *int   `json:"stop_timeout_seconds,omitempty"`
}

// DockerSnapshot is the read-only snapshot for docker.
type DockerSnapshot struct {
	Containers []DockerContainerActual `json:"containers"`
}

// CheckImageDigestPinned reports whether image is pinned by a lowercase sha256 digest.
func CheckImageDigestPinned(image string) bool {
	return sha256DigestRe.MatchString(strings.TrimSpace(image))
}

// ValidateDocker validates the declarative Docker baseline.
func ValidateDocker(target *DockerTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainDocker, Target: t, Message: msg})
	}
	seen := make(map[string]bool, len(target.Containers))
	for _, c := range target.Containers {
		name := strings.TrimPrefix(strings.TrimSpace(c.Name), "/")
		if name == "" {
			add("<empty>", "container name must be non-empty")
			continue
		}
		if seen[name] {
			add(name, "duplicate container name")
		}
		seen[name] = true
		if strings.TrimSpace(c.Image) == "" {
			hasPolicy := c.RequireDigestPin || c.ExpectedState != "" || c.RequireHealthcheck ||
				c.ExpectedHealth != "" || c.RestartPolicy != "" || c.MemoryBytes > 0 ||
				c.NanoCPUs > 0 || c.MemorySwapBytes != nil || c.PidsLimit != nil ||
				c.CgroupParent != "" || c.OomScoreAdj != nil || c.StopTimeoutSeconds != nil
			if !hasPolicy {
				add(name, "image or at least one container policy field must be non-empty")
			}
		} else if c.RequireDigestPin && !CheckImageDigestPinned(c.Image) {
			add(name, fmt.Sprintf("image %q is not pinned with @sha256:<64-hex>", c.Image))
		}
		if c.MemoryBytes < 0 {
			add(name, fmt.Sprintf("memory_bytes must be >= 0, got %d", c.MemoryBytes))
		}
		if c.MemorySwapBytes != nil && *c.MemorySwapBytes < 0 {
			add(name, fmt.Sprintf("memory_swap_bytes must be >= 0, got %d", *c.MemorySwapBytes))
		}
		if c.MemoryBytes > 0 && c.MemorySwapBytes != nil && *c.MemorySwapBytes > 0 && *c.MemorySwapBytes < c.MemoryBytes {
			add(name, fmt.Sprintf("memory_swap_bytes (%d) must be >= memory_bytes (%d)", *c.MemorySwapBytes, c.MemoryBytes))
		}
		if c.NanoCPUs < 0 {
			add(name, fmt.Sprintf("nano_cpus must be >= 0, got %d", c.NanoCPUs))
		}
		if c.PidsLimit != nil && *c.PidsLimit < 0 {
			add(name, fmt.Sprintf("pids_limit must be >= 0, got %d", *c.PidsLimit))
		}
		if c.OomScoreAdj != nil && (*c.OomScoreAdj < -1000 || *c.OomScoreAdj > 1000) {
			add(name, fmt.Sprintf("oom_score_adj must be in -1000..1000, got %d", *c.OomScoreAdj))
		}
		if c.StopTimeoutSeconds != nil && *c.StopTimeoutSeconds < 0 {
			add(name, fmt.Sprintf("stop_timeout_seconds must be >= 0, got %d", *c.StopTimeoutSeconds))
		}
	}
	return issues
}

// CompareDocker compares expected container baselines against a live Docker snapshot.
func CompareDocker(target *DockerTarget, actual *DockerSnapshot) DomainResult {
	res := DomainResult{Domain: DomainDocker, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "docker", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	actMap := make(map[string]DockerContainerActual, len(actual.Containers))
	for _, c := range actual.Containers {
		actMap[strings.TrimPrefix(c.Name, "/")] = c
	}

	for _, exp := range target.Containers {
		name := strings.TrimPrefix(exp.Name, "/")
		act, ok := actMap[name]
		if !ok {
			addDiff(&res, "containers", name, "present", "missing", exp.Image, "<missing>")
			continue
		}
		drifted := false
		if exp.Image != "" && exp.Image != act.Image {
			addDiff(&res, "containers", name, "image", "drifted", exp.Image, act.Image)
			drifted = true
		}
		if exp.RequireDigestPin && !CheckImageDigestPinned(act.Image) {
			addDiff(&res, "containers", name, "digest_pin", "policy_violation", "@sha256:<64-hex>", act.Image)
			drifted = true
		}
		if exp.ExpectedState != "" && exp.ExpectedState != act.State {
			status := "drifted"
			switch strings.ToLower(act.State) {
			case "exited", "dead":
				status = "failed"
			case "restarting":
				status = "unhealthy"
			}
			addDiff(&res, "containers", name, "state", status, exp.ExpectedState, act.State)
			drifted = true
		}
		if exp.RequireHealthcheck && strings.TrimSpace(act.Health) == "" {
			addDiff(&res, "containers", name, "healthcheck", "missing", "present", "<none>")
			drifted = true
		}
		if exp.ExpectedHealth != "" && exp.ExpectedHealth != act.Health {
			status := "drifted"
			if act.Health == "unhealthy" {
				status = "unhealthy"
			}
			addDiff(&res, "containers", name, "health", status, exp.ExpectedHealth, act.Health)
			drifted = true
		}
		if exp.RestartPolicy != "" && exp.RestartPolicy != act.RestartPolicy {
			addDiff(&res, "containers", name, "restart_policy", "drifted", exp.RestartPolicy, act.RestartPolicy)
			drifted = true
		}
		if exp.MemoryBytes > 0 && exp.MemoryBytes != act.MemoryBytes {
			addDiff(&res, "containers", name, "memory_bytes", "drifted",
				strconv.FormatInt(exp.MemoryBytes, 10), strconv.FormatInt(act.MemoryBytes, 10))
			drifted = true
		}
		if exp.MemorySwapBytes != nil {
			if act.MemorySwapBytes == nil {
				addDiff(&res, "containers", name, "memory_swap_bytes", "missing",
					strconv.FormatInt(*exp.MemorySwapBytes, 10), "<missing>")
				drifted = true
			} else if *exp.MemorySwapBytes != *act.MemorySwapBytes {
				addDiff(&res, "containers", name, "memory_swap_bytes", "drifted",
					strconv.FormatInt(*exp.MemorySwapBytes, 10), strconv.FormatInt(*act.MemorySwapBytes, 10))
				drifted = true
			}
		}
		if exp.NanoCPUs > 0 && exp.NanoCPUs != act.NanoCPUs {
			addDiff(&res, "containers", name, "nano_cpus", "drifted",
				strconv.FormatInt(exp.NanoCPUs, 10), strconv.FormatInt(act.NanoCPUs, 10))
			drifted = true
		}
		if exp.PidsLimit != nil {
			if act.PidsLimit == nil {
				addDiff(&res, "containers", name, "pids_limit", "missing",
					strconv.FormatInt(*exp.PidsLimit, 10), "<missing>")
				drifted = true
			} else if *exp.PidsLimit != *act.PidsLimit {
				addDiff(&res, "containers", name, "pids_limit", "drifted",
					strconv.FormatInt(*exp.PidsLimit, 10), strconv.FormatInt(*act.PidsLimit, 10))
				drifted = true
			}
		}
		if exp.CgroupParent != "" {
			if strings.TrimSpace(act.CgroupParent) == "" {
				addDiff(&res, "containers", name, "cgroup_parent", "missing", exp.CgroupParent, "<missing>")
				drifted = true
			} else if exp.CgroupParent != act.CgroupParent {
				addDiff(&res, "containers", name, "cgroup_parent", "drifted", exp.CgroupParent, act.CgroupParent)
				drifted = true
			}
		}
		if exp.OomScoreAdj != nil {
			if act.OomScoreAdj == nil {
				addDiff(&res, "containers", name, "oom_score_adj", "missing",
					strconv.Itoa(*exp.OomScoreAdj), "<missing>")
				drifted = true
			} else if *exp.OomScoreAdj != *act.OomScoreAdj {
				addDiff(&res, "containers", name, "oom_score_adj", "drifted",
					strconv.Itoa(*exp.OomScoreAdj), strconv.Itoa(*act.OomScoreAdj))
				drifted = true
			}
		}
		if exp.StopTimeoutSeconds != nil {
			if act.StopTimeoutSeconds == nil {
				addDiff(&res, "containers", name, "stop_timeout_seconds", "missing",
					strconv.Itoa(*exp.StopTimeoutSeconds), "<missing>")
				drifted = true
			} else if *exp.StopTimeoutSeconds != *act.StopTimeoutSeconds {
				addDiff(&res, "containers", name, "stop_timeout_seconds", "drifted",
					strconv.Itoa(*exp.StopTimeoutSeconds), strconv.Itoa(*act.StopTimeoutSeconds))
				drifted = true
			}
		}
		if !drifted {
			res.Matched++
		}
	}

	res.ComputeStatus()
	return res
}
