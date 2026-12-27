package app

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

type promDomainSample struct {
	host    string
	domain  string
	sync    int
	health  int
	diffs   int
	ignored int
}

type promHostSample struct {
	host     string
	errVal   int
	unixTime int64
}

func escapePromLabel(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return r.Replace(s)
}

func syncStatusGauge(s domain.SyncStatus) int {
	switch s {
	case domain.SyncSynced:
		return 1
	case domain.SyncOutOfSync:
		return 0
	default:
		return -1
	}
}

func healthStatusGauge(h domain.HealthStatus) int {
	switch h {
	case domain.HealthHealthy:
		return 1
	case domain.HealthDegraded:
		return 0
	default:
		return -1
	}
}

// FormatReportProm formats a single-host Report in Prometheus textfile exposition format.
func FormatReportProm(r *domain.Report) string {
	if r == nil {
		return formatPromSamples(nil, nil)
	}
	fr := &domain.FleetReport{
		SchemaVersion: r.SchemaVersion,
		GeneratedAt:   r.GeneratedAt,
		Hosts: []domain.HostReport{{
			Host:         r.Host,
			Report:       r,
			SyncStatus:   r.SyncStatus,
			HealthStatus: r.HealthStatus,
		}},
	}
	return FormatFleetReportProm(fr)
}

// FormatFleetReportProm formats a FleetReport in Prometheus textfile exposition format
// with deterministic sorted series and a single HELP/TYPE header per metric family.
func FormatFleetReportProm(fr *domain.FleetReport) string {
	if fr == nil {
		return formatPromSamples(nil, nil)
	}
	var domSamples []promDomainSample
	hostSamples := make([]promHostSample, 0, len(fr.Hosts))
	for _, h := range fr.Hosts {
		ts := fr.GeneratedAt
		if h.Report != nil && !h.Report.GeneratedAt.IsZero() {
			ts = h.Report.GeneratedAt
		}
		errVal := 0
		if h.Error != "" {
			errVal = 1
		}
		hostSamples = append(hostSamples, promHostSample{
			host:     h.Host,
			errVal:   errVal,
			unixTime: timeUnixOrZero(ts),
		})
		if h.Report == nil || h.Error != "" {
			continue
		}
		for _, dr := range h.Report.Domains {
			domSamples = append(domSamples, promDomainSample{
				host:    h.Host,
				domain:  string(dr.Domain),
				sync:    syncStatusGauge(dr.SyncStatus),
				health:  healthStatusGauge(dr.HealthStatus),
				diffs:   len(dr.Diffs),
				ignored: dr.Ignored,
			})
		}
	}
	slices.SortFunc(hostSamples, func(a, b promHostSample) int {
		return strings.Compare(a.host, b.host)
	})
	slices.SortFunc(domSamples, func(a, b promDomainSample) int {
		if c := strings.Compare(a.host, b.host); c != 0 {
			return c
		}
		return strings.Compare(a.domain, b.domain)
	})
	return formatPromSamples(domSamples, hostSamples)
}

func timeUnixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UTC().Unix()
}

func formatPromSamples(domSamples []promDomainSample, hostSamples []promHostSample) string {
	var b strings.Builder

	b.WriteString("# HELP fleet_drift_sync_status Sync status per host and domain (1=Synced, 0=OutOfSync, -1=Unknown).\n")
	b.WriteString("# TYPE fleet_drift_sync_status gauge\n")
	for _, s := range domSamples {
		fmt.Fprintf(&b, "fleet_drift_sync_status{host=\"%s\",domain=\"%s\"} %d\n",
			escapePromLabel(s.host), escapePromLabel(s.domain), s.sync)
	}

	b.WriteString("# HELP fleet_drift_health_status Health status per host and domain (1=Healthy, 0=Degraded, -1=Unknown).\n")
	b.WriteString("# TYPE fleet_drift_health_status gauge\n")
	for _, s := range domSamples {
		fmt.Fprintf(&b, "fleet_drift_health_status{host=\"%s\",domain=\"%s\"} %d\n",
			escapePromLabel(s.host), escapePromLabel(s.domain), s.health)
	}

	b.WriteString("# HELP fleet_drift_diffs_total Active non-ignored diffs per host and domain.\n")
	b.WriteString("# TYPE fleet_drift_diffs_total gauge\n")
	for _, s := range domSamples {
		fmt.Fprintf(&b, "fleet_drift_diffs_total{host=\"%s\",domain=\"%s\"} %d\n",
			escapePromLabel(s.host), escapePromLabel(s.domain), s.diffs)
	}

	b.WriteString("# HELP fleet_drift_ignored_total Active ignored diffs per host and domain.\n")
	b.WriteString("# TYPE fleet_drift_ignored_total gauge\n")
	for _, s := range domSamples {
		fmt.Fprintf(&b, "fleet_drift_ignored_total{host=\"%s\",domain=\"%s\"} %d\n",
			escapePromLabel(s.host), escapePromLabel(s.domain), s.ignored)
	}

	b.WriteString("# HELP fleet_drift_host_error Whether the latest fleet-drift run failed for a host (0=ok, 1=error).\n")
	b.WriteString("# TYPE fleet_drift_host_error gauge\n")
	for _, h := range hostSamples {
		fmt.Fprintf(&b, "fleet_drift_host_error{host=\"%s\"} %d\n",
			escapePromLabel(h.host), h.errVal)
	}

	b.WriteString("# HELP fleet_drift_last_run_timestamp_seconds Unix timestamp of the latest fleet-drift check per host.\n")
	b.WriteString("# TYPE fleet_drift_last_run_timestamp_seconds gauge\n")
	for _, h := range hostSamples {
		fmt.Fprintf(&b, "fleet_drift_last_run_timestamp_seconds{host=\"%s\"} %s\n",
			escapePromLabel(h.host), strconv.FormatInt(h.unixTime, 10))
	}

	return b.String()
}
