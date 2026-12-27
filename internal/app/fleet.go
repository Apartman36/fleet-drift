package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/exist-ty/fleet-drift/internal/domain"
	"github.com/exist-ty/fleet-drift/internal/transport"
)

const (
	defaultFleetConcurrency = 4
	maxFleetConcurrency     = 32
)

// FleetHostJob describes one host check executed inside CheckFleet.
// Set Error to record a pre-check load or validation failure without aborting sibling hosts.
type FleetHostJob struct {
	Host      string
	Inventory *domain.TargetInventory
	Runner    transport.Runner
	Domains   []domain.Domain
	Timeout   time.Duration
	Error     string
}

// CheckFleet executes drift checks across multiple hosts with bounded concurrency
// (strictly one Runner.Collect call per host). Per-host operational errors populate
// HostReport.Error without cancelling sibling hosts; parent ctx cancellation aborts.
func CheckFleet(ctx context.Context, jobs []FleetHostJob, concurrency int) (*domain.FleetReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if concurrency == 0 {
		concurrency = defaultFleetConcurrency
	}
	if concurrency < 0 || concurrency > maxFleetConcurrency {
		return nil, fmt.Errorf("fleet concurrency must be in 1..%d, got %d", maxFleetConcurrency, concurrency)
	}

	hostReports := make([]domain.HostReport, len(jobs))
	g, gCtx := errgroup.WithContext(ctx)
	g.SetLimit(concurrency)

	for i, job := range jobs {
		idx, j := i, job
		g.Go(func() error {
			if err := gCtx.Err(); err != nil {
				return err
			}
			hr := domain.HostReport{Host: j.Host}
			if j.Error != "" {
				hr.Error = domain.Redact(j.Error)
				hostReports[idx] = hr
				return nil
			}
			if j.Inventory == nil {
				hr.Error = "target inventory is required"
				hostReports[idx] = hr
				return nil
			}
			if j.Runner == nil {
				hr.Error = "snapshot runner is required"
				hostReports[idx] = hr
				return nil
			}
			runCtx := gCtx
			var cancel context.CancelFunc
			if j.Timeout > 0 {
				runCtx, cancel = context.WithTimeout(gCtx, j.Timeout)
				defer cancel()
			}
			report, err := Check(runCtx, j.Inventory, j.Runner, j.Domains)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				hr.Error = domain.Redact(err.Error())
				hostReports[idx] = hr
				return nil
			}
			if report.Host == "" {
				report.Host = j.Host
			}
			hr.Report = report
			hostReports[idx] = hr
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	fr := &domain.FleetReport{
		SchemaVersion: domain.SchemaVersion,
		GeneratedAt:   time.Now().UTC(),
		Hosts:         hostReports,
	}
	fr.ComputeTotals()
	return fr, nil
}

// FormatFleetReportText renders a concise human-readable multi-host fleet report.
func FormatFleetReportText(fr *domain.FleetReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "fleet-drift fleet sync=%s health=%s hosts=%d synced=%d out_of_sync=%d unknown=%d degraded=%d errors=%d total_diffs=%d ignored=%d\n",
		fr.SyncStatus, fr.HealthStatus, fr.TotalHosts, fr.SyncedHosts, fr.OutOfSyncHosts, fr.UnknownHosts, fr.DegradedHosts, fr.ErrorHosts, fr.TotalDiffs, fr.TotalIgnored)
	for _, h := range fr.Hosts {
		if h.Error != "" {
			fmt.Fprintf(&b, "host=%s sync=%s health=%s error=%q\n", h.Host, h.SyncStatus, h.HealthStatus, domain.Redact(h.Error))
			continue
		}
		if h.Report == nil {
			fmt.Fprintf(&b, "host=%s sync=%s health=%s report=<missing>\n", h.Host, h.SyncStatus, h.HealthStatus)
			continue
		}
		b.WriteString(FormatReportText(h.Report))
	}
	return b.String()
}
