package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

const (
	maxServerConfigFileBytes = 1 << 20 // 1 MiB safety bound for non-secret config reads.
	airflowPoolsQuery        = "SET default_transaction_read_only=on; SET statement_timeout='30s'; SELECT pool, slots FROM slot_pool ORDER BY pool;"
)

type serverConfigsFS struct {
	readFile func(path string) ([]byte, error)
}

func defaultServerConfigsFS() serverConfigsFS {
	return serverConfigsFS{
		readFile: readRegularNoFollowBounded,
	}
}

func readRegularNoFollowBounded(filePath string) (data []byte, err error) {
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular file %q", filePath)
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxServerConfigFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(buf) > maxServerConfigFileBytes {
		return nil, fmt.Errorf("file %q exceeds %d byte read limit", filePath, maxServerConfigFileBytes)
	}
	return buf, nil
}

// isStatNotExist returns true only for genuine target-file ENOENT errors from stat,
// never swallowing EACCES, context cancellation/deadlines, or missing stat binary errors.
func isStatNotExist(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var execErr *exec.Error
	if errors.As(err, &execErr) {
		return false
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Path == "/usr/bin/stat" {
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return strings.Contains(strings.ToLower(err.Error()), "no such file or directory")
	}
	return false
}

func statFileMeta(ctx context.Context, exec CommandExecutor, filePath string) (*domain.FileMetaActual, bool, error) {
	out, err := exec.Run(ctx, "/usr/bin/stat", "-c", "%F|%a|%U|%G|%n", "--", filePath)
	if err != nil {
		if isStatNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat %q: %w", filePath, err)
	}
	line := strings.TrimSpace(string(out))
	parts := strings.SplitN(line, "|", 5)
	if len(parts) != 5 {
		return nil, false, fmt.Errorf("malformed stat output for %q", filePath)
	}
	return &domain.FileMetaActual{
		Path:  parts[4],
		Mode:  domain.NormalizeFileMode(parts[1]),
		Owner: parts[2],
		Group: parts[3],
	}, true, nil
}

func listDirEntries(ctx context.Context, exec CommandExecutor, dir string) ([]string, error) {
	out, err := exec.Run(ctx, "/usr/bin/ls", "-1A", "--", dir)
	if err != nil {
		return nil, fmt.Errorf("list dir %q: %w", dir, err)
	}
	var entries []string
	for _, ln := range strings.Split(string(out), "\n") {
		name := strings.TrimSpace(ln)
		if name != "" {
			entries = append(entries, name)
		}
	}
	slices.Sort(entries)
	return entries, nil
}

func readOptionalMasked(fs serverConfigsFS, path string, mask func(string) string) (string, bool, error) {
	raw, err := fs.readFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	return mask(string(raw)), true, nil
}

func collectServerConfigs(ctx context.Context, exec CommandExecutor, prof *Profile) (*domain.ServerConfigsSnapshot, error) {
	return collectServerConfigsWithFS(ctx, exec, prof, defaultServerConfigsFS())
}

func collectServerConfigsWithFS(ctx context.Context, exec CommandExecutor, prof *Profile, fs serverConfigsFS) (*domain.ServerConfigsSnapshot, error) {
	snap := &domain.ServerConfigsSnapshot{}
	if prof == nil || prof.ServerConfigs == nil {
		return snap, nil
	}
	cfg := prof.ServerConfigs

	// 1. Redis (masked ACLs and requirepass/masterauth)
	if cfg.RedisConfPath != "" {
		if !isCanonicalAbs(cfg.RedisConfPath) {
			return nil, fmt.Errorf("invalid server_configs.redis_conf_path %q", cfg.RedisConfPath)
		}
		masked, ok, err := readOptionalMasked(fs, cfg.RedisConfPath, domain.MaskRedisConfig)
		if err != nil {
			return nil, fmt.Errorf("read redis config %q: %w", cfg.RedisConfPath, err)
		}
		meta, _, err := statFileMeta(ctx, exec, cfg.RedisConfPath)
		if err != nil {
			return nil, err
		}
		if ok || meta != nil {
			kv, acls := domain.ParseRedisKV(masked)
			snap.Redis = &domain.RedisConfigActual{
				Meta:             meta,
				Settings:         kv,
				ACLRulesRedacted: acls,
			}
		}
	}

	// 2. pgBackRest (directory entries + masked INI files)
	if cfg.PgBackRestDir != "" || len(cfg.PgBackRestFiles) > 0 {
		dir := cfg.PgBackRestDir
		if dir == "" {
			dir = "/etc/pgbackrest"
		}
		if !isCanonicalAbs(dir) {
			return nil, fmt.Errorf("invalid server_configs.pgbackrest_dir %q", dir)
		}
		entries, err := listDirEntries(ctx, exec, dir)
		if err != nil {
			return nil, err
		}
		pgb := &domain.PgBackRestActual{
			DirEntries: entries,
			FileMeta:   make(map[string]domain.FileMetaActual),
			Files:      make(map[string]map[string]map[string]string),
		}
		for _, fn := range cfg.PgBackRestFiles {
			if !domain.IsSafeServerConfigFilename(fn) {
				return nil, fmt.Errorf("invalid pgbackrest filename %q", fn)
			}
			fpath := filepath.Join(dir, fn)
			if meta, ok, err := statFileMeta(ctx, exec, fpath); err != nil {
				return nil, err
			} else if ok {
				pgb.FileMeta[fn] = *meta
			}
			masked, ok, err := readOptionalMasked(fs, fpath, domain.MaskPgBackRestConfig)
			if err != nil {
				return nil, fmt.Errorf("read pgbackrest config %q: %w", fpath, err)
			}
			if ok {
				pgb.Files[fn] = domain.ParsePgBackRestINI(masked)
			}
		}
		snap.PgBackRest = pgb
	}

	// 3. Prometheus (dir entries, stat-only secret files, masked hub YAML, masked /etc/default/*)
	if cfg.PrometheusDir != "" || cfg.PrometheusHubConfig != "" || len(cfg.PrometheusSecretFiles) > 0 || len(cfg.PrometheusDefaults) > 0 {
		dir := cfg.PrometheusDir
		if dir == "" {
			dir = "/etc/prometheus"
		}
		if !isCanonicalAbs(dir) {
			return nil, fmt.Errorf("invalid server_configs.prometheus_dir %q", dir)
		}
		entries, err := listDirEntries(ctx, exec, dir)
		if err != nil {
			return nil, err
		}
		prom := &domain.PrometheusActual{
			DirEntries:          entries,
			ExternalSecretStats: make(map[string]domain.FileMetaActual),
			DefaultsMeta:        make(map[string]domain.FileMetaActual),
			Defaults:            make(map[string]map[string]string),
		}
		// Secret files: STRICTLY stat-only (NEVER opened, read, or hashed).
		for _, sp := range cfg.PrometheusSecretFiles {
			if !isCanonicalAbs(sp) {
				return nil, fmt.Errorf("invalid prometheus secret file path %q", sp)
			}
			meta, ok, err := statFileMeta(ctx, exec, sp)
			if err != nil {
				return nil, err
			}
			if ok {
				prom.ExternalSecretStats[sp] = *meta
			}
		}
		if cfg.PrometheusHubConfig != "" {
			if !isCanonicalAbs(cfg.PrometheusHubConfig) {
				return nil, fmt.Errorf("invalid prometheus hub config path %q", cfg.PrometheusHubConfig)
			}
			if meta, ok, err := statFileMeta(ctx, exec, cfg.PrometheusHubConfig); err != nil {
				return nil, err
			} else if ok {
				prom.HubMeta = meta
			}
			masked, ok, err := readOptionalMasked(fs, cfg.PrometheusHubConfig, domain.MaskPrometheusConfig)
			if err != nil {
				return nil, fmt.Errorf("read prometheus config %q: %w", cfg.PrometheusHubConfig, err)
			}
			if ok {
				var parsed map[string]any
				if err := yaml.Unmarshal([]byte(masked), &parsed); err != nil {
					return nil, fmt.Errorf("parse prometheus config %q: %w", cfg.PrometheusHubConfig, err)
				}
				prom.Config = parsed
			}
		}
		for _, name := range cfg.PrometheusDefaults {
			if !domain.IsSafeServerConfigFilename(name) {
				return nil, fmt.Errorf("invalid prometheus default filename %q", name)
			}
			dpath := filepath.Join("/etc/default", name)
			if meta, ok, err := statFileMeta(ctx, exec, dpath); err != nil {
				return nil, err
			} else if ok {
				prom.DefaultsMeta[name] = *meta
			}
			masked, ok, err := readOptionalMasked(fs, dpath, domain.MaskDefaultEnvConfig)
			if err != nil {
				return nil, fmt.Errorf("read prometheus default %q: %w", dpath, err)
			}
			if ok {
				prom.Defaults[name] = domain.ParseEnvKV(masked)
			}
		}
		snap.Prometheus = prom
	}

	// 4. Vector (masked JSON config)
	if cfg.VectorConfigPath != "" {
		if !isCanonicalAbs(cfg.VectorConfigPath) {
			return nil, fmt.Errorf("invalid server_configs.vector_config_path %q", cfg.VectorConfigPath)
		}
		meta, _, err := statFileMeta(ctx, exec, cfg.VectorConfigPath)
		if err != nil {
			return nil, err
		}
		masked, ok, err := readOptionalMasked(fs, cfg.VectorConfigPath, domain.MaskVectorConfig)
		if err != nil {
			return nil, fmt.Errorf("read vector config %q: %w", cfg.VectorConfigPath, err)
		}
		if ok || meta != nil {
			vec := &domain.VectorActual{Meta: meta}
			if ok {
				var parsed map[string]any
				if err := json.Unmarshal([]byte(masked), &parsed); err != nil {
					return nil, fmt.Errorf("parse vector config %q: %w", cfg.VectorConfigPath, err)
				}
				vec.Config = parsed
			}
			snap.Vector = vec
		}
	}

	// 5. sysctl (dir entries + files + live sysctl -n)
	if cfg.SysctlDir != "" || len(cfg.SysctlFiles) > 0 || len(cfg.SysctlKeys) > 0 {
		dir := cfg.SysctlDir
		if dir == "" {
			dir = "/etc/sysctl.d"
		}
		if !isCanonicalAbs(dir) {
			return nil, fmt.Errorf("invalid server_configs.sysctl_dir %q", dir)
		}
		entries, err := listDirEntries(ctx, exec, dir)
		if err != nil {
			return nil, err
		}
		sc := &domain.SysctlActual{
			DirEntries: entries,
			FileMeta:   make(map[string]domain.FileMetaActual),
			Files:      make(map[string]map[string]string),
			Live:       make(map[string]string),
		}
		for _, fn := range cfg.SysctlFiles {
			if !domain.IsSafeServerConfigFilename(fn) || !strings.HasSuffix(fn, ".conf") {
				return nil, fmt.Errorf("invalid sysctl filename %q", fn)
			}
			fpath := filepath.Join(dir, fn)
			if meta, ok, err := statFileMeta(ctx, exec, fpath); err != nil {
				return nil, err
			} else if ok {
				sc.FileMeta[fn] = *meta
			}
			raw, ok, err := readOptionalMasked(fs, fpath, domain.Redact)
			if err != nil {
				return nil, fmt.Errorf("read sysctl file %q: %w", fpath, err)
			}
			if ok {
				sc.Files[fn] = domain.ParseEnvKV(raw)
			}
		}
		for _, key := range cfg.SysctlKeys {
			if !domain.IsSafeSysctlKey(key) {
				return nil, fmt.Errorf("invalid sysctl key %q", key)
			}
			out, err := exec.Run(ctx, "/usr/sbin/sysctl", "-n", "--", key)
			if err != nil {
				return nil, fmt.Errorf("sysctl -n %q: %w", key, err)
			}
			sc.Live[key] = strings.TrimSpace(string(out))
		}
		snap.Sysctl = sc
	}

	// 6. logrotate
	if cfg.LogrotateDir != "" || len(cfg.LogrotateFiles) > 0 {
		dir := cfg.LogrotateDir
		if dir == "" {
			dir = "/etc/logrotate.d"
		}
		if !isCanonicalAbs(dir) {
			return nil, fmt.Errorf("invalid server_configs.logrotate_dir %q", dir)
		}
		lr := &domain.LogrotateActual{
			FileMeta: make(map[string]domain.FileMetaActual),
			Files:    make(map[string]string),
		}
		for _, fn := range cfg.LogrotateFiles {
			if !domain.IsSafeServerConfigFilename(fn) {
				return nil, fmt.Errorf("invalid logrotate filename %q", fn)
			}
			fpath := filepath.Join(dir, fn)
			if meta, ok, err := statFileMeta(ctx, exec, fpath); err != nil {
				return nil, err
			} else if ok {
				lr.FileMeta[fn] = *meta
			}
			raw, ok, err := readOptionalMasked(fs, fpath, domain.Redact)
			if err != nil {
				return nil, fmt.Errorf("read logrotate file %q: %w", fpath, err)
			}
			if ok {
				lr.Files[fn] = raw
			}
		}
		snap.Logrotate = lr
	}

	// 7. UFW baseline
	if cfg.UFW {
		out, err := exec.Run(ctx, "/usr/sbin/ufw", "status", "numbered")
		if err != nil {
			return nil, fmt.Errorf("ufw status numbered: %w", err)
		}
		status, rules := domain.ParseUFWStatus(string(out))
		snap.UFW = &domain.UFWActual{
			Status: status,
			Rules:  rules,
		}
	}

	// 8. Airflow allowlisted non-secret env + read-only slot_pool query
	if cfg.AirflowDBPort < 0 || cfg.AirflowDBPort > 65535 {
		return nil, fmt.Errorf("invalid airflow db port %d", cfg.AirflowDBPort)
	}
	if cfg.AirflowEnvPath != "" || (cfg.AirflowDBPort > 0 && cfg.AirflowDBPort <= 65535 && cfg.AirflowDBName != "") {
		af := &domain.AirflowActual{
			NonSecretEnv: make(map[string]string),
			Pools:        make(map[string]int),
		}
		if cfg.AirflowEnvPath != "" {
			if !isCanonicalAbs(cfg.AirflowEnvPath) {
				return nil, fmt.Errorf("invalid server_configs.airflow_env_path %q", cfg.AirflowEnvPath)
			}
			raw, err := fs.readFile(cfg.AirflowEnvPath)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return nil, fmt.Errorf("read airflow env %q: %w", cfg.AirflowEnvPath, err)
				}
			} else {
				// Drops every non-allowlisted key immediately (never retained or serialized).
				af.NonSecretEnv = domain.FilterAirflowAllowedEnv(string(raw))
			}
		}
		if cfg.AirflowDBPort > 0 && cfg.AirflowDBPort <= 65535 && cfg.AirflowDBName != "" {
			if !domain.IsSafeDBName(cfg.AirflowDBName) {
				return nil, fmt.Errorf("invalid airflow db name %q", cfg.AirflowDBName)
			}
			out, err := exec.Run(ctx,
				"/usr/sbin/runuser",
				"-u", "postgres",
				"--",
				"/usr/bin/psql",
				"-X", "-Atq",
				"-p", strconv.Itoa(cfg.AirflowDBPort),
				"-d", cfg.AirflowDBName,
				"-v", "ON_ERROR_STOP=1",
				"-F", "|",
				"-c", airflowPoolsQuery,
			)
			if err != nil {
				return nil, fmt.Errorf("query airflow pools: %w", err)
			}
			for _, rawLine := range strings.Split(string(out), "\n") {
				line := strings.TrimSpace(rawLine)
				if line == "" || line == "SET" {
					continue
				}
				pname, slotsStr, ok := strings.Cut(line, "|")
				if !ok {
					continue
				}
				slots, err := strconv.Atoi(strings.TrimSpace(slotsStr))
				if err != nil {
					return nil, fmt.Errorf("parse airflow pool slots for %q: %w", pname, err)
				}
				af.Pools[strings.TrimSpace(pname)] = slots
			}
		}
		snap.Airflow = af
	}

	return snap, nil
}
