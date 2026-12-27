package collect

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

type stubStatusExec struct {
	runFn       func(ctx context.Context, name string, args ...string) ([]byte, error)
	runStatusFn func(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error)
}

func (s *stubStatusExec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.runFn != nil {
		return s.runFn(ctx, name, args...)
	}
	return nil, errors.New("unexpected Run call")
}

func (s *stubStatusExec) RunWithStatus(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	if s.runStatusFn != nil {
		return s.runStatusFn(ctx, name, args...)
	}
	out, err := s.Run(ctx, name, args...)
	if err != nil {
		return nil, []byte(err.Error()), 1, nil
	}
	return out, nil, 0, nil
}

func TestCollectPostgresLegacyVersionAndFailedActiveState(t *testing.T) {
	var seenAuthQuery string
	ex := &stubStatusExec{
		runStatusFn: func(_ context.Context, name string, args ...string) ([]byte, []byte, int, error) {
			if name == "/usr/bin/systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("failed\n"), nil, 3, nil
			}
			return nil, nil, 0, nil
		},
		runFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "/usr/sbin/runuser" {
				q := args[len(args)-1]
				if strings.Contains(q, "pg_auth_members") {
					seenAuthQuery = q
					return []byte("app_ro\tapp_user\tpostgres\tf\tt\tt\n"), nil
				}
				return []byte(""), nil
			}
			return nil, errors.New("unexpected command: " + name)
		},
	}

	prof := &Profile{
		PostgresClusters: []PostgresClusterProfile{
			{Name: "main", PGVersion: 15, Port: 5432},
		},
	}
	fs := pgFS{
		etcBase:  t.TempDir(),
		readDir:  func(string) ([]os.DirEntry, error) { return nil, os.ErrNotExist },
		readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	snap, err := collectPostgresWithFS(context.Background(), ex, prof, fs)
	if err != nil {
		t.Fatalf("collectPostgresWithFS: %v", err)
	}
	if len(snap.Clusters) != 1 {
		t.Fatalf("expected 1 cluster, got %d", len(snap.Clusters))
	}
	c := snap.Clusters[0]
	if c.ActiveState != "failed" {
		t.Errorf("ActiveState = %q, want \"failed\"", c.ActiveState)
	}
	if !c.Reachable {
		t.Errorf("expected Reachable=true, err=%q", c.Error)
	}
	if strings.Contains(seenAuthQuery, "m.inherit_option") || strings.Contains(seenAuthQuery, "m.set_option") {
		t.Errorf("PG 15 query must not reference PG 16+ columns: %s", seenAuthQuery)
	}
	if !strings.Contains(seenAuthQuery, "r_member.rolinherit") {
		t.Errorf("PG 15 query should use r_member.rolinherit: %s", seenAuthQuery)
	}
}

func TestCollectHostTopologyAllowsMissingDockerBinary(t *testing.T) {
	ex := &stubStatusExec{
		runFn: func(_ context.Context, name string, _ ...string) ([]byte, error) {
			switch name {
			case "/usr/bin/ss":
				return []byte("State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"), nil
			case "/usr/bin/findmnt":
				return []byte("/ /dev/sda1 ext4 rw,relatime\n"), nil
			case "/usr/sbin/swapon":
				return []byte(""), nil
			case "/usr/bin/docker":
				return nil, &exec.Error{Name: "/usr/bin/docker", Err: exec.ErrNotFound}
			default:
				return nil, errors.New("unexpected command: " + name)
			}
		},
	}
	snap, err := collectHostTopology(context.Background(), ex, &Profile{})
	if err != nil {
		t.Fatalf("collectHostTopology failed when docker binary missing: %v", err)
	}
	if len(snap.DockerVolumes) != 0 {
		t.Errorf("expected empty DockerVolumes, got %+v", snap.DockerVolumes)
	}
}

func TestCollectDockerToleratesVanishedEphemeralContainer(t *testing.T) {
	idLive := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idGone := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ex := &stubStatusExec{
		runFn: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "/usr/bin/docker" && len(args) > 0 && args[0] == "ps" {
				return []byte(idLive + "\tUp 2 hours\n" + idGone + "\tUp 1 second\n"), nil
			}
			return nil, errors.New("unexpected Run call")
		},
		runStatusFn: func(_ context.Context, name string, args ...string) ([]byte, []byte, int, error) {
			if name == "/usr/bin/docker" && len(args) > 0 && args[0] == "inspect" {
				stdout := `{"id":"` + idLive + `","name":"/app","image":"app:1","state":"running","status":"running","health":"","restart_policy":"always","memory_bytes":0,"memory_swap_bytes":0,"nano_cpus":0,"pids_limit":null,"cgroup_parent":"","oom_score_adj":0,"stop_timeout_seconds":null}` + "\n"
				stderr := "Error: No such object: " + idGone + "\n"
				return []byte(stdout), []byte(stderr), 1, nil
			}
			return nil, nil, 1, errors.New("unexpected RunWithStatus call")
		},
	}

	snap, err := collectDocker(context.Background(), ex)
	if err != nil {
		t.Fatalf("collectDocker should tolerate vanished container, got: %v", err)
	}
	if len(snap.Containers) != 1 || snap.Containers[0].Name != "app" {
		t.Fatalf("unexpected containers: %+v", snap.Containers)
	}

	// Real daemon errors must still fail closed.
	exDaemonErr := &stubStatusExec{
		runFn: ex.runFn,
		runStatusFn: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, int, error) {
			return nil, []byte("Cannot connect to the Docker daemon\n"), 1, nil
		},
	}
	if _, err := collectDocker(context.Background(), exDaemonErr); err == nil {
		t.Fatalf("expected daemon connection error to fail collectDocker")
	}
}

func TestCollectNginxAndPgBouncerPropagateStatErrors(t *testing.T) {
	ex := &stubStatusExec{
		runFn: func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if name == "/usr/bin/ls" {
				return []byte(""), nil
			}
			if name == "/usr/bin/stat" {
				return nil, context.DeadlineExceeded
			}
			return nil, nil
		},
	}

	if _, err := collectNginx(context.Background(), ex, &Profile{
		Nginx: &NginxProfile{
			ConfDir:      "/etc/nginx/conf.d",
			ManagedFiles: []string{"/etc/nginx/conf.d/app.conf"},
		},
	}); err == nil {
		t.Errorf("expected nginx collector to propagate stat DeadlineExceeded instead of swallowing it")
	}

	if _, err := collectPgBouncerWithFS(context.Background(), ex, &Profile{
		PgBouncer: &PgBouncerProfile{EtcDir: "/etc/pgbouncer"},
	}, defaultPgBouncerFS()); err == nil {
		t.Errorf("expected pgbouncer collector to propagate stat DeadlineExceeded instead of treating as MISSING")
	}
}

func TestParseAptSecurityUpgradablesIgnoresPackageName(t *testing.T) {
	sim := strings.Join([]string{
		"Inst libsecurity-perl [1.0-1] (1.1-1 Debian:12/stable [all])",
		"Inst modsecurity-crs [3.3.4] (3.3.5 Debian:12/stable [all])",
		"Inst openssl [3.0.11-1~deb12u1] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])",
		"Inst curl [7.88.1-10] (7.88.1-10+deb12u6 Debian-Security:12/stable-security [amd64])",
	}, "\n")
	got := parseAptSecurityUpgradables(sim)
	want := []string{"curl", "openssl"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseAptSecurityUpgradables = %v, want %v", got, want)
	}
}

func TestCLocaleEnvAndLimitedBuffer(t *testing.T) {
	env := cLocaleEnv()
	hasLC := slices.Contains(env, "LC_ALL=C")
	hasLang := slices.Contains(env, "LANG=C")
	if !hasLC || !hasLang {
		t.Fatalf("cLocaleEnv missing LC_ALL=C or LANG=C")
	}

	lb := &limitedBuffer{limit: 5}
	if _, err := lb.Write([]byte("hello")); err != nil {
		t.Fatalf("write 1: %v", err)
	}
	if lb.exceeded {
		t.Fatalf("should not be exceeded at exact limit")
	}
	if _, err := lb.Write([]byte("!")); err != nil {
		t.Fatalf("write 2: %v", err)
	}
	if !lb.exceeded || lb.buf.String() != "hello" {
		t.Fatalf("expected exceeded=true and buf='hello', got exceeded=%v buf=%q", lb.exceeded, lb.buf.String())
	}
}
