package collect

import (
	"context"
	"errors"
	"os/exec"
	"testing"
)

type hostTopologyStubExec struct {
	runFn func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (s *hostTopologyStubExec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return s.runFn(ctx, name, args...)
}

func TestCollectHostTopologyAllowsMissingDockerBinary(t *testing.T) {
	ex := &hostTopologyStubExec{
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
