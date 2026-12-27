package domain

import "testing"

func TestParseFindmntOvermountedTargetUsesTopEntry(t *testing.T) {
	// Standard Ubuntu 24.04 / Debian 12 output where binfmt_misc is mounted over systemd-1 autofs.
	raw := "" +
		"/ /dev/sda1 ext4 rw,relatime\n" +
		"/proc/sys/fs/binfmt_misc systemd-1 autofs rw,relatime,fd=32,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=1265\n" +
		"/proc/sys/fs/binfmt_misc binfmt_misc binfmt_misc rw,nosuid,nodev,noexec,relatime\n"

	mounts, err := ParseFindmnt(raw, nil, nil)
	if err != nil {
		t.Fatalf("ParseFindmnt should tolerate stacked/overmounted targets, got: %v", err)
	}
	if len(mounts) != 2 {
		t.Fatalf("expected 2 unique mount targets, got %d: %+v", len(mounts), mounts)
	}
	var gotBinfmt *LiveMountActual
	for i := range mounts {
		if mounts[i].Target == "/proc/sys/fs/binfmt_misc" {
			gotBinfmt = &mounts[i]
		}
	}
	if gotBinfmt == nil {
		t.Fatalf("missing /proc/sys/fs/binfmt_misc entry")
	}
	if gotBinfmt.FSType != "binfmt_misc" || gotBinfmt.Source != "binfmt_misc" {
		t.Errorf("expected top overmounted entry (binfmt_misc), got %+v", *gotBinfmt)
	}
}
