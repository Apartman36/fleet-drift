package transport

import (
	"context"
	"fmt"
	"os"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

// FileRunner loads a pre-captured JSON v1 snapshot from disk.
type FileRunner struct {
	Path string
}

var _ Runner = (*FileRunner)(nil)

// Collect reads and strictly decodes the snapshot file.
func (f *FileRunner) Collect(ctx context.Context, _ []domain.Domain) (snap *domain.Snapshot, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.Path == "" {
		return nil, fmt.Errorf("snapshot file path is required")
	}
	file, err := os.Open(f.Path)
	if err != nil {
		return nil, fmt.Errorf("open snapshot %q: %w", f.Path, err)
	}
	defer func() {
		if cerr := file.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close snapshot %q: %w", f.Path, cerr)
		}
	}()
	return DecodeSnapshotJSON(file)
}
