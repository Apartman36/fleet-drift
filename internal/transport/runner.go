// Package transport fetches JSON v1 host snapshots from files or over read-only SSH.
package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

// Runner collects a read-only host snapshot for the requested domains.
type Runner interface {
	Collect(ctx context.Context, domains []domain.Domain) (*domain.Snapshot, error)
}

// DecodeSnapshotJSON strictly decodes a JSON v1 Snapshot with DisallowUnknownFields.
func DecodeSnapshotJSON(r io.Reader) (*domain.Snapshot, error) {
	var snap domain.Snapshot
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("decode snapshot json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("decode snapshot json: unexpected trailing data")
	}
	if snap.SchemaVersion != domain.SchemaVersion {
		return nil, fmt.Errorf("unsupported snapshot schema_version %d (want %d)", snap.SchemaVersion, domain.SchemaVersion)
	}
	return &snap, nil
}

// DecodeSnapshotBytes strictly decodes a JSON v1 Snapshot byte slice.
func DecodeSnapshotBytes(data []byte) (*domain.Snapshot, error) {
	return DecodeSnapshotJSON(bytes.NewReader(data))
}
