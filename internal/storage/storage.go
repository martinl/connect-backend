package storage

import (
	"context"
	"errors"
	"io"
)

var (
	// ErrNotFound indicates the requested object does not exist in storage.
	ErrNotFound = errors.New("object not found")
	// ErrRangeNotSatisfiable indicates an invalid HTTP Range header for the object size.
	ErrRangeNotSatisfiable = errors.New("range not satisfiable")
)

// GetObjectOutput represents a streaming download from ObjectStore.
type GetObjectOutput struct {
	Body          io.ReadCloser
	ContentType   string
	ContentLength int64
	ContentRange  string
	ETag          string
	Partial       bool
}

// ObjectStore abstracts streaming S3-compatible object storage (Ceph RGW / Silo / MinIO).
type ObjectStore interface {
	Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error
	Get(ctx context.Context, key string, rangeHeader string) (*GetObjectOutput, error)
	ListPrefix(ctx context.Context, prefix string) ([]string, error)
	Delete(ctx context.Context, key string) error
	DeletePrefix(ctx context.Context, prefix string) (int, error)
}
