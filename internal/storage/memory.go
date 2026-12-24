package storage

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type memObj struct {
	data        []byte
	contentType string
}

// MemoryStore is an in-memory ObjectStore for unit and AuthZ matrix tests.
type MemoryStore struct {
	mu   sync.RWMutex
	objs map[string]memObj
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{objs: make(map[string]memObj)}
}

func (m *MemoryStore) Put(_ context.Context, key string, r io.Reader, _ int64, contentType string) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	m.objs[key] = memObj{data: data, contentType: contentType}
	return nil
}

func (m *MemoryStore) Get(_ context.Context, key string, rangeHeader string) (*GetObjectOutput, error) {
	m.mu.RLock()
	obj, ok := m.objs[key]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrNotFound
	}
	total := int64(len(obj.data))
	if rangeHeader == "" {
		return &GetObjectOutput{
			Body:          io.NopCloser(bytes.NewReader(obj.data)),
			ContentType:   obj.contentType,
			ContentLength: total,
		}, nil
	}
	start, end, err := parseByteRange(rangeHeader, total)
	if err != nil {
		return nil, err
	}
	slice := obj.data[start : end+1]
	return &GetObjectOutput{
		Body:          io.NopCloser(bytes.NewReader(slice)),
		ContentType:   obj.contentType,
		ContentLength: int64(len(slice)),
		ContentRange:  fmt.Sprintf("bytes %d-%d/%d", start, end, total),
		Partial:       true,
	}, nil
}

func (m *MemoryStore) ListPrefix(_ context.Context, prefix string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var keys []string
	for k := range m.objs {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

func (m *MemoryStore) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.objs, key)
	return nil
}

func (m *MemoryStore) DeletePrefix(_ context.Context, prefix string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	deleted := 0
	for k := range m.objs {
		if strings.HasPrefix(k, prefix) {
			delete(m.objs, k)
			deleted++
		}
	}
	return deleted, nil
}

func parseByteRange(header string, total int64) (int64, int64, error) {
	spec, ok := strings.CutPrefix(strings.TrimSpace(header), "bytes=")
	if !ok || total <= 0 {
		return 0, 0, ErrRangeNotSatisfiable
	}
	parts := strings.SplitN(spec, "-", 2)
	if len(parts) != 2 {
		return 0, 0, ErrRangeNotSatisfiable
	}
	startStr, endStr := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	var start, end int64
	var err error
	if startStr == "" {
		suffix, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil || suffix <= 0 {
			return 0, 0, ErrRangeNotSatisfiable
		}
		if suffix > total {
			suffix = total
		}
		return total - suffix, total - 1, nil
	}
	start, err = strconv.ParseInt(startStr, 10, 64)
	if err != nil || start < 0 || start >= total {
		return 0, 0, ErrRangeNotSatisfiable
	}
	if endStr == "" {
		end = total - 1
	} else {
		end, err = strconv.ParseInt(endStr, 10, 64)
		if err != nil || end < start {
			return 0, 0, ErrRangeNotSatisfiable
		}
		if end >= total {
			end = total - 1
		}
	}
	return start, end, nil
}
