package storage

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

type mockS3Obj struct {
	data        []byte
	contentType string
	etag        string
}

type mockS3Server struct {
	srv            *httptest.Server
	bucket         string
	mu             sync.Mutex
	objs           map[string]mockS3Obj
	pageSize       int
	seenPutHeaders []http.Header
	seenPaths      []string
}

func newMockS3Server(t *testing.T, bucket string, pageSize int) *mockS3Server {
	t.Helper()
	m := &mockS3Server{
		bucket:   bucket,
		objs:     make(map[string]mockS3Obj),
		pageSize: pageSize,
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.seenPaths = append(m.seenPaths, r.URL.Path)
	m.mu.Unlock()

	prefix := "/" + m.bucket
	if r.URL.Path == prefix {
		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			m.handleListV2(w, r)
			return
		}
		if r.Method == http.MethodPost && r.URL.Query().Has("delete") {
			m.handleDeleteObjects(w, r)
			return
		}
		http.Error(w, "unsupported bucket op", http.StatusBadRequest)
		return
	}

	key, ok := strings.CutPrefix(r.URL.Path, prefix+"/")
	if !ok || key == "" {
		http.Error(w, "bad path", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		etag := fmt.Sprintf(`"etag-%d"`, len(body))
		m.mu.Lock()
		m.seenPutHeaders = append(m.seenPutHeaders, r.Header.Clone())
		m.objs[key] = mockS3Obj{data: body, contentType: r.Header.Get("Content-Type"), etag: etag}
		m.mu.Unlock()
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet:
		m.mu.Lock()
		obj, exists := m.objs[key]
		m.mu.Unlock()
		if !exists {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code><Message>not found</Message></Error>`)
			return
		}
		if rng := r.Header.Get("Range"); rng != "" {
			start, end, err := parseByteRange(rng, int64(len(obj.data)))
			if err != nil {
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				_, _ = io.WriteString(w, `<Error><Code>InvalidRange</Code><Message>bad range</Message></Error>`)
				return
			}
			slice := obj.data[start : end+1]
			w.Header().Set("Content-Type", obj.contentType)
			w.Header().Set("ETag", obj.etag)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(obj.data)))
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(slice)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(slice)
			return
		}
		w.Header().Set("Content-Type", obj.contentType)
		w.Header().Set("ETag", obj.etag)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(obj.data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(obj.data)

	case http.MethodDelete:
		m.mu.Lock()
		delete(m.objs, key)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (m *mockS3Server) handleListV2(w http.ResponseWriter, r *http.Request) {
	pfx := r.URL.Query().Get("prefix")
	token := r.URL.Query().Get("continuation-token")

	m.mu.Lock()
	var keys []string
	for k := range m.objs {
		if strings.HasPrefix(k, pfx) {
			keys = append(keys, k)
		}
	}
	m.mu.Unlock()
	sort.Strings(keys)

	start := 0
	if token != "" {
		_, _ = fmt.Sscanf(token, "%d", &start)
	}
	if start > len(keys) {
		start = len(keys)
	}
	end := len(keys)
	truncated := false
	nextToken := ""
	if m.pageSize > 0 && start+m.pageSize < len(keys) {
		end = start + m.pageSize
		truncated = true
		nextToken = fmt.Sprintf("%d", end)
	}

	var b strings.Builder
	b.WriteString(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
	fmt.Fprintf(&b, `<Name>%s</Name><Prefix>%s</Prefix><IsTruncated>%t</IsTruncated>`, m.bucket, pfx, truncated)
	if nextToken != "" {
		fmt.Fprintf(&b, `<NextContinuationToken>%s</NextContinuationToken>`, nextToken)
	}
	for _, k := range keys[start:end] {
		fmt.Fprintf(&b, `<Contents><Key>%s</Key></Contents>`, k)
	}
	b.WriteString(`</ListBucketResult>`)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, b.String())
}

func (m *mockS3Server) handleDeleteObjects(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Objects []struct {
			Key string `xml:"Key"`
		} `xml:"Object"`
	}
	if err := xml.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	for _, o := range req.Objects {
		delete(m.objs, o.Key)
	}
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></DeleteResult>`)
}

func TestS3StoreProtocolAndChecksumCompatibility(t *testing.T) {
	ctx := context.Background()
	mock := newMockS3Server(t, "openpilot", 2)

	store, err := NewS3Store(ctx, S3Config{
		Endpoint:        mock.srv.URL,
		Region:          "us-east-1",
		Bucket:          "openpilot",
		AccessKeyID:     "test-key",
		SecretAccessKey: "test-secret",
		PathStyle:       true,
	})
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}

	// Known-size Put.
	if err := store.Put(ctx, "p/a", bytes.NewReader([]byte("0123456789")), 10, "application/octet-stream"); err != nil {
		t.Fatalf("Put known-size: %v", err)
	}
	// Unknown-size streaming Put (size = -1).
	if err := store.Put(ctx, "p/b", bytes.NewReader([]byte("streamed-body")), -1, "text/plain"); err != nil {
		t.Fatalf("Put unknown-size: %v", err)
	}
	if err := store.Put(ctx, "p/c", bytes.NewReader([]byte("third")), 5, "text/plain"); err != nil {
		t.Fatalf("Put p/c: %v", err)
	}

	// Verify path-style URLs and NO unsolicited CRC32/aws-chunked checksum headers on Put.
	mock.mu.Lock()
	putHeaders := append([]http.Header(nil), mock.seenPutHeaders...)
	seenPaths := append([]string(nil), mock.seenPaths...)
	mock.mu.Unlock()
	for i, h := range putHeaders {
		if v := h.Get("X-Amz-Sdk-Checksum-Algorithm"); v != "" {
			t.Fatalf("put[%d]: unexpected X-Amz-Sdk-Checksum-Algorithm=%q", i, v)
		}
		if v := h.Get("X-Amz-Checksum-Crc32"); v != "" {
			t.Fatalf("put[%d]: unexpected X-Amz-Checksum-Crc32=%q", i, v)
		}
		if ce := strings.ToLower(h.Get("Content-Encoding")); strings.Contains(ce, "aws-chunked") {
			t.Fatalf("put[%d]: unexpected aws-chunked Content-Encoding=%q", i, ce)
		}
	}
	hasPathStyle := false
	for _, p := range seenPaths {
		if p == "/openpilot/p/a" {
			hasPathStyle = true
			break
		}
	}
	if !hasPathStyle {
		t.Fatalf("expected path-style URL /openpilot/p/a, saw %v", seenPaths)
	}

	// Full Get.
	out, err := store.Get(ctx, "p/a", "")
	if err != nil {
		t.Fatalf("Get full: %v", err)
	}
	body, _ := io.ReadAll(out.Body)
	_ = out.Body.Close()
	if string(body) != "0123456789" || out.ContentType != "application/octet-stream" || out.ETag == "" || out.Partial {
		t.Fatalf("unexpected Get output: body=%q ct=%q etag=%q partial=%v", string(body), out.ContentType, out.ETag, out.Partial)
	}

	// Range Get.
	rout, err := store.Get(ctx, "p/a", "bytes=2-5")
	if err != nil {
		t.Fatalf("Get range: %v", err)
	}
	rbody, _ := io.ReadAll(rout.Body)
	_ = rout.Body.Close()
	if !rout.Partial || rout.ContentRange != "bytes 2-5/10" || string(rbody) != "2345" {
		t.Fatalf("unexpected range output: partial=%v range=%q body=%q", rout.Partial, rout.ContentRange, string(rbody))
	}

	// Missing key & invalid range.
	if _, err := store.Get(ctx, "p/missing", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := store.Get(ctx, "p/a", "bytes=99-100"); !errors.Is(err, ErrRangeNotSatisfiable) {
		t.Fatalf("expected ErrRangeNotSatisfiable, got %v", err)
	}

	// Paginated ListPrefix (pageSize = 2 across 3 keys).
	keys, err := store.ListPrefix(ctx, "p/")
	if err != nil {
		t.Fatalf("ListPrefix: %v", err)
	}
	if len(keys) != 3 || keys[0] != "p/a" || keys[1] != "p/b" || keys[2] != "p/c" {
		t.Fatalf("unexpected keys: %v", keys)
	}

	// Delete single key, then DeletePrefix remaining keys.
	if err := store.Delete(ctx, "p/b"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(ctx, "p/b", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected p/b deleted, got %v", err)
	}
	deleted, err := store.DeletePrefix(ctx, "p/")
	if err != nil || deleted != 2 {
		t.Fatalf("expected 2 deleted, got %d err=%v", deleted, err)
	}
	rem, err := store.ListPrefix(ctx, "p/")
	if err != nil || len(rem) != 0 {
		t.Fatalf("expected empty prefix after DeletePrefix, got %v err=%v", rem, err)
	}
}
