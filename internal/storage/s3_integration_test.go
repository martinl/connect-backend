package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestS3StoreLiveIntegration(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("TEST_S3_ENDPOINT"))
	if endpoint == "" {
		t.Skip("set TEST_S3_ENDPOINT to run live S3 integration tests")
	}

	bucket := strings.TrimSpace(os.Getenv("TEST_S3_BUCKET"))
	if bucket == "" {
		bucket = "openpilot"
	}
	region := strings.TrimSpace(os.Getenv("TEST_S3_REGION"))
	if region == "" {
		region = "us-east-1"
	}
	pathStyle := true
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("TEST_S3_PATH_STYLE"))); raw == "false" || raw == "0" {
		pathStyle = false
	}

	ctx := context.Background()
	store, err := NewS3Store(ctx, S3Config{
		Endpoint:        endpoint,
		Region:          region,
		Bucket:          bucket,
		AccessKeyID:     os.Getenv("TEST_S3_ACCESS_KEY_ID"),
		SecretAccessKey: os.Getenv("TEST_S3_SECRET_ACCESS_KEY"),
		PathStyle:       pathStyle,
	})
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}

	prefix := "integration-test/" + uuid.NewString() + "/"
	t.Cleanup(func() {
		_, _ = store.DeletePrefix(context.Background(), prefix)
	})

	// 1. Small known-size Put & Get.
	smallKey := prefix + "small.txt"
	smallData := []byte("0123456789")
	if err := store.Put(ctx, smallKey, bytes.NewReader(smallData), int64(len(smallData)), "text/plain"); err != nil {
		t.Fatalf("Put small: %v", err)
	}
	out, err := store.Get(ctx, smallKey, "")
	if err != nil {
		t.Fatalf("Get small: %v", err)
	}
	got, _ := io.ReadAll(out.Body)
	_ = out.Body.Close()
	if !bytes.Equal(got, smallData) {
		t.Fatalf("small data mismatch: got %q", got)
	}

	// 2. Range read.
	rout, err := store.Get(ctx, smallKey, "bytes=2-5")
	if err != nil {
		t.Fatalf("Get range: %v", err)
	}
	rgot, _ := io.ReadAll(rout.Body)
	_ = rout.Body.Close()
	if !rout.Partial || string(rgot) != "2345" {
		t.Fatalf("unexpected range result: partial=%v range=%q body=%q", rout.Partial, rout.ContentRange, string(rgot))
	}

	// 3. Unknown-size streaming Put.
	streamKey := prefix + "stream.bin"
	streamData := []byte("unknown-size-streaming-payload")
	if err := store.Put(ctx, streamKey, bytes.NewReader(streamData), -1, "application/octet-stream"); err != nil {
		t.Fatalf("Put unknown-size: %v", err)
	}

	// 4. Multipart Put (> 8 MiB part size).
	mpKey := prefix + "multipart.bin"
	mpData := bytes.Repeat([]byte("M"), 9*1024*1024)
	if err := store.Put(ctx, mpKey, bytes.NewReader(mpData), int64(len(mpData)), "application/octet-stream"); err != nil {
		t.Fatalf("Put multipart 9MiB: %v", err)
	}
	mout, err := store.Get(ctx, mpKey, "bytes=0-15")
	if err != nil {
		t.Fatalf("Get multipart range: %v", err)
	}
	mgot, _ := io.ReadAll(mout.Body)
	_ = mout.Body.Close()
	if !bytes.Equal(mgot, mpData[:16]) {
		t.Fatalf("multipart range mismatch: got %q", mgot)
	}

	// 5. ListPrefix, Delete, DeletePrefix, ErrNotFound.
	keys, err := store.ListPrefix(ctx, prefix)
	if err != nil || len(keys) != 3 {
		t.Fatalf("expected 3 keys under prefix, got %v err=%v", keys, err)
	}
	if err := store.Delete(ctx, streamKey); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get(ctx, streamKey, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	deleted, err := store.DeletePrefix(ctx, prefix)
	if err != nil || deleted != 2 {
		t.Fatalf("expected 2 deleted, got %d err=%v", deleted, err)
	}
}
