package storage

import (
	"bytes"
	"context"
	"io"
	"testing"
)

func TestKeyValidation(t *testing.T) {
	key, seg, err := RawSegmentKey("1d3dc3e03047b0c7", "2024-02-05--16-22-28", "0", "qlog.zst")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if seg != 0 || key != "devices/1d3dc3e03047b0c7/routes/2024-02-05--16-22-28/segments/0000/raw/qlog.zst" {
		t.Fatalf("unexpected key=%q seg=%d", key, seg)
	}

	// Devices must NEVER be allowed to upload derived assets or traverse paths.
	for _, bad := range []struct{ dongle, route, seg, file string }{
		{"../etc", "2024-02-05--16-22-28", "0", "qlog.zst"},
		{"1d3dc3e03047b0c7", "../bad", "0", "qlog.zst"},
		{"1d3dc3e03047b0c7", "2024-02-05--16-22-28", "abc", "qlog.zst"},
		{"1d3dc3e03047b0c7", "2024-02-05--16-22-28", "0", "coords.json"},
		{"1d3dc3e03047b0c7", "2024-02-05--16-22-28", "0", "events.json"},
		{"1d3dc3e03047b0c7", "2024-02-05--16-22-28", "0", "sprite.jpg"},
		{"1d3dc3e03047b0c7", "2024-02-05--16-22-28", "0", "../../etc/passwd"},
	} {
		if _, _, err := RawSegmentKey(bad.dongle, bad.route, bad.seg, bad.file); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
	}

	dKey, err := DerivedSegmentKey("1d3dc3e03047b0c7", "0000001a--1234567890", "12", "coords.json")
	if err != nil || dKey != "devices/1d3dc3e03047b0c7/routes/0000001a--1234567890/segments/0012/derived/coords.json" {
		t.Fatalf("unexpected derived key=%q err=%v", dKey, err)
	}
	if _, err := BootlogKey("1d3dc3e03047b0c7", "../secret"); err == nil {
		t.Fatal("expected bootlog traversal to fail")
	}
	if _, err := CrashlogKey("1d3dc3e03047b0c7", "id", "commit", "a/b"); err == nil {
		t.Fatal("expected crashlog slash to fail")
	}

	bKey, err := BootlogDerivedKey("1d3dc3e03047b0c7", "2024-02-05--16-22-28.bz2")
	if err != nil || bKey != "devices/1d3dc3e03047b0c7/boot/derived/2024-02-05--16-22-28.unlog" {
		t.Fatalf("unexpected bootlog derived key=%q err=%v", bKey, err)
	}
	bKeyZst, err := BootlogDerivedKey("1d3dc3e03047b0c7", "2024-02-05--16-22-28.zst")
	if err != nil || bKeyZst != "devices/1d3dc3e03047b0c7/boot/derived/2024-02-05--16-22-28.unlog" {
		t.Fatalf("unexpected bootlog derived zst key=%q err=%v", bKeyZst, err)
	}
	if _, err := BootlogDerivedKey("../bad", "boot.zst"); err == nil {
		t.Fatal("expected invalid dongle to fail")
	}
	if _, err := BootlogDerivedKey("1d3dc3e03047b0c7", "../evil.zst"); err == nil {
		t.Fatal("expected bootlog derived traversal to fail")
	}
	if ct := ContentTypeForFile("2024-02-05--16-22-28.unlog"); ct != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected .unlog content type: %q", ct)
	}
}

func TestMemoryStoreRangeAndDeletePrefix(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	if err := st.Put(ctx, "p/a", bytes.NewReader([]byte("0123456789")), 10, "application/octet-stream"); err != nil {
		t.Fatal(err)
	}
	out, err := st.Get(ctx, "p/a", "bytes=2-5")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Body.Close()
	body, _ := io.ReadAll(out.Body)
	if !out.Partial || string(body) != "2345" || out.ContentRange != "bytes 2-5/10" {
		t.Fatalf("unexpected range output: partial=%v range=%q body=%q", out.Partial, out.ContentRange, string(body))
	}
	deleted, err := st.DeletePrefix(ctx, "p/")
	if err != nil || deleted != 1 {
		t.Fatalf("expected 1 deleted, got %d err=%v", deleted, err)
	}
	if _, err := st.Get(ctx, "p/a", ""); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
