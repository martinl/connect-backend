package ingest

import (
	"bytes"
	"errors"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestDecompressBounded(t *testing.T) {
	var buf bytes.Buffer
	enc, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("openpilot"), 200) // 1800 bytes
	if _, err := enc.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}

	out, err := DecompressBounded(bytes.NewReader(buf.Bytes()), "qlog.zst", 2048)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatal("decompressed bytes mismatch")
	}

	// Must reject decompression bomb exceeding maxBytes.
	if _, err := DecompressBounded(bytes.NewReader(buf.Bytes()), "qlog.zst", 100); !errors.Is(err, ErrDecompressedTooLarge) {
		t.Fatalf("expected ErrDecompressedTooLarge, got %v", err)
	}

	if _, err := DecompressBounded(bytes.NewReader(nil), "evil.tar", 1024); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat, got %v", err)
	}
}

func TestValidateMPEGTS(t *testing.T) {
	valid := make([]byte, tsPacketSize*5)
	for i := 0; i < 5; i++ {
		valid[10+i*tsPacketSize] = 0x47
	}
	if !ValidateMPEGTS(valid) {
		t.Fatal("expected valid MPEG-TS payload")
	}
	if ValidateMPEGTS([]byte("not a video")) {
		t.Fatal("expected short payload to fail")
	}
	invalid := make([]byte, tsPacketSize*5)
	if ValidateMPEGTS(invalid) {
		t.Fatal("expected missing sync bytes to fail")
	}
}
