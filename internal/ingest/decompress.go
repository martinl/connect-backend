package ingest

import (
	"compress/bzip2"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// DefaultMaxDecompressedBytes caps all zstd/bz2 decompression to prevent zip bombs (ASVS V12.1.1).
const DefaultMaxDecompressedBytes int64 = 128 * 1024 * 1024

var (
	// ErrDecompressedTooLarge is returned when decoded output exceeds maxBytes.
	ErrDecompressedTooLarge = errors.New("decompressed payload exceeds size limit")
	// ErrUnsupportedFormat is returned for extensions other than .zst or .bz2.
	ErrUnsupportedFormat = errors.New("unsupported compression format")
)

const (
	tsPacketSize   = 188
	tsMinSyncCount = 4
)

// DecompressBounded decompresses a .zst or .bz2 stream into memory with a strict byte cap.
func DecompressBounded(r io.Reader, filename string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDecompressedBytes
	}

	var reader io.Reader
	switch {
	case strings.HasSuffix(filename, ".zst"):
		dec, err := zstd.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("init zstd decoder: %w", err)
		}
		defer dec.Close()
		reader = dec
	case strings.HasSuffix(filename, ".bz2"):
		reader = bzip2.NewReader(r)
	default:
		return nil, ErrUnsupportedFormat
	}

	limited := io.LimitReader(reader, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("decompress %s: %w", filename, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrDecompressedTooLarge
	}
	return data, nil
}

// ValidateMPEGTS checks for aligned 0x47 MPEG-TS sync bytes across at least 4 packets.
func ValidateMPEGTS(data []byte) bool {
	if len(data) < tsPacketSize*tsMinSyncCount {
		return false
	}
	maxOffset := tsPacketSize
	if len(data)-tsPacketSize*tsMinSyncCount < maxOffset {
		maxOffset = len(data) - tsPacketSize*tsMinSyncCount
	}
	for offset := 0; offset < maxOffset; offset++ {
		if data[offset] != 0x47 {
			continue
		}
		ok := true
		for i := 1; i < tsMinSyncCount; i++ {
			if data[offset+i*tsPacketSize] != 0x47 {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
