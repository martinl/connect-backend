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

func openCompressedReader(r io.Reader, filename string) (io.Reader, func(), error) {
	switch {
	case strings.HasSuffix(filename, ".zst"):
		dec, err := zstd.NewReader(r)
		if err != nil {
			return nil, nil, fmt.Errorf("init zstd decoder: %w", err)
		}
		return dec, dec.Close, nil
	case strings.HasSuffix(filename, ".bz2"):
		return bzip2.NewReader(r), func() {}, nil
	default:
		return nil, nil, ErrUnsupportedFormat
	}
}

func isTruncatedStreamError(err error) bool {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unexpected eof") ||
		strings.Contains(msg, "stream did not finish") ||
		strings.Contains(msg, "premature end") ||
		strings.Contains(msg, "unexpected end of file")
}

// DecompressBounded decompresses a .zst or .bz2 stream into memory with a strict byte cap.
func DecompressBounded(r io.Reader, filename string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDecompressedBytes
	}

	reader, closeFn, err := openCompressedReader(r, filename)
	if err != nil {
		return nil, err
	}
	defer closeFn()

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

// DecompressBoundedPartial decompresses a .zst or .bz2 stream with a strict byte cap.
// If the compressed stream ended prematurely (EOF/truncation), any decoded bytes are
// returned with truncated=true and err=nil so callers can recover partial logs.
func DecompressBoundedPartial(r io.Reader, filename string, maxBytes int64) (data []byte, truncated bool, err error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDecompressedBytes
	}

	reader, closeFn, err := openCompressedReader(r, filename)
	if err != nil {
		return nil, false, err
	}
	defer closeFn()

	limited := io.LimitReader(reader, maxBytes+1)
	data, err = io.ReadAll(limited)
	if int64(len(data)) > maxBytes {
		return nil, false, ErrDecompressedTooLarge
	}
	if err != nil {
		if isTruncatedStreamError(err) {
			return data, true, nil
		}
		return nil, false, fmt.Errorf("decompress %s: %w", filename, err)
	}
	return data, false, nil
}

// ValidateCompressedStreamHeader validates a .zst or .bz2 stream by decoding up to
// sampleBytes without buffering large payloads (such as rlog files) into memory.
func ValidateCompressedStreamHeader(r io.Reader, filename string, sampleBytes int64) error {
	if sampleBytes <= 0 {
		sampleBytes = 64 * 1024
	}
	reader, closeFn, err := openCompressedReader(r, filename)
	if err != nil {
		return err
	}
	defer closeFn()

	buf := make([]byte, sampleBytes)
	n, err := io.ReadFull(reader, buf)
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		if n == 0 && err != nil {
			return fmt.Errorf("empty or truncated compressed stream %s: %w", filename, err)
		}
		return nil
	}
	return fmt.Errorf("validate compressed header %s: %w", filename, err)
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
