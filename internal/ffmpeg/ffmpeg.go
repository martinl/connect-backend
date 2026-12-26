package ffmpeg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	// ErrBusy is returned when the concurrency queue is saturated past the acquire timeout.
	ErrBusy = errors.New("ffmpeg queue is busy")

	sem          = make(chan struct{}, 2)
	gpuCheckOnce sync.Once
	cachedGPUEnc string
)

const (
	acquireTimeout = 30 * time.Second
	remuxTimeout   = 120 * time.Second
	probeTimeout   = 10 * time.Second
)

func preferredGPUEncoder() string {
	gpuCheckOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "ffmpeg", "-hide_banner", "-loglevel", "error", "-encoders").Output()
		if err != nil {
			return
		}
		if strings.Contains(string(out), "h264_nvenc") {
			cachedGPUEnc = "h264_nvenc"
		}
	})
	return cachedGPUEnc
}

// RemuxHEVCToMP4 converts a concatenated raw HEVC stream into an H.264 MP4
// under a bounded concurrency semaphore and hard execution timeout.
func RemuxHEVCToMP4(ctx context.Context, inputPath, outputPath string, inputFPS int) error {
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-time.After(acquireTimeout):
		return ErrBusy
	case <-ctx.Done():
		return ctx.Err()
	}

	var encoders []string
	if forced := strings.TrimSpace(os.Getenv("FFMPEG_ENCODER")); forced != "" {
		encoders = append(encoders, forced)
	} else if gpu := preferredGPUEncoder(); gpu != "" {
		encoders = append(encoders, gpu)
	}
	hasLibx264 := false
	for _, e := range encoders {
		if e == "libx264" {
			hasLibx264 = true
		}
	}
	if !hasLibx264 {
		encoders = append(encoders, "libx264")
	}

	var errs []string
	for _, enc := range encoders {
		if err := runEncode(ctx, inputPath, outputPath, inputFPS, enc); err == nil {
			return nil
		} else {
			errs = append(errs, fmt.Sprintf("%s: %v", enc, err))
		}
	}
	return fmt.Errorf("ffmpeg encode failed (%s)", strings.Join(errs, " | "))
}

func runEncode(parentCtx context.Context, inputPath, outputPath string, inputFPS int, encoder string) error {
	ctx, cancel := context.WithTimeout(parentCtx, remuxTimeout)
	defer cancel()

	args := []string{
		"-hide_banner", "-loglevel", "error", "-y",
		"-f", "hevc",
		"-framerate", strconv.Itoa(inputFPS),
		"-fflags", "+genpts",
		"-i", inputPath,
		"-an",
		"-c:v", encoder,
		"-pix_fmt", "yuv420p",
	}
	switch encoder {
	case "libx264":
		args = append(args, "-preset", "veryfast")
	case "h264_nvenc":
		args = append(args, "-preset", "p4")
	}
	args = append(args, "-movflags", "+faststart", outputPath)

	// #nosec G204,G702 -- fixed ffmpeg args and server-created temp paths
	cmd := exec.CommandContext(ctx, "ffmpeg", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ProbeDuration returns media duration in seconds using ffprobe with a strict timeout.
func ProbeDuration(parentCtx context.Context, inputPath string) (float32, error) {
	ctx, cancel := context.WithTimeout(parentCtx, probeTimeout)
	defer cancel()

	// #nosec G204 -- fixed ffprobe args and server-created temp path
	cmd := exec.CommandContext(ctx, "ffprobe",
		"-v", "error",
		"-show_entries", "format=duration",
		"-of", "default=noprint_wrappers=1:nokey=1",
		inputPath,
	)
	out, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("ffprobe failed: %w", err)
	}
	raw := strings.TrimSpace(string(out))
	val, err := strconv.ParseFloat(raw, 32)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
		return 0, fmt.Errorf("invalid ffprobe duration %q", raw)
	}
	return float32(val), nil
}
