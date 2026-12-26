package storage

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	// ErrInvalidKey is returned when any key or path parameter fails allowlist validation.
	ErrInvalidKey = errors.New("invalid object key or path parameter")

	DongleIDRe    = regexp.MustCompile(`^[0-9a-z]{16}$`)
	RouteIDRe     = regexp.MustCompile(`^(?:[0-9a-f]{8}--[0-9a-f]{10}|[0-9]{4}-[0-9]{2}-[0-9]{2}--[0-9]{2}-[0-9]{2}-[0-9]{2})$`)
	SegmentNumRe  = regexp.MustCompile(`^[0-9]{1,6}$`)
	RawUploadRe   = regexp.MustCompile(`^(?:rlog\.(?:bz2|zst)|qlog\.(?:bz2|zst)|qcamera\.ts|fcamera\.hevc|dcamera\.hevc|ecamera\.hevc)$`)
	DerivedFileRe = regexp.MustCompile(`^(?:coords\.json|events\.json|sprite\.jpg)$`)
	SafeTokenRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

// IsSafeToken validates single path tokens (boot/crash filenames, commit hashes, etc.).
func IsSafeToken(s string) bool {
	return SafeTokenRe.MatchString(s) && !strings.Contains(s, "..")
}

// SegmentColumnForFile maps a validated raw upload filename to its DB segment column.
func SegmentColumnForFile(filename string) (string, error) {
	switch filename {
	case "qlog.bz2", "qlog.zst":
		return "qlog_key", nil
	case "rlog.bz2", "rlog.zst":
		return "rlog_key", nil
	case "qcamera.ts":
		return "qcam_key", nil
	case "fcamera.hevc":
		return "fcam_key", nil
	case "dcamera.hevc":
		return "dcam_key", nil
	case "ecamera.hevc":
		return "ecam_key", nil
	default:
		return "", ErrInvalidKey
	}
}

// RawSegmentKey builds the canonical S3 key for a device-uploaded segment file.
// Devices can never write under /derived/.
func RawSegmentKey(dongleID, routeID, segment, file string) (key string, segNum int, err error) {
	if !DongleIDRe.MatchString(dongleID) ||
		!RouteIDRe.MatchString(routeID) ||
		!SegmentNumRe.MatchString(segment) ||
		!RawUploadRe.MatchString(file) {
		return "", 0, ErrInvalidKey
	}
	segNum, err = strconv.Atoi(segment)
	if err != nil {
		return "", 0, ErrInvalidKey
	}
	return fmt.Sprintf("devices/%s/routes/%s/segments/%04d/raw/%s", dongleID, routeID, segNum, file), segNum, nil
}

// DerivedSegmentKey builds the canonical S3 key for a worker-generated derived asset.
func DerivedSegmentKey(dongleID, routeID, segment, file string) (string, error) {
	if !DongleIDRe.MatchString(dongleID) ||
		!RouteIDRe.MatchString(routeID) ||
		!SegmentNumRe.MatchString(segment) ||
		!DerivedFileRe.MatchString(file) {
		return "", ErrInvalidKey
	}
	segNum, err := strconv.Atoi(segment)
	if err != nil {
		return "", ErrInvalidKey
	}
	return fmt.Sprintf("devices/%s/routes/%s/segments/%04d/derived/%s", dongleID, routeID, segNum, file), nil
}

// RoutePrefix returns the S3 prefix containing all objects for a route.
func RoutePrefix(dongleID, routeID string) (string, error) {
	if !DongleIDRe.MatchString(dongleID) || !RouteIDRe.MatchString(routeID) {
		return "", ErrInvalidKey
	}
	return fmt.Sprintf("devices/%s/routes/%s/", dongleID, routeID), nil
}

// DevicePrefix returns the S3 prefix containing all objects for a device.
func DevicePrefix(dongleID string) (string, error) {
	if !DongleIDRe.MatchString(dongleID) {
		return "", ErrInvalidKey
	}
	return fmt.Sprintf("devices/%s/", dongleID), nil
}

// BootlogKey builds the canonical S3 key for a device bootlog.
func BootlogKey(dongleID, file string) (string, error) {
	if !DongleIDRe.MatchString(dongleID) || !IsSafeToken(file) {
		return "", ErrInvalidKey
	}
	return fmt.Sprintf("devices/%s/boot/%s", dongleID, file), nil
}

// BootlogDerivedKey builds the canonical S3 key for a worker-generated bootlog .unlog asset.
// Device uploads only accept boot/<token> (no slashes), so boot/derived/ is strictly worker-only.
func BootlogDerivedKey(dongleID, rawFilename string) (string, error) {
	if !DongleIDRe.MatchString(dongleID) || !IsSafeToken(rawFilename) {
		return "", ErrInvalidKey
	}
	outName := rawFilename
	outName = strings.TrimSuffix(outName, ".bz2")
	outName = strings.TrimSuffix(outName, ".zst")
	if !strings.HasSuffix(outName, ".unlog") {
		outName += ".unlog"
	}
	if !IsSafeToken(outName) {
		return "", ErrInvalidKey
	}
	return fmt.Sprintf("devices/%s/boot/derived/%s", dongleID, outName), nil
}

// BootlogDerivedDownloadKey builds the canonical S3 key for downloading a derived .unlog file.
func BootlogDerivedDownloadKey(dongleID, file string) (string, error) {
	if !DongleIDRe.MatchString(dongleID) || !IsSafeToken(file) || !strings.HasSuffix(file, ".unlog") {
		return "", ErrInvalidKey
	}
	return fmt.Sprintf("devices/%s/boot/derived/%s", dongleID, file), nil
}

// CrashlogKey builds the canonical S3 key for a device crashlog.
func CrashlogKey(dongleID, logID, commit, name string) (string, error) {
	if !DongleIDRe.MatchString(dongleID) || !IsSafeToken(logID) || !IsSafeToken(commit) || !IsSafeToken(name) {
		return "", ErrInvalidKey
	}
	return fmt.Sprintf("devices/%s/crash/%s/%s/%s", dongleID, logID, commit, name), nil
}

// ContentTypeForFile returns an explicit MIME type for served segment/log assets.
func ContentTypeForFile(filename string) string {
	switch {
	case strings.HasSuffix(filename, ".ts"):
		return "video/mp2t"
	case strings.HasSuffix(filename, ".mp4"):
		return "video/mp4"
	case strings.HasSuffix(filename, ".json"):
		return "application/json"
	case strings.HasSuffix(filename, ".jpg"), strings.HasSuffix(filename, ".jpeg"):
		return "image/jpeg"
	case strings.HasSuffix(filename, ".unlog"):
		return "text/plain; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}
