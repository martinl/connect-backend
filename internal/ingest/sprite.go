package ingest

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"

	xdraw "golang.org/x/image/draw"
)

const (
	spriteTileWidth   = 128
	spriteTileHeight  = 80
	spriteJPEGQuality = 80
	maxSpriteTiles    = 60
)

// BuildSpriteJPEG decodes up to maxSpriteTiles thumbnail JPEGs, resizes each to
// 128x80, stitches them horizontally into a single sprite strip, and encodes the
// result as JPEG. Empty or corrupt thumbnails are skipped gracefully.
// Returns (nil, nil) if no valid thumbnails were decoded.
func BuildSpriteJPEG(thumbnails [][]byte) ([]byte, error) {
	if len(thumbnails) == 0 {
		return nil, nil
	}
	limit := len(thumbnails)
	if limit > maxSpriteTiles {
		limit = maxSpriteTiles
	}

	decoded := make([]image.Image, 0, limit)
	for _, raw := range thumbnails[:limit] {
		if len(raw) == 0 {
			continue
		}
		img, err := jpeg.Decode(bytes.NewReader(raw))
		if err != nil {
			continue
		}
		decoded = append(decoded, img)
	}
	if len(decoded) == 0 {
		return nil, nil
	}

	dst := image.NewRGBA(image.Rect(0, 0, spriteTileWidth*len(decoded), spriteTileHeight))
	for i, src := range decoded {
		slot := image.Rect(i*spriteTileWidth, 0, (i+1)*spriteTileWidth, spriteTileHeight)
		xdraw.CatmullRom.Scale(dst, slot, src, src.Bounds(), xdraw.Over, nil)
	}

	var out bytes.Buffer
	if err := jpeg.Encode(&out, dst, &jpeg.Options{Quality: spriteJPEGQuality}); err != nil {
		return nil, fmt.Errorf("encode sprite jpeg: %w", err)
	}
	return out.Bytes(), nil
}
