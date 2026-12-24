-- Track per-segment GPS metadata so route summaries can be recomputed deterministically
-- regardless of the order segments arrive from devices.

ALTER TABLE segments
    ADD COLUMN IF NOT EXISTS has_gps BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS start_lat DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS start_lng DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS end_lat DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS end_lng DOUBLE PRECISION;
