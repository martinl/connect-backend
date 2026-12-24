package db

import "time"

// computeRouteSummary aggregates ordered segment metadata into a Route summary.
// segs must be sorted by SegmentNum ascending.
func computeRouteSummary(rt Route, segs []Segment, meta *RouteMetadataUpdate) Route {
	for _, seg := range segs {
		if seg.SegmentNum > rt.MaxSegment {
			rt.MaxSegment = seg.SegmentNum
		}
	}

	if len(segs) > 0 {
		var totalMeters float64
		for _, seg := range segs {
			totalMeters += seg.DistanceMeters
		}
		rt.DistanceMeters = totalMeters

		var firstGPS, lastGPS *Segment
		for i := range segs {
			if segs[i].HasGPS {
				if firstGPS == nil {
					firstGPS = &segs[i]
				}
				lastGPS = &segs[i]
			}
		}

		if firstGPS != nil {
			if firstGPS.StartTime != nil {
				t := firstGPS.StartTime.Add(-time.Duration(firstGPS.SegmentNum) * time.Minute)
				rt.StartTime = &t
			}
			rt.StartLat = cloneFloat64Ptr(firstGPS.StartLat)
			rt.StartLng = cloneFloat64Ptr(firstGPS.StartLng)
		} else {
			for i := range segs {
				if segs[i].StartTime != nil {
					t := segs[i].StartTime.Add(-time.Duration(segs[i].SegmentNum) * time.Minute)
					rt.StartTime = &t
					break
				}
			}
		}

		if lastGPS != nil {
			if lastGPS.EndTime != nil {
				t := *lastGPS.EndTime
				rt.EndTime = &t
			}
			if lastGPS.EndLat != nil && lastGPS.EndLng != nil {
				rt.EndLat = cloneFloat64Ptr(lastGPS.EndLat)
				rt.EndLng = cloneFloat64Ptr(lastGPS.EndLng)
			}
		} else {
			for i := len(segs) - 1; i >= 0; i-- {
				if segs[i].EndTime != nil {
					t := *segs[i].EndTime
					rt.EndTime = &t
					break
				}
			}
		}
	}

	if meta != nil {
		if meta.CarFingerprint != "" {
			rt.CarFingerprint = meta.CarFingerprint
		}
		if meta.GitBranch != "" {
			rt.GitBranch = meta.GitBranch
		}
		if meta.GitCommit != "" {
			rt.GitCommit = meta.GitCommit
		}
		if meta.GitRemote != "" {
			rt.GitRemote = meta.GitRemote
		}
		if meta.Version != "" {
			rt.Version = meta.Version
		}
	}

	return rt
}

func cloneFloat64Ptr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
