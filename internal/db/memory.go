package db

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

type memOAuthCode struct {
	userID        uuid.UUID
	codeChallenge string
	expiresAt     time.Time
}

// MemoryStore is an in-memory Store implementation for unit and AuthZ matrix tests.
type MemoryStore struct {
	mu         sync.RWMutex
	users      map[uuid.UUID]*User
	devices    map[string]*Device
	shares     map[string]map[uuid.UUID]DeviceShare
	routes     map[string]*Route
	segments   map[string]map[int]*Segment
	logs       []*DeviceLog
	messages   []*DeviceMessage
	jobs       []*IngestJob
	oauthCodes map[string]memOAuthCode
	nextID     int64
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users:      make(map[uuid.UUID]*User),
		devices:    make(map[string]*Device),
		shares:     make(map[string]map[uuid.UUID]DeviceShare),
		routes:     make(map[string]*Route),
		segments:   make(map[string]map[int]*Segment),
		oauthCodes: make(map[string]memOAuthCode),
		nextID:     1,
	}
}

func (m *MemoryStore) Ping(context.Context) error { return nil }

func (m *MemoryStore) UpsertOAuthUser(_ context.Context, githubID *int64, name string, email *string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Name == name {
			if githubID != nil {
				id := *githubID
				u.GitHubID = &id
			}
			if email != nil {
				e := *email
				u.Email = &e
			}
			u.UpdatedAt = time.Now().UTC()
			cp := *u
			return &cp, nil
		}
	}
	now := time.Now().UTC()
	u := &User{ID: uuid.New(), GitHubID: githubID, Name: name, Email: email, CreatedAt: now, UpdatedAt: now}
	m.users[u.ID] = u
	cp := *u
	return &cp, nil
}

// SeedUser inserts a user directly (for tests).
func (m *MemoryStore) SeedUser(u User) *User {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.ID == uuid.Nil {
		u.ID = uuid.New()
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	u.UpdatedAt = u.CreatedAt
	cp := u
	m.users[u.ID] = &cp
	out := cp
	return &out
}

func (m *MemoryStore) GetUserByID(_ context.Context, id uuid.UUID) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *u
	return &cp, nil
}

func (m *MemoryStore) GetUserByEmail(_ context.Context, email string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.users {
		if u.Email != nil && strings.EqualFold(*u.Email, email) {
			cp := *u
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListUsers(context.Context) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, *u)
	}
	return out, nil
}

func (m *MemoryStore) RevokeUserTokens(_ context.Context, userID uuid.UUID, validAfter time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	t := validAfter.UTC()
	u.TokenValidAfter = &t
	u.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *MemoryStore) RegisterDevice(_ context.Context, dongleID, imei, serial, publicKey string) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.devices[dongleID]; ok {
		d.IMEI = imei
		d.Serial = serial
		cp := *d
		return &cp, nil
	}
	d := &Device{
		DongleID:       dongleID,
		IMEI:           imei,
		Serial:         serial,
		PublicKey:      publicKey,
		UploadsAllowed: true,
		SavedLocations: json.RawMessage(`[]`),
		CreatedAt:      time.Now().UTC(),
	}
	m.devices[dongleID] = d
	cp := *d
	return &cp, nil
}

func (m *MemoryStore) GetDevice(_ context.Context, dongleID string) (*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.devices[dongleID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (m *MemoryStore) hasAccessLocked(userID uuid.UUID, dongleID string) (*Device, bool) {
	d, ok := m.devices[dongleID]
	if !ok {
		return nil, false
	}
	if d.OwnerID != nil && *d.OwnerID == userID {
		return d, true
	}
	if sm, ok := m.shares[dongleID]; ok {
		if _, shared := sm[userID]; shared {
			return d, true
		}
	}
	return d, false
}

func (m *MemoryStore) EnsureUserDeviceAccess(_ context.Context, userID uuid.UUID, dongleID string) (*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.hasAccessLocked(userID, dongleID)
	if !ok {
		return nil, ErrForbidden
	}
	cp := *d
	return &cp, nil
}

func (m *MemoryStore) EnsureUserDeviceOwner(_ context.Context, userID uuid.UUID, dongleID string) (*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.devices[dongleID]
	if !ok {
		return nil, ErrForbidden
	}
	if d.OwnerID != nil && *d.OwnerID == userID {
		cp := *d
		return &cp, nil
	}
	if sm, ok := m.shares[dongleID]; ok {
		if sh, shared := sm[userID]; shared && sh.Role == "owner" {
			cp := *d
			return &cp, nil
		}
	}
	return nil, ErrForbidden
}

func (m *MemoryStore) PairDevice(_ context.Context, dongleID string, userID uuid.UUID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[dongleID]
	if !ok {
		return false, ErrNotFound
	}
	if d.OwnerID != nil {
		return false, ErrConflict
	}
	id := userID
	d.OwnerID = &id
	return true, nil
}

func (m *MemoryStore) UnpairDevice(_ context.Context, dongleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[dongleID]
	if !ok {
		return ErrNotFound
	}
	d.OwnerID = nil
	d.Alias = ""
	delete(m.shares, dongleID)
	return nil
}

func (m *MemoryStore) ListUserDevices(_ context.Context, userID uuid.UUID) ([]Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Device
	for id, d := range m.devices {
		if _, ok := m.hasAccessLocked(userID, id); ok {
			out = append(out, *d)
		}
	}
	return out, nil
}

func (m *MemoryStore) ListAllDevices(context.Context) ([]Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Device, 0, len(m.devices))
	for _, d := range m.devices {
		out = append(out, *d)
	}
	return out, nil
}

func (m *MemoryStore) UpdateDeviceAlias(_ context.Context, dongleID, alias string) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[dongleID]
	if !ok {
		return nil, ErrNotFound
	}
	d.Alias = alias
	cp := *d
	return &cp, nil
}

func (m *MemoryStore) UpdateDeviceFirehose(_ context.Context, dongleID string, enabled bool) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[dongleID]
	if !ok {
		return nil, ErrNotFound
	}
	d.Firehose = enabled
	cp := *d
	return &cp, nil
}

func (m *MemoryStore) AddDeviceStorage(_ context.Context, dongleID string, delta int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.devices[dongleID]; ok {
		d.StorageBytes += delta
		if d.StorageBytes < 0 {
			d.StorageBytes = 0
		}
	}
	return nil
}

func (m *MemoryStore) ResetAllDevicesOffline(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.devices {
		d.IsOnline = false
	}
	return nil
}

func (m *MemoryStore) SetDeviceOnline(_ context.Context, dongleID string, online bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.devices[dongleID]; ok {
		now := time.Now().UTC()
		d.IsOnline = online
		d.LastPingAt = &now
	}
	return nil
}

func (m *MemoryStore) UpdateDeviceLocation(_ context.Context, dongleID string, loc json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[dongleID]
	if !ok {
		return ErrNotFound
	}
	d.LastLocation = append(json.RawMessage(nil), loc...)
	return nil
}

func (m *MemoryStore) UpdateSavedLocations(_ context.Context, dongleID string, saved json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[dongleID]
	if !ok {
		return ErrNotFound
	}
	d.SavedLocations = append(json.RawMessage(nil), saved...)
	return nil
}

func (m *MemoryStore) UpdateDeviceMetadata(_ context.Context, dongleID, deviceType, openpilotVer string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[dongleID]
	if !ok {
		return nil
	}
	if deviceType != "" {
		d.DeviceType = deviceType
	}
	if openpilotVer != "" {
		d.OpenpilotVer = openpilotVer
	}
	return nil
}

func (m *MemoryStore) ResetDeviceData(_ context.Context, dongleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, r := range m.routes {
		if r.DongleID == dongleID {
			delete(m.segments, k)
			delete(m.routes, k)
		}
	}
	if d, ok := m.devices[dongleID]; ok {
		d.StorageBytes = 0
		d.SavedLocations = json.RawMessage(`[]`)
		d.Alias = ""
		d.OwnerID = nil
	}
	return nil
}

func (m *MemoryStore) ListDeviceShares(_ context.Context, dongleID string) ([]DeviceShare, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []DeviceShare
	for _, sh := range m.shares[dongleID] {
		if u, ok := m.users[sh.UserID]; ok && u.Email != nil {
			sh.Email = *u.Email
		}
		out = append(out, sh)
	}
	return out, nil
}

func (m *MemoryStore) AddDeviceShare(_ context.Context, dongleID string, userID uuid.UUID, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shares[dongleID] == nil {
		m.shares[dongleID] = make(map[uuid.UUID]DeviceShare)
	}
	if role != "owner" {
		role = "viewer"
	}
	m.shares[dongleID][userID] = DeviceShare{
		DeviceDongleID: dongleID,
		UserID:         userID,
		Role:           role,
		CreatedAt:      time.Now().UTC(),
	}
	return nil
}

func (m *MemoryStore) RemoveDeviceShare(_ context.Context, dongleID string, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sm := m.shares[dongleID]; sm != nil {
		delete(sm, userID)
	}
	return nil
}

func (m *MemoryStore) EnsureRoute(_ context.Context, dongleID, routeID string) (*Route, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fullname := dongleID + "|" + routeID
	if r, ok := m.routes[fullname]; ok {
		cp := *r
		return &cp, nil
	}
	r := &Route{
		Fullname:   fullname,
		DongleID:   dongleID,
		RouteID:    routeID,
		MaxSegment: -1,
		CreatedAt:  time.Now().UTC(),
	}
	m.routes[fullname] = r
	cp := *r
	return &cp, nil
}

func (m *MemoryStore) GetRoute(_ context.Context, fullname string) (*Route, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.routes[fullname]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *r
	return &cp, nil
}

func (m *MemoryStore) IsRoutePublic(_ context.Context, fullname string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.routes[fullname]
	if !ok {
		return false, nil
	}
	return r.IsPublic, nil
}

func (m *MemoryStore) PatchRoute(_ context.Context, fullname string, patch RoutePatch) (*Route, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.routes[fullname]
	if !ok {
		return nil, ErrNotFound
	}
	if patch.IsPublic != nil {
		r.IsPublic = *patch.IsPublic
	}
	if patch.IsPreserved != nil {
		r.IsPreserved = *patch.IsPreserved
	}
	cp := *r
	return &cp, nil
}

func (m *MemoryStore) DeleteRoute(_ context.Context, fullname string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.routes[fullname]; !ok {
		return ErrNotFound
	}
	delete(m.routes, fullname)
	delete(m.segments, fullname)
	return nil
}

func (m *MemoryStore) ListDeviceRoutes(_ context.Context, dongleID string, preservedOnly bool, limit, offset int) ([]Route, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if offset < 0 {
		offset = 0
	}
	var out []Route
	for _, r := range m.routes {
		if r.DongleID != dongleID {
			continue
		}
		if preservedOnly && !r.IsPreserved {
			continue
		}
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if offset >= len(out) {
		return []Route{}, nil
	}
	out = out[offset:]
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) GetDeviceStats(_ context.Context, dongleID string) (*DeviceStatsSummary, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var s DeviceStatsSummary
	weekAgo := time.Now().UTC().Add(-7 * 24 * time.Hour)
	for _, r := range m.routes {
		if r.DongleID != dongleID {
			continue
		}
		var mins int64
		if r.StartTime != nil && r.EndTime != nil {
			mins = int64(r.EndTime.Sub(*r.StartTime).Minutes())
		}
		s.AllRoutes++
		s.AllMeters += r.DistanceMeters
		s.AllMinutes += mins
		ref := r.CreatedAt
		if r.StartTime != nil {
			ref = *r.StartTime
		}
		if ref.After(weekAgo) {
			s.WeekRoutes++
			s.WeekMeters += r.DistanceMeters
			s.WeekMinutes += mins
		}
	}
	if d, ok := m.devices[dongleID]; ok {
		s.StorageBytes = d.StorageBytes
	}
	return &s, nil
}

func (m *MemoryStore) UpsertSegmentFile(_ context.Context, fullname string, segNum int, field, key string) (*Segment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.segments[fullname] == nil {
		m.segments[fullname] = make(map[int]*Segment)
	}
	seg := m.segments[fullname][segNum]
	if seg == nil {
		seg = &Segment{RouteFullname: fullname, SegmentNum: segNum}
		m.segments[fullname][segNum] = seg
	}
	k := key
	switch field {
	case "qlog_key":
		seg.QLogKey = &k
	case "rlog_key":
		seg.RLogKey = &k
	case "qcam_key":
		seg.QCamKey = &k
	case "fcam_key":
		seg.FCamKey = &k
	case "dcam_key":
		seg.DCamKey = &k
	case "ecam_key":
		seg.ECamKey = &k
	}
	if r, ok := m.routes[fullname]; ok && segNum > r.MaxSegment {
		r.MaxSegment = segNum
	}
	cp := *seg
	return &cp, nil
}

func (m *MemoryStore) UpdateSegmentQCamDuration(_ context.Context, fullname string, segNum int, durationSec float32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sm := m.segments[fullname]; sm != nil {
		if seg := sm[segNum]; seg != nil {
			d := durationSec
			seg.QCamDurationSec = &d
		}
	}
	return nil
}

func (m *MemoryStore) UpdateSegmentIngest(_ context.Context, fullname string, segNum int, upd SegmentIngestUpdate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.segments[fullname] == nil {
		m.segments[fullname] = make(map[int]*Segment)
	}
	seg := m.segments[fullname][segNum]
	if seg == nil {
		seg = &Segment{RouteFullname: fullname, SegmentNum: segNum}
		m.segments[fullname][segNum] = seg
	}
	seg.HasCoords = seg.HasCoords || upd.HasCoords
	seg.HasEvents = seg.HasEvents || upd.HasEvents
	seg.HasSprite = seg.HasSprite || upd.HasSprite
	seg.HasGPS = upd.HasGPS
	seg.StartTime = cloneTimePtr(upd.StartTime)
	seg.EndTime = cloneTimePtr(upd.EndTime)
	seg.StartLat = cloneFloat64Ptr(upd.StartLat)
	seg.StartLng = cloneFloat64Ptr(upd.StartLng)
	seg.EndLat = cloneFloat64Ptr(upd.EndLat)
	seg.EndLng = cloneFloat64Ptr(upd.EndLng)
	seg.DistanceMeters = upd.DistanceMeters
	return nil
}

func (m *MemoryStore) RecomputeRouteSummary(_ context.Context, fullname string, meta *RouteMetadataUpdate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.routes[fullname]
	if !ok {
		return ErrNotFound
	}
	sm := m.segments[fullname]
	segs := make([]Segment, 0, len(sm))
	for _, seg := range sm {
		segs = append(segs, *seg)
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].SegmentNum < segs[j].SegmentNum })
	updated := computeRouteSummary(*rt, segs, meta)
	*rt = updated
	return nil
}

func (m *MemoryStore) ListRouteSegments(_ context.Context, fullname string) ([]Segment, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sm := m.segments[fullname]
	out := make([]Segment, 0, len(sm))
	for _, seg := range sm {
		out = append(out, *seg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SegmentNum < out[j].SegmentNum })
	return out, nil
}

func (m *MemoryStore) CreateDeviceLog(_ context.Context, log *DeviceLog) (*DeviceLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *log
	cp.ID = m.nextID
	m.nextID++
	cp.CreatedAt = time.Now().UTC()
	m.logs = append(m.logs, &cp)
	out := cp
	return &out, nil
}

func (m *MemoryStore) UpdateDeviceLogUnlog(_ context.Context, dongleID, rawKey, unlogKey string, recordedAt *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.logs {
		if l.DongleID == dongleID && l.RawKey == rawKey {
			uk := unlogKey
			l.UnlogKey = &uk
			if recordedAt != nil {
				l.RecordedAt = cloneTimePtr(recordedAt)
			}
		}
	}
	return nil
}

func (m *MemoryStore) ListDeviceLogs(_ context.Context, dongleID, kind string, limit int) ([]DeviceLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []DeviceLog
	for i := len(m.logs) - 1; i >= 0; i-- {
		l := m.logs[i]
		if l.DongleID != dongleID || (kind != "" && l.Kind != kind) {
			continue
		}
		out = append(out, *l)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *MemoryStore) EnqueueDeviceMessage(_ context.Context, dongleID string, payload json.RawMessage) (*DeviceMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	msg := &DeviceMessage{
		ID:        m.nextID,
		DongleID:  dongleID,
		Payload:   append(json.RawMessage(nil), payload...),
		CreatedAt: time.Now().UTC(),
	}
	m.nextID++
	m.messages = append(m.messages, msg)
	cp := *msg
	return &cp, nil
}

func (m *MemoryStore) ListPendingDeviceMessages(_ context.Context, dongleID string) ([]DeviceMessage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]DeviceMessage, 0)
	for _, msg := range m.messages {
		if msg.DongleID == dongleID && msg.DeliveredAt == nil {
			out = append(out, *msg)
		}
	}
	return out, nil
}

func (m *MemoryStore) PopNextDeviceMessage(_ context.Context, dongleID string) (*DeviceMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, msg := range m.messages {
		if msg.DongleID == dongleID && msg.DeliveredAt == nil {
			now := time.Now().UTC()
			msg.DeliveredAt = &now
			cp := *msg
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) EnqueueIngestJob(_ context.Context, kind string, payload json.RawMessage) (*IngestJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := &IngestJob{
		ID:        m.nextID,
		Kind:      kind,
		Payload:   append(json.RawMessage(nil), payload...),
		Status:    "pending",
		RunAfter:  time.Now().UTC(),
		CreatedAt: time.Now().UTC(),
	}
	m.nextID++
	m.jobs = append(m.jobs, j)
	cp := *j
	return &cp, nil
}

func (m *MemoryStore) ClaimNextIngestJob(context.Context) (*IngestJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, j := range m.jobs {
		if j.Status == "pending" && !j.RunAfter.After(now) {
			j.Status = "running"
			j.Attempts++
			cp := *j
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) CompleteIngestJob(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.jobs {
		if j.ID == id {
			j.Status = "done"
			j.LastError = nil
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemoryStore) FailIngestJob(_ context.Context, id int64, errMsg string, retryAfter time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.jobs {
		if j.ID == id {
			if j.Attempts >= 5 {
				j.Status = "failed"
			} else {
				j.Status = "pending"
			}
			e := errMsg
			j.LastError = &e
			j.RunAfter = retryAfter
			return nil
		}
	}
	return ErrNotFound
}

func (m *MemoryStore) GetSystemStats(context.Context) (*SystemStats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var st SystemStats
	st.TotalUsers = int64(len(m.users))
	st.TotalDevices = int64(len(m.devices))
	for _, d := range m.devices {
		if d.IsOnline {
			st.OnlineDevices++
		}
		st.TotalStorage += d.StorageBytes
	}
	st.TotalRoutes = int64(len(m.routes))
	for _, r := range m.routes {
		st.TotalMeters += r.DistanceMeters
	}
	for _, j := range m.jobs {
		if j.Status == "pending" {
			st.PendingJobs++
		}
	}
	return &st, nil
}

func (m *MemoryStore) CreateOAuthCode(_ context.Context, codeHash string, userID uuid.UUID, codeChallenge string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.oauthCodes == nil {
		m.oauthCodes = make(map[string]memOAuthCode)
	}
	now := time.Now().UTC()
	for k, v := range m.oauthCodes {
		if !v.expiresAt.After(now) {
			delete(m.oauthCodes, k)
		}
	}
	m.oauthCodes[codeHash] = memOAuthCode{userID: userID, codeChallenge: codeChallenge, expiresAt: expiresAt}
	return nil
}

func (m *MemoryStore) ConsumeOAuthCode(_ context.Context, codeHash string) (uuid.UUID, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.oauthCodes[codeHash]
	if !ok {
		return uuid.Nil, "", ErrNotFound
	}
	delete(m.oauthCodes, codeHash)
	if !entry.expiresAt.After(time.Now().UTC()) {
		return uuid.Nil, "", ErrNotFound
	}
	return entry.userID, entry.codeChallenge, nil
}
