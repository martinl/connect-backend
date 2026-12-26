package api

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"

	"github.com/martinl/connect-backend/internal/auth"
	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/storage"
)

//go:embed testdata/comma-openapi.json
var commaOpenAPIJSON []byte

func loadOpenAPISpec(t *testing.T) map[string]any {
	t.Helper()
	var spec map[string]any
	dec := json.NewDecoder(bytes.NewReader(commaOpenAPIJSON))
	dec.UseNumber()
	if err := dec.Decode(&spec); err != nil {
		t.Fatalf("comma-openapi.json must be valid JSON: %v", err)
	}
	return spec
}

func jsonPointer(root map[string]any, ptr string) (any, bool) {
	if ptr == "" {
		return root, true
	}
	if !strings.HasPrefix(ptr, "/") {
		return nil, false
	}
	var cur any = root
	for _, rawSeg := range strings.Split(ptr[1:], "/") {
		seg := strings.ReplaceAll(strings.ReplaceAll(rawSeg, "~1", "/"), "~0", "~")
		switch node := cur.(type) {
		case map[string]any:
			var ok bool
			cur, ok = node[seg]
			if !ok {
				return nil, false
			}
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func resolveRef(t *testing.T, spec map[string]any, node map[string]any) map[string]any {
	t.Helper()
	cur := node
	for i := 0; i < 16; i++ {
		refVal, ok := cur["$ref"].(string)
		if !ok {
			return cur
		}
		ptr, ok := strings.CutPrefix(refVal, "#")
		if !ok {
			t.Fatalf("only local JSON pointer $ref supported, got %q", refVal)
		}
		target, ok := jsonPointer(spec, ptr)
		if !ok {
			t.Fatalf("unresolvable $ref: %q", refVal)
		}
		m, ok := target.(map[string]any)
		if !ok {
			t.Fatalf("$ref %q did not resolve to object", refVal)
		}
		cur = m
	}
	return cur
}

func isJSONInteger(n json.Number) bool {
	s := n.String()
	if strings.ContainsAny(s, ".eE") {
		f, err := n.Float64()
		if err != nil {
			return false
		}
		return f == float64(int64(f))
	}
	_, err := n.Int64()
	return err == nil
}

func matchesType(typeName string, val any) bool {
	switch typeName {
	case "null":
		return val == nil
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "integer":
		n, ok := val.(json.Number)
		return ok && isJSONInteger(n)
	case "number":
		_, ok := val.(json.Number)
		return ok
	case "string":
		_, ok := val.(string)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	default:
		return true
	}
}

func valuesEqual(a, b any) bool {
	an, aIsNum := a.(json.Number)
	bn, bIsNum := b.(json.Number)
	if aIsNum && bIsNum {
		af, aerr := an.Float64()
		bf, berr := bn.Float64()
		return aerr == nil && berr == nil && af == bf
	}
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(ab, bb)
}

func validateSchema(t *testing.T, spec, schema map[string]any, value any, path string, errs *[]string) {
	t.Helper()
	schema = resolveRef(t, spec, schema)

	if allOf, ok := schema["allOf"].([]any); ok {
		for _, item := range allOf {
			if sub, ok := item.(map[string]any); ok {
				validateSchema(t, spec, sub, value, path, errs)
			}
		}
	}

	if anyOf, ok := schema["anyOf"].([]any); ok {
		matched := false
		for _, item := range anyOf {
			sub, ok := item.(map[string]any)
			if !ok {
				continue
			}
			var subErrs []string
			validateSchema(t, spec, sub, value, path, &subErrs)
			if len(subErrs) == 0 {
				matched = true
				break
			}
		}
		if !matched {
			*errs = append(*errs, fmt.Sprintf("%s: value %v did not match anyOf schema", path, value))
		}
	}

	if oneOf, ok := schema["oneOf"].([]any); ok {
		matches := 0
		for _, item := range oneOf {
			sub, ok := item.(map[string]any)
			if !ok {
				continue
			}
			var subErrs []string
			validateSchema(t, spec, sub, value, path, &subErrs)
			if len(subErrs) == 0 {
				matches++
			}
		}
		if matches != 1 {
			*errs = append(*errs, fmt.Sprintf("%s: value %v matched %d oneOf branches (expected 1)", path, value, matches))
		}
	}

	if constVal, hasConst := schema["const"]; hasConst {
		if !valuesEqual(constVal, value) {
			*errs = append(*errs, fmt.Sprintf("%s: expected const %v, got %v", path, constVal, value))
		}
	}

	if allowed, ok := schema["enum"].([]any); ok {
		found := false
		for _, candidate := range allowed {
			if valuesEqual(candidate, value) {
				found = true
				break
			}
		}
		if !found {
			*errs = append(*errs, fmt.Sprintf("%s: value %v not in enum %v", path, value, allowed))
		}
	}

	nullable, _ := schema["nullable"].(bool)
	if value == nil && nullable {
		return
	}

	if typeVal, hasType := schema["type"]; hasType {
		ok := false
		switch tv := typeVal.(type) {
		case string:
			ok = matchesType(tv, value)
		case []any:
			for _, elem := range tv {
				if ts, isStr := elem.(string); isStr && matchesType(ts, value) {
					ok = true
					break
				}
			}
		default:
			ok = true
		}
		if !ok {
			*errs = append(*errs, fmt.Sprintf("%s: expected type %v, got %T (%v)", path, typeVal, value, value))
			return
		}
	}

	if obj, ok := value.(map[string]any); ok {
		if reqs, ok := schema["required"].([]any); ok {
			for _, r := range reqs {
				reqName, _ := r.(string)
				if _, exists := obj[reqName]; !exists {
					*errs = append(*errs, fmt.Sprintf("%s: missing required property %q", path, reqName))
				}
			}
		}
		if props, ok := schema["properties"].(map[string]any); ok {
			for k, rawProp := range props {
				propSchema, ok := rawProp.(map[string]any)
				if !ok {
					continue
				}
				if propVal, exists := obj[k]; exists {
					validateSchema(t, spec, propSchema, propVal, path+"."+k, errs)
				}
			}
		}
	}

	if arr, ok := value.([]any); ok {
		if itemSchema, ok := schema["items"].(map[string]any); ok {
			for idx, item := range arr {
				validateSchema(t, spec, itemSchema, item, fmt.Sprintf("%s[%d]", path, idx), errs)
			}
		}
	}
}

func checkMatchesOpenAPI(t *testing.T, spec map[string]any, method, openAPIPath string, status int, body any) []string {
	t.Helper()
	paths := spec["paths"].(map[string]any)
	pathObj, ok := paths[openAPIPath].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI spec missing path %s", openAPIPath)
	}
	op, ok := pathObj[method].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI spec missing %s %s", method, openAPIPath)
	}
	responses := op["responses"].(map[string]any)
	statusKey := strconv.Itoa(status)
	rawResp, ok := responses[statusKey]
	if !ok {
		rawResp, ok = responses["default"]
		if !ok {
			t.Fatalf("OpenAPI spec missing status %s for %s %s", statusKey, method, openAPIPath)
		}
	}
	respObj := resolveRef(t, spec, rawResp.(map[string]any))
	schemaVal, ok := jsonPointer(respObj, "/content/application~1json/schema")
	if !ok {
		return nil
	}
	var errs []string
	validateSchema(t, spec, schemaVal.(map[string]any), body, "$", &errs)
	return errs
}

func TestOpenAPIFixtureCoversImplementedCommaEndpoints(t *testing.T) {
	spec := loadOpenAPISpec(t)
	if spec["openapi"] != "3.1.0" {
		t.Fatalf("expected OpenAPI 3.1.0, got %v", spec["openapi"])
	}
	paths := spec["paths"].(map[string]any)

	implemented := [][2]string{
		{"get", "/v1/me"},
		{"get", "/v1/me/devices"},
		{"get", "/v1.1/devices/{dongleId}"},
		{"patch", "/v1/devices/{dongleId}"},
		{"get", "/v1/devices/{dongleId}/location"},
		{"post", "/v1/devices/{dongleId}/unpair"},
		{"get", "/v1/devices/{dongleId}/users"},
		{"post", "/v1/devices/{dongleId}/add_user"},
		{"post", "/v1/devices/{dongleId}/del_user"},
		{"get", "/v1.1/devices/{dongleId}/stats"},
		{"get", "/v1/devices/{dongleId}/routes"},
		{"get", "/v1/devices/{dongleId}/routes/preserved"},
		{"get", "/v1/devices/{dongleId}/routes_segments"},
		{"get", "/v1/devices/{dongleId}/athena_offline_queue"},
		{"get", "/v1.4/{dongleId}/upload_url"},
		{"post", "/v1/{dongleId}/upload_urls"},
		{"post", "/v2/pilotauth"},
		{"post", "/v2/pilotpair"},
		{"get", "/v1/route/{routeName}"},
		{"patch", "/v1/route/{routeName}"},
		{"post", "/v1/route/{routeName}/preserve"},
		{"delete", "/v1/route/{routeName}/preserve"},
		{"get", "/v1/route/{routeName}/segments"},
		{"get", "/v1/route/{routeName}/files"},
		{"get", "/v1/route/{routeName}/qcamera.m3u8"},
		{"get", "/v1/route/{routeName}/share_signature"},
		{"post", "/v1/navigation/{dongleId}/set_destination"},
		{"get", "/v1/navigation/{dongleId}/next"},
		{"delete", "/v1/navigation/{dongleId}/next"},
		{"get", "/v1/navigation/{dongleId}/locations"},
		{"put", "/v1/navigation/{dongleId}/locations"},
		{"delete", "/v1/navigation/{dongleId}/locations"},
	}

	for _, ep := range implemented {
		po, ok := paths[ep[1]].(map[string]any)
		if !ok {
			t.Fatalf("missing path %s in comma-openapi.json", ep[1])
		}
		if _, ok := po[ep[0]].(map[string]any); !ok {
			t.Fatalf("missing %s %s in comma-openapi.json", ep[0], ep[1])
		}
	}
}

func TestCommaOpenAPIResponseContracts(t *testing.T) {
	spec := loadOpenAPISpec(t)
	env := setupTestEnv(t)
	ctx := context.Background()

	// Enrich route and segment with realistic GPS/metadata for full field coverage.
	t0 := time.Date(2024, 2, 5, 16, 22, 28, 0, time.UTC)
	t1 := t0.Add(60 * time.Second)
	lat0, lng0 := 59.437, 24.7536
	lat1, lng1 := 59.440, 24.7600
	routeFull := env.dongle + "|" + env.privRouteID
	if err := env.store.UpdateSegmentIngest(ctx, routeFull, 0, db.SegmentIngestUpdate{
		HasCoords: true, HasEvents: true, HasSprite: true, HasGPS: true,
		StartTime: &t0, EndTime: &t1, StartLat: &lat0, StartLng: &lng0, EndLat: &lat1, EndLng: &lng1, DistanceMeters: 8851.39,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.RecomputeRouteSummary(ctx, routeFull, &db.RouteMetadataUpdate{
		CarFingerprint: "TOYOTA_COROLLA_TSS2",
		GitBranch:      "release3",
		GitCommit:      "abc1234",
		GitRemote:      "https://github.com/commaai/openpilot.git",
		Version:        "0.9.8",
	}); err != nil {
		t.Fatal(err)
	}
	qlogKey, _, _ := storage.RawSegmentKey(env.dongle, env.privRouteID, "0", "qlog.zst")
	_, _ = env.store.UpsertSegmentFile(ctx, routeFull, 0, "qlog_key", qlogKey)
	_ = env.store.UpdateSegmentQCamDuration(ctx, routeFull, 0, 60.0)
	isPres := true
	_, _ = env.store.PatchRoute(ctx, routeFull, db.RoutePatch{IsPreserved: &isPres})

	// Build signed register_token for /v2/pilotauth.
	_, pubPEM, _, _ := cachedTestKeys(t)
	regTok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, auth.RegisterClaims{
		Register: true,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}).SignedString(env.deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	pilotAuthQuery := url.Values{
		"imei":           {"123456789012345"},
		"imei2":          {"123456789012346"},
		"serial":         {"ser-oa"},
		"public_key":     {pubPEM},
		"register_token": {regTok},
	}.Encode()

	type check struct {
		method      string
		uri         string
		openAPIPath string
		body        string
	}

	checks := []check{
		{"GET", "/v1/me", "/v1/me", ""},
		{"GET", "/v1/me/devices", "/v1/me/devices", ""},
		{"GET", "/v1.1/devices/" + env.dongle, "/v1.1/devices/{dongleId}", ""},
		{"GET", "/v1.1/devices/" + env.dongle + "/stats", "/v1.1/devices/{dongleId}/stats", ""},
		// Unavailable location branch.
		{"GET", "/v1/devices/" + env.dongle + "/location", "/v1/devices/{dongleId}/location", ""},
		{"POST", "/v1/devices/" + env.dongle + "/add_user", "/v1/devices/{dongleId}/add_user", `{"email":"guest@example.com"}`},
		{"GET", "/v1/devices/" + env.dongle + "/users", "/v1/devices/{dongleId}/users", ""},
		{"POST", "/v1/devices/" + env.dongle + "/del_user", "/v1/devices/{dongleId}/del_user", `{"email":"guest@example.com"}`},
		{"GET", "/v1/devices/" + env.dongle + "/routes", "/v1/devices/{dongleId}/routes", ""},
		{"GET", "/v1/devices/" + env.dongle + "/routes_segments", "/v1/devices/{dongleId}/routes_segments", ""},
		{"GET", "/v1/devices/" + env.dongle + "/routes/preserved", "/v1/devices/{dongleId}/routes/preserved", ""},
		{"GET", "/v1/devices/" + env.dongle + "/athena_offline_queue", "/v1/devices/{dongleId}/athena_offline_queue", ""},
		{"GET", "/v1/route/" + routeFull, "/v1/route/{routeName}", ""},
		{"PATCH", "/v1/route/" + routeFull, "/v1/route/{routeName}", `{"is_public":true}`},
		{"POST", "/v1/route/" + routeFull + "/preserve", "/v1/route/{routeName}/preserve", ""},
		{"DELETE", "/v1/route/" + routeFull + "/preserve", "/v1/route/{routeName}/preserve", ""},
		{"GET", "/v1/route/" + routeFull + "/segments", "/v1/route/{routeName}/segments", ""},
		{"GET", "/v1/route/" + routeFull + "/files", "/v1/route/{routeName}/files", ""},
		{"GET", "/v1/route/" + routeFull + "/share_signature", "/v1/route/{routeName}/share_signature", ""},
		{"GET", "/v1.4/" + env.dongle + "/upload_url/?path=2024-02-05--16-22-28--0/qlog.zst", "/v1.4/{dongleId}/upload_url", ""},
		{"POST", "/v1/" + env.dongle + "/upload_urls/", "/v1/{dongleId}/upload_urls", `{"paths":["2024-02-05--16-22-28--0/qlog.zst"],"expiry_days":1}`},
		{"PATCH", "/v1/devices/" + env.dongle, "/v1/devices/{dongleId}", `{"alias":"Updated C3X"}`},
		{"POST", "/v1/navigation/" + env.dongle + "/set_destination", "/v1/navigation/{dongleId}/set_destination", `{"latitude":59.437,"longitude":24.7536,"place_name":"Tallinn","place_details":"Estonia"}`},
		{"GET", "/v1/navigation/" + env.dongle + "/next", "/v1/navigation/{dongleId}/next", ""},
		// Empty next branch returns "null".
		{"GET", "/v1/navigation/" + env.dongle + "/next", "/v1/navigation/{dongleId}/next", ""},
		{"PUT", "/v1/navigation/" + env.dongle + "/locations", "/v1/navigation/{dongleId}/locations", `{"place_name":"Home","place_details":"123 Main St","latitude":59.437,"longitude":24.7536,"save_type":"favorite","label":"Home"}`},
		{"GET", "/v1/navigation/" + env.dongle + "/locations", "/v1/navigation/{dongleId}/locations", ""},
		{"DELETE", "/v1/navigation/" + env.dongle + "/locations", "/v1/navigation/{dongleId}/locations", `{"id":1}`},
		{"DELETE", "/v1/navigation/" + env.dongle + "/next", "/v1/navigation/{dongleId}/next", ""},
		{"POST", "/v2/pilotauth?" + pilotAuthQuery, "/v2/pilotauth", ""},
	}

	var violations []string
	for _, tc := range checks {
		var r io.Reader
		if tc.body != "" {
			r = strings.NewReader(tc.body)
		}
		req := httptest.NewRequest(tc.method, tc.uri, r)
		req.Header.Set("Authorization", "JWT "+env.ownerToken)
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("non-200 on %s %s: got %d (%s)", tc.method, tc.uri, rec.Code, rec.Body.String())
		}

		var payload any
		dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
		dec.UseNumber()
		if err := dec.Decode(&payload); err != nil {
			t.Fatalf("invalid JSON from %s %s: %v (body=%s)", tc.method, tc.uri, err, rec.Body.String())
		}

		errs := checkMatchesOpenAPI(t, spec, strings.ToLower(tc.method), tc.openAPIPath, rec.Code, payload)
		if len(errs) > 0 {
			violations = append(violations, fmt.Sprintf("%s %s:\n  - %s", tc.method, tc.openAPIPath, strings.Join(errs, "\n  - ")))
		}
	}

	// Verify populated DeviceLocation branch before unpair removes ownership.
	if err := env.store.UpdateDeviceLocation(ctx, env.dongle, []byte(`{"lat":59.437,"lng":24.7536,"time":1707150148000,"accuracy":3.5,"speed":0.0,"bearing":90.0}`)); err != nil {
		t.Fatal(err)
	}
	locRec := env.do("GET", "/v1/devices/"+env.dongle+"/location", env.ownerToken, "")
	if locRec.Code != http.StatusOK {
		t.Fatalf("populated location status: %d", locRec.Code)
	}
	var locPayload any
	dec := json.NewDecoder(bytes.NewReader(locRec.Body.Bytes()))
	dec.UseNumber()
	if err := dec.Decode(&locPayload); err != nil {
		t.Fatal(err)
	}
	if errs := checkMatchesOpenAPI(t, spec, "get", "/v1/devices/{dongleId}/location", locRec.Code, locPayload); len(errs) > 0 {
		violations = append(violations, fmt.Sprintf("GET /v1/devices/{dongleId}/location (populated):\n  - %s", strings.Join(errs, "\n  - ")))
	}

	// Verify HLS playlist endpoint.
	m3u8Rec := env.do("GET", "/v1/route/"+routeFull+"/qcamera.m3u8", env.ownerToken, "")
	if m3u8Rec.Code != http.StatusOK || !strings.HasPrefix(m3u8Rec.Body.String(), "#EXTM3U") {
		t.Fatalf("unexpected qcamera.m3u8 response: status=%d body=%q", m3u8Rec.Code, m3u8Rec.Body.String())
	}

	// Unpair MUST run last so owner access holds for all preceding endpoints.
	unpairRec := env.do("POST", "/v1/devices/"+env.dongle+"/unpair", env.ownerToken, "")
	if unpairRec.Code != http.StatusOK {
		t.Fatalf("non-200 on POST unpair: got %d (%s)", unpairRec.Code, unpairRec.Body.String())
	}
	var unpairPayload any
	udec := json.NewDecoder(bytes.NewReader(unpairRec.Body.Bytes()))
	udec.UseNumber()
	if err := udec.Decode(&unpairPayload); err != nil {
		t.Fatal(err)
	}
	if errs := checkMatchesOpenAPI(t, spec, "post", "/v1/devices/{dongleId}/unpair", unpairRec.Code, unpairPayload); len(errs) > 0 {
		violations = append(violations, fmt.Sprintf("POST /v1/devices/{dongleId}/unpair:\n  - %s", strings.Join(errs, "\n  - ")))
	}

	if len(violations) > 0 {
		t.Fatalf("OpenAPI contract violations:\n%s", strings.Join(violations, "\n"))
	}
}

var openAPIParamRe = regexp.MustCompile(`\{[^}]+\}`)

func normalizeRoutePattern(p string) string {
	return openAPIParamRe.ReplaceAllString(p, "{*}")
}

func TestOpenAPISpecRouterParity(t *testing.T) {
	env := setupTestEnv(t)

	// 1. Verify GET /openapi.json and GET /docs endpoints work.
	specRec := env.do(http.MethodGet, "/openapi.json", "", "")
	if specRec.Code != http.StatusOK {
		t.Fatalf("GET /openapi.json = %d, want 200", specRec.Code)
	}
	var spec struct {
		OpenAPI string                            `json:"openapi"`
		Paths   map[string]map[string]interface{} `json:"paths"`
	}
	if err := json.Unmarshal(specRec.Body.Bytes(), &spec); err != nil {
		t.Fatalf("invalid /openapi.json: %v", err)
	}
	if !strings.HasPrefix(spec.OpenAPI, "3.1") {
		t.Fatalf("expected OpenAPI 3.1.x, got %q", spec.OpenAPI)
	}

	docsRec := env.do(http.MethodGet, "/", "", "")
	if docsRec.Code != http.StatusOK || !strings.Contains(docsRec.Body.String(), "/openapi.json") {
		t.Fatalf("GET / = %d body=%q", docsRec.Code, docsRec.Body.String())
	}

	// 2. Build set of (METHOD, normalizedPath) from openapi.json.
	specRoutes := make(map[string]string)
	httpMethods := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true}
	for path, ops := range spec.Paths {
		for method := range ops {
			m := strings.ToLower(method)
			if !httpMethods[m] {
				continue
			}
			key := strings.ToUpper(m) + " " + normalizeRoutePattern(path)
			specRoutes[key] = strings.ToUpper(m) + " " + path
		}
	}

	// 3. Walk chi.Router and ensure 1:1 parity with openapi.json.
	routerRoutes := make(map[string]string)
	err := chi.Walk(env.srv.Router(), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if strings.HasPrefix(route, "/maps/") {
			return nil
		}
		key := strings.ToUpper(method) + " " + normalizeRoutePattern(route)
		routerRoutes[key] = strings.ToUpper(method) + " " + route
		return nil
	})
	if err != nil {
		t.Fatalf("chi.Walk: %v", err)
	}

	for key, orig := range routerRoutes {
		if _, ok := specRoutes[key]; !ok {
			t.Errorf("router endpoint missing from openapi.json: %s", orig)
		}
	}
	for key, orig := range specRoutes {
		if _, ok := routerRoutes[key]; !ok {
			t.Errorf("openapi.json endpoint not registered on router: %s", orig)
		}
	}
}
