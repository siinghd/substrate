// Spec-drift guard: docs/openapi.yaml must describe exactly the routes that are
// registered, and must be a valid document. It runs with the ordinary tests: it
// used to sit behind a build tag that CI did not set, and drifted unnoticed.
package api

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

type routeID struct{ method, path string }

func (r routeID) String() string { return r.method + " " + r.path }

var routePattern = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE) (/\S*)$`)

// registeredRoutes finds the route patterns in a package's sources. ServeMux
// cannot list what it holds, so this reads the string literals that are passed
// as the first argument of a call, whatever helper does the registering.
func registeredRoutes(t *testing.T, dir string) []routeID {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var out []routeID
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			pattern, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			if m := routePattern.FindStringSubmatch(pattern); m != nil {
				out = append(out, routeID{m[1], strings.ReplaceAll(m[2], "...}", "}")})
			}
			return true
		})
	}
	return out
}

const specPath = "../../docs/openapi.yaml"

var parseSpec = sync.OnceValues(func() (map[string]any, error) {
	raw, err := os.ReadFile(filepath.FromSlash(specPath))
	if err != nil {
		return nil, err
	}
	var spec map[string]any
	return spec, yaml.Unmarshal(raw, &spec) // also refuses duplicate keys
})

func loadSpec(t *testing.T) map[string]any {
	t.Helper()
	spec, err := parseSpec()
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

var httpMethods = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true}

// specOperations returns every operation. Those with x-substrate-server: cell
// are served by the control plane rather than by a node.
func specOperations(t *testing.T, spec map[string]any) map[routeID]map[string]any {
	t.Helper()
	ops := map[routeID]map[string]any{}
	for path, item := range obj(spec["paths"]) {
		for method, op := range obj(item) {
			if httpMethods[method] {
				ops[routeID{strings.ToUpper(method), path}] = obj(op)
			}
		}
	}
	if len(ops) == 0 {
		t.Fatal("the document has no operations")
	}
	return ops
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func list(v any) []any         { l, _ := v.([]any); return l }

// diffRoutes compares registered routes with documented ones, both ways.
func diffRoutes(registered []routeID, documented map[routeID]bool) []string {
	var out []string
	have := map[routeID]bool{}
	for _, r := range registered {
		have[r] = true
		if !documented[r] {
			out = append(out, "registered but not documented: "+r.String())
		}
	}
	for r := range documented {
		if !have[r] {
			out = append(out, "documented but not registered: "+r.String())
		}
	}
	sort.Strings(out)
	return out
}

func TestOpenAPIMatchesRegisteredRoutes(t *testing.T) {
	node, cell := map[routeID]bool{}, map[routeID]bool{}
	for r, op := range specOperations(t, loadSpec(t)) {
		if op["x-substrate-server"] == "cell" {
			cell[r] = true
		} else {
			node[r] = true
		}
	}
	nodeRoutes := registeredRoutes(t, ".")
	// These are registered from a table, which a scan for literals cannot see.
	for _, rt := range (&Server{}).tenantRoutes() {
		method, path, _ := strings.Cut(rt.pattern, " ")
		nodeRoutes = append(nodeRoutes, routeID{method, strings.ReplaceAll(path, "...}", "}")})
	}
	for _, d := range diffRoutes(nodeRoutes, node) {
		t.Error("node: " + d)
	}
	// The cell also proxies node routes; only its own need a separate entry.
	onNode := map[routeID]bool{}
	for _, r := range nodeRoutes {
		onNode[r] = true
	}
	var own []routeID
	for _, r := range registeredRoutes(t, "../../cmd/cell") {
		if !onNode[r] {
			own = append(own, r)
		}
	}
	for _, d := range diffRoutes(own, cell) {
		t.Error("cell: " + d)
	}
}

// TestDriftIsDetectedInBothDirections: the previous comparison checked the
// document against itself, so a stale entry could never fail.
func TestDriftIsDetectedInBothDirections(t *testing.T) {
	get, post := routeID{"GET", "/v1/a"}, routeID{"POST", "/v1/a"}
	if d := diffRoutes([]routeID{get}, map[routeID]bool{get: true}); len(d) != 0 {
		t.Errorf("equal sets differ: %v", d)
	}
	if d := diffRoutes([]routeID{get, post}, map[routeID]bool{get: true}); len(d) != 1 || !strings.Contains(d[0], "not documented: POST") {
		t.Errorf("undocumented method: %v", d)
	}
	if d := diffRoutes([]routeID{get}, map[routeID]bool{get: true, post: true}); len(d) != 1 || !strings.Contains(d[0], "not registered: POST") {
		t.Errorf("stale method: %v", d)
	}
}

// TestDocumentedRoutesAnswer asks the real router, because a pattern can appear
// in the source without being reachable.
func TestDocumentedRoutesAnswer(t *testing.T) {
	e, _ := adminEnv(t)
	variable := regexp.MustCompile(`\{\w+\}`)
	for r, op := range specOperations(t, loadSpec(t)) {
		if op["x-substrate-server"] == "cell" {
			continue
		}
		rec := e.callDoc(r.method, variable.ReplaceAllString(r.path, "x"), "", "", "")
		_, public := op["security"]
		if !public && rec.Code != 401 {
			t.Errorf("%s: %d without credentials, want 401", r, rec.Code)
		}
		if public && rec.Code != 200 {
			t.Errorf("%s: %d, want 200", r, rec.Code)
		}
	}
}

// TestOpenAPIIsValid checks what generators and validators reject: references
// that lead nowhere, misplaced sections, and parameters that do not match
// their path.
func TestOpenAPIIsValid(t *testing.T) {
	spec := loadSpec(t)
	if v, _ := spec["openapi"].(string); !strings.HasPrefix(v, "3.1.") {
		t.Errorf("openapi: %v", spec["openapi"])
	}
	onlyKeys(t, "document", spec, "openapi", "info", "servers", "security", "tags", "paths", "components")
	onlyKeys(t, "components", obj(spec["components"]), "securitySchemes", "schemas", "parameters", "responses", "headers")
	checkRefs(t, spec, spec, "#")

	tags := map[any]bool{}
	for _, tag := range list(spec["tags"]) {
		tags[obj(tag)["name"]] = true
	}
	schemes := obj(obj(spec["components"])["securitySchemes"])
	seen := map[any]routeID{}
	for r, op := range specOperations(t, spec) {
		id := op["operationId"]
		if other, dup := seen[id]; id == nil || dup {
			t.Errorf("%s: operationId %v missing or also used by %s", r, id, other)
		}
		seen[id] = r
		if op["summary"] == nil {
			t.Errorf("%s: no summary", r)
		}
		if len(list(op["tags"])) != 1 || !tags[list(op["tags"])[0]] {
			t.Errorf("%s: tags %v", r, op["tags"])
		}
		for _, req := range list(op["security"]) {
			for name := range obj(req) {
				if schemes[name] == nil {
					t.Errorf("%s: unknown security scheme %s", r, name)
				}
			}
		}
		checkParameters(t, spec, r, op)
		checkResponses(t, spec, r, op)
	}
}

func onlyKeys(t *testing.T, where string, m map[string]any, allowed ...string) {
	t.Helper()
	for k := range m {
		ok := false
		for _, a := range allowed {
			ok = ok || a == k
		}
		if !ok {
			t.Errorf("%s: %q does not belong here", where, k)
		}
	}
}

func resolve(spec map[string]any, v any) map[string]any {
	m := obj(v)
	ref, ok := m["$ref"].(string)
	if !ok {
		return m
	}
	var at any = spec
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		at = obj(at)[part]
	}
	return obj(at)
}

func checkRefs(t *testing.T, spec map[string]any, v any, where string) {
	t.Helper()
	switch v := v.(type) {
	case map[string]any:
		if _, ok := v["$ref"]; ok && resolve(spec, v) == nil {
			t.Errorf("%s: %v leads nowhere", where, v["$ref"])
		}
		for k, child := range v {
			checkRefs(t, spec, child, where+"/"+k)
		}
		// A required property that is not defined is always a typo.
		if props := obj(v["properties"]); props != nil {
			for _, name := range list(v["required"]) {
				if props[fmt.Sprint(name)] == nil {
					t.Errorf("%s: required property %v is not defined", where, name)
				}
			}
		}
	case []any:
		for i, child := range v {
			checkRefs(t, spec, child, fmt.Sprintf("%s/%d", where, i))
		}
	}
}

func checkParameters(t *testing.T, spec map[string]any, r routeID, op map[string]any) {
	t.Helper()
	inPath := map[string]bool{}
	seen := map[string]bool{}
	for _, raw := range append(list(obj(obj(spec["paths"])[r.path])["parameters"]), list(op["parameters"])...) {
		p := resolve(spec, raw)
		name, in := fmt.Sprint(p["name"]), fmt.Sprint(p["in"])
		if p["schema"] == nil || seen[in+name] {
			t.Errorf("%s: parameter %s has no schema or is repeated", r, name)
		}
		seen[in+name] = true
		if in == "path" {
			inPath[name] = true
			if p["required"] != true {
				t.Errorf("%s: path parameter %s must be required", r, name)
			}
		}
	}
	for _, m := range regexp.MustCompile(`\{(\w+)\}`).FindAllStringSubmatch(r.path, -1) {
		if !inPath[m[1]] {
			t.Errorf("%s: path parameter %s is not declared", r, m[1])
		}
		delete(inPath, m[1])
	}
	for name := range inPath {
		t.Errorf("%s: declares %s, which is not in the path", r, name)
	}
}

func checkResponses(t *testing.T, spec map[string]any, r routeID, op map[string]any) {
	t.Helper()
	success := false
	responses := obj(op["responses"])
	for code, raw := range responses {
		n, err := strconv.Atoi(code)
		if err != nil {
			t.Errorf("%s: response %q is not a status", r, code)
		}
		success = success || (n >= 200 && n < 300)
		if resp := resolve(spec, raw); resp["description"] == nil {
			t.Errorf("%s: response %s has no description", r, code)
		}
	}
	if !success {
		t.Errorf("%s: no success response", r)
	}
	if _, public := op["security"]; !public {
		for _, code := range []string{"401", "429"} {
			if responses[code] == nil {
				t.Errorf("%s: does not document %s", r, code)
			}
		}
	}
}

// TestOverloadAnswersAreDocumented: a client has to tell these from other
// answers with the same status.
func TestOverloadAnswersAreDocumented(t *testing.T) {
	spec := loadSpec(t)
	ops := specOperations(t, spec)
	const files, stream = "/v1/sandboxes/{id}/fs/{path}", "/v1/execs/{id}/stream"
	for _, tc := range []struct {
		op           routeID
		status, code string
	}{
		{routeID{"GET", files}, "503", "busy"},
		{routeID{"PUT", files}, "503", "busy"},
		{routeID{"GET", files}, "504", "agent_timeout"},
		{routeID{"PUT", files}, "504", "agent_timeout"},
		{routeID{"GET", stream}, "429", "too_many_streams"},
	} {
		resp := resolve(spec, obj(ops[tc.op]["responses"])[tc.status])
		if text, _ := resp["description"].(string); !strings.Contains(text, tc.code) {
			t.Errorf("%s: %s does not mention %s", tc.op, tc.status, tc.code)
		}
	}
	admin := list(obj(obj(obj(spec["components"])["schemas"])["AdminNode"])["allOf"])
	if props := obj(obj(admin[len(admin)-1])["properties"]); props["unclaimed_sandboxes"] == nil {
		t.Error("AdminNode: unclaimed_sandboxes is not documented")
	}
}

// checkDocumented compares a real response with what the document says about
// that status: undocumented fields, missing required ones and wrong types.
func checkDocumented(t *testing.T, method, target string, rec *httptest.ResponseRecorder) {
	t.Helper()
	path, _, _ := strings.Cut(target, "?")
	spec := loadSpec(t)
	for r, op := range specOperations(t, spec) {
		shape := regexp.MustCompile(`^` + regexp.MustCompile(`\{\w+\}`).ReplaceAllString(r.path, `[^/]+`) + `$`)
		if r.method != method || !shape.MatchString(path) {
			continue
		}
		resp := resolve(spec, obj(op["responses"])[strconv.Itoa(rec.Code)])
		if resp == nil {
			t.Errorf("%s: status %d is not documented", r, rec.Code)
			return
		}
		if rec.Body.Len() == 0 {
			return
		}
		var body any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Errorf("%s: %v", r, err)
			return
		}
		schema := obj(obj(resp["content"])["application/json"])["schema"]
		if schema == nil {
			t.Errorf("%s: the body of status %d is not documented", r, rec.Code)
			return
		}
		checkValue(t, spec, r.String(), schema, body)
		return
	}
}

func checkValue(t *testing.T, spec map[string]any, where string, rawSchema, v any) {
	t.Helper()
	schema := resolve(spec, rawSchema)
	types := list(schema["type"])
	if types == nil {
		types = []any{schema["type"]}
	}
	got := "null"
	switch v := v.(type) {
	case map[string]any:
		got = "object"
		props := obj(schema["properties"])
		for name, child := range v {
			if props[name] != nil {
				checkValue(t, spec, where+"."+name, props[name], child)
			} else if props != nil {
				t.Errorf("%s: field %s is not documented", where, name)
			}
		}
		for _, name := range list(schema["required"]) {
			if _, ok := v[fmt.Sprint(name)]; !ok {
				t.Errorf("%s: required field %v is missing", where, name)
			}
		}
	case []any:
		got = "array"
		for _, child := range v {
			checkValue(t, spec, where+"[]", schema["items"], child)
		}
	case string:
		got = "string"
	case bool:
		got = "boolean"
	case float64:
		got = "number"
		if v == math.Trunc(v) {
			got = "integer"
		}
	}
	for _, want := range types {
		if want == nil || want == got || (want == "number" && got == "integer") {
			return
		}
	}
	t.Errorf("%s: is %s, documented as %v", where, got, types)
}
