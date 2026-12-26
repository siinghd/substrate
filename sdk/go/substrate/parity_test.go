package substrate

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Every tenant route in openapi.yaml must have a method in this package.
func TestOpenAPIParity(t *testing.T) {
	spec, err := os.ReadFile("../../../docs/openapi.yaml")
	if err != nil {
		t.Skip("not running inside the repository")
	}
	raw, err := os.ReadFile("../../parity.json")
	if err != nil {
		t.Fatal(err)
	}
	var mapping map[string]map[string]string
	if err := json.Unmarshal(raw, &mapping); err != nil {
		t.Fatal(err)
	}
	route := regexp.MustCompile(`^  (/\S*):`)
	verb := regexp.MustCompile(`^    (get|post|put|delete|patch):`)
	operator := regexp.MustCompile(`^/v1/(admin|nodes?)\b`)
	path := ""
	for _, line := range strings.Split(string(spec), "\n") {
		if m := route.FindStringSubmatch(line); m != nil {
			path = m[1]
		} else if line != "" && line[0] != ' ' {
			path = ""
		}
		m := verb.FindStringSubmatch(line)
		if m == nil || !strings.HasPrefix(path, "/v1/") || operator.MatchString(path) {
			continue
		}
		if key := strings.ToUpper(m[1]) + " " + path; mapping[key] == nil {
			t.Errorf("%s is not in sdk/parity.json", key)
		}
	}
	types := map[string]reflect.Type{
		"Client":         reflect.TypeFor[*Client](),
		"SandboxService": reflect.TypeFor[*SandboxService](),
		"Exec":           reflect.TypeFor[*Exec](),
	}
	for key, langs := range mapping {
		typ, method, _ := strings.Cut(langs["go"], ".")
		if types[typ] == nil {
			t.Errorf("%s: unknown type in %q", key, langs["go"])
		} else if _, ok := types[typ].MethodByName(method); !ok {
			t.Errorf("%s: no method %s", key, langs["go"])
		}
	}
}
