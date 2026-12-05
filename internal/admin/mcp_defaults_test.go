package admin

import (
	"encoding/json"
	"testing"
)

func TestMCPDefaults(t *testing.T) {
	h, pub, _ := autopilotHarness(t)
	cs := h.mcpSession(pub.userToken("stats.read"), 0)
	for _, c := range []struct {
		name, tool string
		omitted    map[string]any
		declared   map[string]any
	}{
		{"get_rule_stats without minutes equals the declared default", "get_rule_stats",
			map[string]any{"rule": "any"}, map[string]any{"rule": "any", "minutes": defaultMinutes}},
		{"list_routes without hours and limit equals the declared defaults", "list_routes",
			map[string]any{}, map[string]any{"hours": defaultRouteHours, "limit": defaultRoutesLimit}},
	} {
		t.Run(c.name, func(t *testing.T) {
			omitted, err := json.Marshal(mustCall(t, cs, c.tool, c.omitted))
			if err != nil {
				t.Fatal(err)
			}
			declared, err := json.Marshal(mustCall(t, cs, c.tool, c.declared))
			if err != nil {
				t.Fatal(err)
			}
			if string(omitted) != string(declared) {
				t.Fatalf("omitted %s, declared %s", omitted, declared)
			}
		})
	}
}

func TestMCPSchemaDefaultsLieInRange(t *testing.T) {
	for _, tool := range mcpTools {
		props, _ := tool.Schema["properties"].(map[string]any)
		for name, p := range props {
			prop := p.(map[string]any)
			def, ok := prop["default"].(int)
			if !ok {
				continue
			}
			lo, hi := prop["minimum"].(int), prop["maximum"].(int)
			if def < lo || def > hi {
				t.Errorf("%s.%s default %d outside %d to %d", tool.Name, name, def, lo, hi)
			}
		}
	}
}
