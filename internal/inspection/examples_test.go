package inspection

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	op "github.com/gatework/netops/v2/operator"
)

func TestPublishedManagedExamples(t *testing.T) {
	t.Parallel()
	var examples map[string]struct {
		Request struct {
			Method string
			Params struct {
				Name      string
				Arguments map[string]any
			}
		}
		StructuredContent map[string]any
	}
	data, err := os.ReadFile("../../docs/inspect-mcp.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &examples); err != nil {
		t.Fatal(err)
	}
	var ops []op.Operation
	for _, spec := range Specs() {
		ops = append(ops, spec.Operation(Runtime{Bound: true}))
	}
	reg, err := op.NewRegistry(ops)
	if err != nil {
		t.Fatal(err)
	}
	if len(examples) != len(ops) {
		t.Fatal("one MCP exchange required per operation")
	}
	for _, operation := range ops {
		id := operation.ID
		pair := examples[id]
		req := pair.Request
		if req.Method != "tools/call" || req.Params.Name != strings.ReplaceAll(id, ".", "_") || pair.StructuredContent["operation"] != id {
			t.Errorf("%s: request and response must match", id)
			continue
		}
		if err := reg.ValidateArguments(id, req.Params.Arguments); err != nil {
			t.Errorf("%s input: %v", id, err)
		}
		if err := reg.ValidateResult(id, pair.StructuredContent); err != nil {
			t.Errorf("%s output: %v", id, err)
		}
	}
}
