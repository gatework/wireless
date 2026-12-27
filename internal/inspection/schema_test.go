package inspection

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

var updateSchemas = flag.Bool("update-inspect-schemas", false, "rewrite the published wireless inspection contracts")

func TestPublishedSchemas(t *testing.T) {
	declarations := map[string]object{}
	for _, spec := range Specs() {
		local := spec.Operation(Runtime{})
		managed := spec.Operation(Runtime{Bound: true})
		declarations[local.ID] = object{"description": local.Description, "inputSchema": local.InputSchema, "managedInputSchema": managed.InputSchema, "outputSchema": local.OutputSchema, "managedOutputSchema": managed.OutputSchema}
	}
	b, err := json.MarshalIndent(declarations, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	const path = "../../docs/inspect-schema.json"
	if *updateSchemas {
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	old, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(old, b) {
		t.Fatal("run make inspect-schema and review the public contracts", err)
	}
}
