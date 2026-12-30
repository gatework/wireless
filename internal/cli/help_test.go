package cli_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/wireless/internal/cli"
)

func TestScopedHelpFlags(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		path, absent, present string
	}{
		{"patrol", "live settings no-settings env-file snapshot select exclude cache-dir", "environment limit verbose detail"},
		{"coverage", "live env-file snapshot cache-dir", "settings select exclude verbose"},
		{"redundancy", "live env-file snapshot cache-dir", "settings select exclude verbose"},
		{"inspect", "live env-file snapshot cache-dir", "settings select exclude"},
		{"inspect ap list", "live env-file snapshot cache-dir", "settings select exclude collection-id"},
		{"summary", "", "live settings env-file snapshot select exclude cache-dir"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			t.Parallel()
			args := append(strings.Fields(tc.path), "--help")
			code, text, diag := run(t, args...)
			if code != cli.ExitOK {
				t.Fatalf("text help: %d %s", code, diag)
			}
			code, body, diag := run(t, append(args, "--json")...)
			var doc struct {
				Operation string
				Result    struct {
					Command string
					Flags   []struct{ Name string }
				}
			}
			if code != cli.ExitOK || json.Unmarshal([]byte(body), &doc) != nil || doc.Operation != "wireless.help" || doc.Result.Command != "wireless "+tc.path {
				t.Fatalf("machine help: %d %s %s", code, body, diag)
			}
			var flags []string
			for _, f := range doc.Result.Flags {
				flags = append(flags, f.Name)
			}
			for name := range strings.FieldsSeq(tc.absent + " " + tc.present) {
				want := slices.Contains(strings.Fields(tc.present), name)
				if strings.Contains(text, "--"+name+" ") != want || slices.Contains(flags, name) != want {
					t.Errorf("want --%s present=%v, got %v; %s", name, want, flags, text)
				}
			}
		})
	}
}

func TestScopedFlagsRejectBeforeLocalReads(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"patrol --select id=ac1", "--settings private patrol", "inspect ap list --cache-dir private", "--live inspect controller list", "inspect ap list --snapshot private", "coverage --live", "redundancy --snapshot private"} {
		args := strings.Fields(input)
		code, text, diag := run(t, args...)
		if code != cli.ExitError || !strings.Contains(diag, "不支持 --") || !strings.Contains(diag, "wireless ") || strings.Contains(diag, "private") {
			t.Fatalf("%s: %d %s %s", input, code, text, diag)
		}
	}
}

func TestSuiteHelpUsesActualProgram(t *testing.T) {
	t.Parallel()
	for _, invocation := range []struct{ args, path string }{
		{"--help", ""},
		{"patrol --help", "patrol"},
		{"coverage --help", "coverage"},
		{"redundancy --help", "redundancy"},
		{"help inspect ap list", "inspect ap list"},
		{"help inspect risk compare", "inspect risk compare"},
		{"ap --help", "ap"},
		{"health --help", "health"},
		{"change --help", "change"},
	} {
		runHelp := func(extra ...string) string {
			t.Helper()
			var out, diag bytes.Buffer
			code := cli.Run(t.Context(), append(strings.Fields(invocation.args), extra...), cli.Env{
				Program: "./suite tool", Suite: true, Stdout: &out, Stderr: &diag, Home: t.TempDir(), Environ: []string{},
			})
			if code != cli.ExitOK {
				t.Fatalf("%s: %d %s %s", invocation.args, code, &out, &diag)
			}
			return out.String()
		}
		text := runHelp()
		native := strings.TrimSpace("wireless " + invocation.path)
		path := "'./suite tool' " + native
		if !strings.Contains(text, "用法：\n  "+path) || !strings.Contains(text, "'./suite tool' wireless commands --json") ||
			strings.Contains(text, "\n  wireless ") || strings.Contains(text, "用 inspect ") || strings.Contains(text, "用 wireless ") {
			t.Fatalf("%s: %s", invocation.args, text)
		}
		var doc struct {
			Operation string
			Result    struct{ Command, Usage, Example string }
		}
		body := runHelp("--json")
		if json.Unmarshal([]byte(body), &doc) != nil || doc.Operation != "wireless.help" || doc.Result.Command != native ||
			!strings.HasPrefix(doc.Result.Usage, path) || !strings.Contains(doc.Result.Example, path) {
			t.Fatalf("%s: %s", invocation.args, body)
		}
	}
}
