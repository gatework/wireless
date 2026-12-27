package operator

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gatework/netops/v2/bootstrap"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/artifact"
	"github.com/gatework/wireless/internal/cli"
)

type invocation struct {
	environment     string
	files           *artifact.Workspace
	flags, operands []string
}

func (s scope) invocation(ctx context.Context, args map[string]any) (*invocation, error) {

	if s.bound {
		return &invocation{environment: cmp.Or(s.environment, "default"), files: artifact.New(s.artifacts, "wireless", artifact.Options{PreserveTimes: true})}, nil
	}
	// A stdio connection retains the native CLI's standalone settings and --environment.
	if args["file"] == nil && args["export"] != true {
		return &invocation{}, nil
	}
	request, ok := args["environment"].(string)
	if args["environment"] != nil && !ok {
		return nil, errors.New("invalid environment")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	layout := bootstrap.Env{Home: home, Environ: bootstrap.Environ(os.Environ()), App: "wireless"}
	name, _, _, err := layout.ApplicationEnvironment(ctx, request)
	if err != nil {
		return nil, err
	}
	return &invocation{files: artifact.New(filepath.Join(layout.EnvironmentDir(name), "artifacts"), "wireless", artifact.Options{PreserveTimes: true})}, nil
}

func (c *invocation) prepare(ctx context.Context, id string, args map[string]any) error {
	if id == "watch" {
		if _, ok := args["rounds"]; !ok {
			args["rounds"] = 1
		}
		n, err := strconv.Atoi(fmt.Sprint(args["rounds"]))
		if err != nil || n < 1 {
			return errors.New("watch requires a positive number of rounds")
		}
	}
	if id == "change.verify" {
		ref, _ := args["reference"].(string)
		if len(ref) != 32 || strings.Trim(ref, "0123456789abcdef") != "" {
			return errors.New("invalid execution ID")
		}
	}
	if id == "change.plan" || id == "ap" || id == "ap.live" || id == "roam" || id == "roam.live" {
		if err := c.targets(args); err != nil {
			return err
		}
	}
	if id == "change.plan" && len(c.operands) == 0 && args["file"] == nil {
		return errors.New("missing station targets")
	}
	if (id == "cache.import" || id == "cache.import.preview" || id == "settings.import.preview") && args["file"] == nil {
		return errors.New("missing input file")
	}
	return c.artifactOptions(ctx, id, args)
}

func (c *invocation) artifactOptions(ctx context.Context, id string, args map[string]any) error {
	if ref, exists := args["file"]; exists {
		name, ok := ref.(string)
		if !ok {
			return errors.New("invalid artifact reference")
		}
		kind := artifact.FileOnly
		if strings.HasPrefix(id, "cache.import") {
			kind = artifact.DirectoryOnly
		}
		local, err := c.files.Stage(ctx, name, kind)
		if err != nil {
			return err
		}
		if id == "change.plan" {
			c.flags = append(c.flags, "--file="+local)
		} else {
			c.operands = append(c.operands, local)
		}
		delete(args, "file")
	}
	if v, ok := args["export"]; ok {
		export, ok := v.(bool)
		if !ok {
			return errors.New("invalid export option")
		}
		delete(args, "export")
		if export {
			if dry, _ := args["dry-run"].(bool); dry {
				return errors.New("preview cannot export")
			}
			dir, err := c.files.CreateOutputDir()
			if err != nil {
				return err
			}
			c.flags = append(c.flags, "--output="+dir)
		}
	}
	return nil
}

func (c *invocation) targets(args map[string]any) error {
	add := func(v any) error {
		name, ok := v.(string)
		if !ok || strings.TrimSpace(name) == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, "\x00\r\n") || len(name) > 4096 || len(c.operands) >= 500 {
			return errors.New("invalid station target")
		}
		c.operands = append(c.operands, name)
		return nil
	}
	if v, ok := args["target"]; ok {
		if err := add(v); err != nil {
			return err
		}
		delete(args, "target")
	}
	if v, ok := args["targets"]; ok {
		switch list := v.(type) {
		case []any:
			if len(list) == 0 {
				return errors.New("empty station list")
			}
			for _, s := range list {
				if err := add(s); err != nil {
					return err
				}
			}
		case []string:
			if len(list) == 0 {
				return errors.New("empty station list")
			}
			for _, s := range list {
				if err := add(s); err != nil {
					return err
				}
			}
		default:
			return errors.New("invalid station list")
		}
		delete(args, "targets")
	}
	return nil
}

func (c *invocation) run(ctx context.Context, args []string, out, errOut io.Writer) int {
	args = op.NativeArguments(args, c.flags, c.operands)
	return cli.RunOperatorEnvironment(ctx, c.environment, args, out, errOut)
}

func (c *invocation) finish(ctx context.Context, doc map[string]any) (map[string]any, error) {
	if c.files.WorkDir() == "" {
		return doc, nil
	}
	ref := ""
	if c.files.HasOutput() && (doc["status"] == "ok" || doc["status"] == "partial") && completedExport(doc["result"], c.files.WorkDir()) {
		name, files, err := c.files.PublishDirectory(ctx)
		if err != nil {
			return nil, err
		}
		doc["artifacts"], ref = files, name
	}
	return op.ArtifactReceipt(doc, c.files.WorkDir(), ref)
}

// CollectionExport.Finish records the terminal report after saving attested captures.
// An incomplete collection may still contain replayable evidence from responding controllers.
func completedExport(result any, work string) bool {
	body, ok := result.(json.RawMessage)
	if !ok {
		return false
	}
	var r struct{ Path string }
	if json.Unmarshal(body, &r) != nil || r.Path == "" || filepath.Dir(r.Path) != filepath.Join(work, "out") {
		return false
	}
	info, err := os.Stat(filepath.Join(r.Path, "collection.json"))
	return err == nil && info.Mode().IsRegular()
}

func resultErrorSchema(id string) string {
	return fmt.Sprintf("wireless.%s.error.v%d", id, cli.ResultVersion(id))
}
