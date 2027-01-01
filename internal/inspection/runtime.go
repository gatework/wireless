package inspection

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless/inspect"
	"github.com/gatework/wireless/internal/bootstrap"
)

// Runtime supplies trusted process settings, never an input database path.
type Runtime struct {
	Bound, LocalScope           bool
	Environment, Home, Settings string
	NoSettings                  bool
	Environ                     []string
}

func (rt Runtime) reader(ctx context.Context, env string, policy bool) (*inspect.Reader, error) {
	allow := op.DeviceAuthorization(ctx)
	if rt.Bound && (allow == nil || env != "") {
		return nil, op.ErrDenied
	}
	if rt.Environ == nil && rt.Home == "" {
		rt.Environ = os.Environ()
		rt.Home, _ = os.UserHomeDir()
	}
	opts := bootstrap.Options{Offline: true, Current: true, Environment: env, Home: rt.Home, Environ: rt.Environ, ConfigPath: rt.Settings, NoSettings: rt.NoSettings}
	if rt.Bound || rt.Environment != "" {
		opts.OperatorEnvironment = cmp.Or(rt.Environment, "default")
	}
	cfg, err := bootstrap.Load(ctx, opts)
	if err != nil {
		return nil, err
	}
	layout := nboot.Env{App: "wireless", Home: rt.Home, Environ: nboot.Environ(rt.Environ)}
	r := &inspect.Reader{Environment: layout.EnvironmentName(cfg.Environment), Models: cfg.Models, Location: cfg.Location}
	if rt.Bound && r.Environment != opts.OperatorEnvironment {
		return nil, op.ErrDenied
	}
	if allow != nil {
		r.Authorize = func(d device.Device) bool { return allow("wireless", d) }
	}
	// Dynamic inventory resolution may dial a source. Only the loaded static
	// inventory can participate in an offline request.
	if cfg.Environment == nil && !rt.Bound {
		r.Devices = cfg.Controllers
	} else {
		r.Devices, err = cfg.SelectTargets(ctx, device.Selector{})
		if err != nil {
			return nil, err
		}
	}
	if len(r.Devices) == 0 {
		return nil, bootstrap.ErrNoTargets
	}
	r.Path, err = environment.Path(layout.DatabaseTarget(r.Environment), r.Environment)
	if err != nil {
		return nil, err
	}
	r.Freshness = cfg.Cache.Cache()
	r.RedundancyExpectations = cfg.RedundancyExpectations
	if policy {
		r.Inspector, err = cfg.Inspector(ctx)
	}
	return r, err
}

func (s Spec) invoke(ctx context.Context, rt Runtime, args object) (object, error) {
	var input inspect.ActionArguments
	raw, err := json.Marshal(args)
	if err != nil || json.Unmarshal(raw, &input) != nil {
		return nil, op.ErrArguments
	}
	q := input.Query
	if err := inspect.ValidateQuery(s.Name, q); err != nil {
		return nil, op.ErrArguments
	}
	reader, err := rt.reader(ctx, input.Environment, s.Name == "risk.list" || s.Name == "risk.summary")
	var out result
	if err == nil {
		out, err = s.run(ctx, reader, q)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		out.scope.DeviceKey = q.DeviceKey
		if reader != nil {
			out.scope.Environment = reader.Environment
		}
		switch {
		case errors.Is(err, op.ErrDenied):
			return nil, op.ErrDenied
		case errors.Is(err, inspect.ErrQuery):
			return nil, op.ErrArguments
		case errors.Is(err, environment.ErrReplayUnavailable), errors.Is(err, fs.ErrNotExist), errors.Is(err, bootstrap.ErrNoTargets):
			out.gaps = []string{"collection_unavailable"}
		case errors.Is(err, environment.ErrGenerationChanged):
			out.gaps = []string{"collection_changed"}
		case errors.Is(err, environment.ErrUnattestedCommand):
			out.gaps = []string{"receipt_unverified"}
		default:
			// Configuration and store errors can contain file paths and input text.
			return nil, op.ErrResult
		}
	}
	issues := []object{}
	status := "ok"
	for _, code := range out.gaps {
		issues = append(issues, object{"code": code})
		status = "partial"
	}
	// Listing saved rounds is successful even when the caller cannot yet
	// compare them. Report the reason without turning an empty list into an error.
	if p, ok := out.value.(inspect.Page[inspect.Assessment]); ok {
		if _, reason := AssessmentPair(p); reason != "" {
			issues = append(issues, object{"code": reason})
		}
	}
	if out.refs == nil {
		out.refs = []string{}
	}
	return object{"schema": fmt.Sprintf("wireless.%s.v%d", s.Name, ResultVersion(s.Name)), "status": status, "result": out.value, "issues": issues,
		"evidence": out.refs, "next_actions": s.links(rt, q, out)}, nil
}
