package health

import (
	"fmt"
	"math"
	"time"

	"github.com/gatework/netops/v2/assess"
)

// PolicyID identifies the effective rule and model policy used for comparison.
// It returns an empty string for an unknown rule.
func (in *Inspector) PolicyID(id assess.RuleID) string {
	return in.policies[id]
}

// NumericParam returns the configured threshold, including its default.
// Unknown rules and nonnumeric parameters have no value.
func (in *Inspector) NumericParam(id assess.RuleID, name string) (float64, bool) {
	v, ok := in.params[id][name]
	return v, ok
}

// NewEngine has already validated the kinds and finite values. Copy the
// numeric overrides once so a caller mutating the policy cannot alter reports.
func freezeParams(catalog *assess.Catalog[Controller], policy assess.Policy) (map[assess.RuleID]map[string]float64, error) {
	values := make(map[assess.RuleID]map[string]float64)
	for _, m := range catalog.Metas() {
		if len(m.Params) == 0 {
			continue
		}
		params := make(map[string]float64, len(m.Params))
		for _, p := range m.Params {
			raw, ok := policy.Rules[m.ID].Params[p.Name()]
			if !ok {
				raw = p.DefaultValue()
			}
			switch n := raw.(type) {
			case int:
				params[p.Name()] = float64(n)
			case int64:
				params[p.Name()] = float64(n)
			case uint64:
				params[p.Name()] = float64(n)
			case float64:
				params[p.Name()] = n
			default:
				continue
			}
			if !validThreshold(p, params[p.Name()]) {
				return nil, fmt.Errorf("health: %w: %s.%s outside supported range", assess.ErrInvalid, m.ID, p.Name())
			}
		}
		values[m.ID] = params
	}
	return values, nil
}

// The catalog uses nonnegative counts, ratios and intervals. The engine
// stores numbers as float64, even when the rule later reads an int. Keep
// large percentages legal for policies using them to suppress alerts.
func validThreshold(p assess.Param, v float64) bool {
	if v < 0 || p.Kind() == assess.ParamInteger && v >= -float64(math.MinInt) {
		return false
	}
	switch p.Name() {
	case "grace_seconds":
		return v <= float64(math.MaxInt64/int64(time.Second))
	case "days":
		// The conflict rule subtracts calendar days from an observation.
		return v <= float64(math.MaxInt64/(24*60*60))
	default:
		return true
	}
}
