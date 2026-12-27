package cli

import (
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/job"
	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/conflict"
	"github.com/gatework/wireless/health"
	"github.com/gatework/wireless/internal/bootstrap"
	"github.com/gatework/wireless/internal/workflow"
	"github.com/gatework/wireless/roam"
	"github.com/gatework/wireless/trend"
)

// OperationSchema describes the actual CLI wire result, including alternate
// projections selected by an operand (e.g. an AP list versus an AP detail).
func OperationSchema(id, effect string) map[string]any {
	if effect == "operator_cli" {
		return op.HandoffSchema()
	}
	switch strings.TrimSuffix(id, ".live") {
	case "lookup", "find":
		return op.ResultSchemaFor[wireless.Result]()
	case "client":
		return alternatives(op.ResultSchemaFor[[]clientReport](), op.ResultSchemaFor[wireless.Result]())
	case "ap":
		return alternatives(op.ResultSchemaFor[[]wireless.APView](), op.ResultSchemaFor[[]apDetail]())
	case "auth":
		return op.ResultSchemaFor[[]wireless.SessionView]()
	case "conflicts":
		return op.ResultSchemaFor[[]conflict.Group]()
	case "rf":
		return op.ResultSchemaFor[struct {
			Channels []struct {
				channelRow
				Band     wireless.Band  `json:"band"`
				Channels map[string]int `json:"channels"`
			} `json:"channels"`
			APs      []apQualityRow `json:"aps"`
			Policies []policyRow    `json:"policies"`
		}]()
	case "timeline":
		return op.ResultSchemaFor[workflow.StationTimeline]()
	case "trend":
		return op.ResultSchemaFor[trend.Report]()
	case "roam":
		return alternatives(op.ResultSchemaFor[[]roam.Track](), op.ResultSchemaFor[struct {
			PingPong []roam.Track `json:"ping_pong"`
			Sticky   []stickyRow  `json:"sticky"`
			History  bool         `json:"history"`
		}]())
	case "summary":
		return op.ResultSchemaFor[struct {
			Controllers []struct {
				controllerSummary
				Coverage map[string]evidence.Status `json:"coverage"`
			} `json:"controllers"`
			SSIDs []ssidSummary `json:"ssids"`
		}]()
	case "health", "health.collect":
		return op.ResultSchemaFor[health.Report]()
	case "block.list":
		return op.ResultSchemaFor[struct {
			Controllers int                 `json:"controllers"`
			Answered    []string            `json:"answered"`
			Unknown     []string            `json:"unknown"`
			Entries     map[string][]string `json:"entries"`
			Absent      map[string][]string `json:"absent"`
		}]()
	}
	return workflowSchema(id)
}

func workflowSchema(id string) map[string]any {
	switch id {
	case "collect":
		return op.ResultSchemaFor[workflow.Collected]()
	case "collect.preview":
		return op.ResultSchemaFor[collectPreview]()
	case "watch":
		return op.ResultSchemaFor[watchResult]()
	case "status":
		return op.ResultSchemaFor[struct {
			Sources     bootstrap.Sources `json:"configuration_sources"`
			Settings    string            `json:"settings"`
			Credentials bool              `json:"credentials_configured"`
			Targets     int               `json:"targets"`
			CacheDir    string            `json:"cache_dir"`
			Mode        string            `json:"mode"`
			Timeout     string            `json:"timeout"`
			RetryAfter  string            `json:"retry_after"`
			Snapshot    string            `json:"snapshot"`
			Days        []string          `json:"journal_days"`
			Runs        []job.Run         `json:"last_runs"`
			Controllers []struct {
				Host     string               `json:"host"`
				Name     string               `json:"name,omitempty"`
				Recorded map[string]time.Time `json:"recorded_at"`
				Refresh  *cache.Status        `json:"refresh,omitempty"`
			} `json:"controllers"`
		}]()
	case "cache.refresh":
		return op.ResultSchemaFor[struct {
			Devices int `json:"devices"`
		}]()
	case "change.plan":
		return alternatives(op.ResultSchemaFor[stationPlan](), op.ResultSchemaFor[stationRejection]())
	case "change.show":
		return alternatives(op.ResultSchemaFor[stationPlan](), op.ResultSchemaFor[bootstrap.AttemptReport]())
	case "change.verify":
		return op.ResultSchemaFor[stationVerification]()
	}
	return storageSchema(id)
}

type stationPlan struct {
	SavePolicy     int                        `json:"save_policy,omitempty"`
	SaveProcedures map[string]evidence.Digest `json:"save_procedures,omitempty"`
	ID             string                     `json:"plan_id"`
	Steps          []planRow                  `json:"steps"`
	Save           bool                       `json:"save"`
	Selection      bootstrap.StationSelection `json:"selection"`
}

func alternatives(envelopes ...map[string]any) map[string]any {
	results := make([]any, 0, len(envelopes))
	for _, e := range envelopes {
		props, _ := e["properties"].(map[string]any)
		results = append(results, props["result"])
	}
	return op.WithResultSchema(map[string]any{"anyOf": results})
}

func storageSchema(id string) map[string]any {
	switch id {
	case "cache.status":
		return op.ResultSchemaFor[struct {
			Environment string `json:"environment"`
			Devices     []struct {
				ConfigurationAttempt *cache.Status `json:"configuration_attempt,omitempty"`
				Configuration        *archive.Head `json:"configuration,omitempty"`
				Device               string        `json:"device"`
				Answers              int           `json:"answers"`
				Recorded             time.Time     `json:"recorded_at,omitzero"`
				Attempt              *cache.Status `json:"attempt,omitempty"`
			} `json:"devices"`
		}]()
	case "cache.import", "cache.import.preview":
		return op.ResultSchemaFor[struct {
			snapshot.ImportResult
			Environment string            `json:"environment"`
			Kind        string            `json:"kind"`
			Snapshot    string            `json:"snapshot"`
			Members     []snapshot.Member `json:"members"`
			DryRun      bool              `json:"dry_run"`
		}]()
	case "snapshot.list":
		return op.ResultSchemaFor[[]string]()
	case "snapshot.show":
		return op.ResultSchemaFor[struct {
			snapshot.Manifest
			Members []struct {
				snapshot.Member
				Integrity string `json:"integrity"`
			} `json:"members"`
		}]()
	case "settings.show":
		return op.ResultSchemaFor[settings.Locations]()
	case "settings.validate":
		return op.ResultSchemaFor[struct {
			Valid bool   `json:"valid"`
			Path  string `json:"path"`
		}]()
	case "settings.import.preview":
		return op.ResultSchemaFor[struct {
			Path        string `json:"path"`
			Destination string `json:"destination"`
			DryRun      bool   `json:"dry_run"`
		}]()
	default:
		panic("undeclared operation output: " + id)
	}
}
