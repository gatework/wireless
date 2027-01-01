package inspect

import (
	"slices"
	"strings"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/wireless"
)

// EvidenceIssue describes limits on an inference. Retryable means a new
// observation may help; this response never authorizes or initiates a refresh.
type EvidenceIssue struct {
	Code           string             `json:"code"`
	Dimension      evidence.Dimension `json:"dimension,omitempty"`
	AffectedFields []string           `json:"affected_fields"`
	Effect         string             `json:"effect"`
	Retryable      bool               `json:"retryable"`
}

func issueFor[T any](code string) EvidenceIssue {
	i := EvidenceIssue{Code: code, Effect: "unknown", AffectedFields: []string{"coverage"}}
	if strings.HasPrefix(code, "ambiguous_") || code == "multiple_collections" || code == "association_conflict" {
		i.Effect = "ambiguous"
	}
	for _, prefix := range []string{"decode_warning_", "incomplete_", "ambiguous_", "admission_unverified_"} {
		if d, ok := strings.CutPrefix(code, prefix); ok && slices.Contains(wireless.Dimensions(), evidence.Dimension(d)) {
			i.Dimension = evidence.Dimension(d)
			i.Retryable = i.Effect != "ambiguous"
			break
		}
	}
	switch code {
	case "observation_time_mismatch", "observation_incomplete", "observation_unavailable", "future_observation", "collected_required":
		i.Retryable = true
	case "station_unobserved", "association_unconfirmed", "peer_unverified", "ap_not_observed", "ap_unobserved", "radio_not_observed", "bss_not_observed":
		i.Effect = "unconfirmed"
	}
	var row T
	switch any(row).(type) {
	case Redundancy:
		i.Dimension = aps
		i.AffectedFields = []string{"complete", "paired", "role_conflicts", "shared_idle", "master_only", "backup_only", "unknown", "expectations"}
	case APPeer:
		i.Dimension = aps
		i.AffectedFields = []string{"relation", "peer"}
	case AccessPoint:
		if i.Dimension == clients || code == "observation_time_mismatch" {
			i.Dimension = clients
			i.AffectedFields = []string{"clients"}
		} else {
			i.AffectedFields = []string{"object", "state", "radios", "clients"}
		}
	case Controller:
		switch i.Dimension {
		case clients:
			i.AffectedFields = []string{"clients"}
		case aps:
			i.AffectedFields = []string{"access_points", "capacity", "licenses_remaining"}
		}
	case Client:
		i.AffectedFields = []string{"association"}
	case Diagnosis:
		i.AffectedFields = []string{"findings"}
		if i.Dimension == clients || code == "ambiguous_association" || code == "station_unobserved" || code == "association_unconfirmed" {
			i.AffectedFields = []string{"association", "findings"}
		}
	case AuthSession:
		i.AffectedFields = []string{"session_status"}
	case Transition:
		i.AffectedFields = []string{"state"}
	case CollectionChoice:
		i.AffectedFields = []string{"recommended"}
	case APDeployment, CheckedRadio, CheckedService:
		i.AffectedFields = []string{"checks"}
	}
	return i
}
