// Package inspect reads scoped wireless facts from private, immutable collections.
// Its public types are also the result contract of the CLI and MCP read operations.
package inspect

import (
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

// Query narrows an authorized set. Only discovery can omit a collection.
type Query struct {
	Operation     string `json:"operation,omitempty"`
	MgmtIP        string `json:"mgmt_ip,omitempty"`
	APID          int    `json:"ap_id,omitempty"`
	APIP          string `json:"ap_ip,omitempty"`
	InventoryOnly bool   `json:"inventory_only,omitempty"`
	Confirmation  string `json:"confirmation,omitempty"`
	CollectionID  string `json:"collection_id,omitempty"`
	DeviceKey     string `json:"device_key,omitempty"`
	APKey         string `json:"ap_key,omitempty"`
	RadioID       int    `json:"radio_id,omitempty"`
	Target        string `json:"target,omitempty"`
	Weak          bool   `json:"weak,omitempty"`
	Rule          string `json:"rule,omitempty"`
	Severity      string `json:"severity,omitempty"`
	Before        string `json:"before,omitempty"`
	After         string `json:"after,omitempty"`
	Offset        int    `json:"offset,omitempty"`
	Limit         int    `json:"limit,omitempty"`
}

// Scope counts only the devices in the selected, authorized view.
type Scope struct {
	Operation          string               `json:"operation,omitempty"`
	MgmtIP             string               `json:"mgmt_ip,omitempty"`
	APID               int                  `json:"ap_id,omitempty"`
	APIP               string               `json:"ap_ip,omitempty"`
	InventoryOnly      bool                 `json:"inventory_only,omitempty"`
	Confirmation       string               `json:"confirmation,omitempty"`
	RequiredDimensions []evidence.Dimension `json:"required_dimensions,omitempty"`
	APKey              string               `json:"ap_key,omitempty"`
	RadioID            int                  `json:"radio_id,omitempty"`
	WeakBelowDB        int                  `json:"weak_below_db,omitempty"`
	Rule               string               `json:"rule,omitempty"`
	Severity           string               `json:"severity,omitempty"`
	Target             string               `json:"target,omitempty"`
	Environment        string               `json:"environment"`
	CollectionID       string               `json:"collection_id,omitempty"`
	DeviceKey          string               `json:"device_key,omitempty"`
	Before             string               `json:"before,omitempty"`
	After              string               `json:"after,omitempty"`
	Devices            int                  `json:"devices"`
	AuthorizedOnly     bool                 `json:"authorized_only"`
}

// Page carries evidence separately so rows do not repeat observation metadata.
type Page[T any] struct {
	EvidenceIssues []EvidenceIssue  `json:"evidence_issues,omitempty"`
	Unique         *bool            `json:"unique,omitempty"`
	Scope          Scope            `json:"scope"`
	Rows           []T              `json:"rows"`
	Total          int              `json:"total"`
	Offset         int              `json:"offset"`
	Limit          int              `json:"limit"`
	NextOffset     int              `json:"next_offset,omitempty"`
	Observations   []ObservationRef `json:"observations"`
	Gaps           []string         `json:"gaps"`
}

// ObservationRef binds a fact to the original command time, never the read time.
type ObservationRef struct {
	Identity     evidence.IdentityStatus `json:"identity,omitempty"`
	CollectionID string                  `json:"collection_id"`
	DeviceKey    string                  `json:"device_key"`
	Dimension    evidence.Dimension      `json:"dimension"`
	ID           string                  `json:"observation_id,omitempty"`
	ObservedAt   time.Time               `json:"observed_at,omitzero"`
	Source       cache.Source            `json:"source,omitempty"`
	Status       evidence.Status         `json:"status"`
}

// ObjectRef locates an object without exposing labels or hardware serial numbers.
type ObjectRef struct {
	Kind      string `json:"kind"`
	DeviceKey string `json:"device_key"`
	APKey     string `json:"ap_key,omitempty"`
	RadioID   int    `json:"radio_id,omitempty"`
	MAC       string `json:"mac,omitempty"`
	ObjectKey string `json:"object_key,omitempty"`
}

// Controller identifies an authorized controller. Dimensions are discovery hints.
type Controller struct {
	DeviceKey  string                       `json:"device_key"`
	Address    netip.Addr                   `json:"address"`
	Dimensions []environment.DimensionState `json:"dimensions,omitempty"`
	APs        *int                         `json:"access_points"`
	Clients    *int                         `json:"clients"`
	Capacity   *int                         `json:"capacity"`
	Remaining  *int                         `json:"licenses_remaining"`
}

// AccessPoint reports one unambiguous AP in a collection.
type AccessPoint struct {
	Object       ObjectRef  `json:"object"`
	APID         int        `json:"ap_id,omitempty"`
	Address      netip.Addr `json:"address,omitzero"`
	State        string     `json:"state"`
	Radios       int        `json:"radios"`
	Clients      *int       `json:"clients"`
	EvidenceRefs []string   `json:"evidence_refs"`
}

// Radio keeps a measured zero distinct from missing or inactive measurements.
type Radio struct {
	Object       ObjectRef `json:"object"`
	Band         string    `json:"band"`
	Up           *bool     `json:"up"`
	Channel      *int      `json:"channel"`
	Bandwidth    *int      `json:"bandwidth_mhz"`
	Usage        *int      `json:"usage_percent"`
	Noise        *int      `json:"noise_floor_dbm"`
	EvidenceRefs []string  `json:"evidence_refs"`
}

// BSS identifies one advertised network by BSSID.
type BSS struct {
	Object       ObjectRef `json:"object"`
	BSSID        string    `json:"bssid"`
	VLAN         *int      `json:"vlan"`
	EvidenceRefs []string  `json:"evidence_refs"`
}

// Client is an observed association, not a network-wide proof of uniqueness.
type Client struct {
	Object       ObjectRef  `json:"object"`
	IPv4         netip.Addr `json:"ipv4,omitzero"`
	IPv6         netip.Addr `json:"ipv6,omitzero"`
	BSSID        string     `json:"bssid,omitempty"`
	VLAN         *int       `json:"vlan"`
	Access       string     `json:"access"`
	Signal       *int       `json:"signal_above_noise_db"`
	EvidenceRefs []string   `json:"evidence_refs"`
}

// AuthSession describes an independent authentication observation. SessionStatus
// compares this row with the same controller's client table. A missing client
// does not invalidate the observed session. OnlineSince uses the device clock.
// AssociationTimeVerified is nil without two independent observation times.
type AuthSession struct {
	SessionStatus           string     `json:"session_status"`
	AssociationReason       string     `json:"association_reason,omitempty"`
	AssociationTimeVerified *bool      `json:"association_time_verified"`
	ObservedAt              time.Time  `json:"observed_at"`
	OnlineSince             *time.Time `json:"online_since"`
	Object                  ObjectRef  `json:"object"`
	Authenticator           string     `json:"authenticator"`
	InitialVLAN             *int       `json:"initial_vlan"`
	AuthorizedVLAN          *int       `json:"authorized_vlan"`
	EvidenceRefs            []string   `json:"evidence_refs"`
}

// Diagnosis retains candidates even when there is no safe diagnosis.
type Diagnosis struct {
	SessionStatus   string    `json:"session_status"`
	MissingEvidence []string  `json:"missing_evidence"`
	ModelID         string    `json:"model_id,omitempty"`
	Association     Client    `json:"association"`
	Unique          bool      `json:"unique_in_scope"`
	Findings        []Symptom `json:"findings"`
	EvidenceRefs    []string  `json:"evidence_refs"`
}

// Symptom is a stable diagnostic code without device-supplied free text.
type Symptom struct {
	PossibleCause      string   `json:"possible_cause,omitempty"`
	EvidenceRefs       []string `json:"evidence_refs"`
	MissingEvidence    []string `json:"missing_evidence"`
	SuggestedOperation string   `json:"suggested_operation"`
	Layer              string   `json:"layer"`
	Level              string   `json:"level"`
	Code               string   `json:"code"`
	Basis              string   `json:"basis"`
}

// Measurement exposes the actual numeric comparison used by a rule.
type Measurement struct {
	Numerator   *int    `json:"numerator,omitempty"`
	Denominator *int    `json:"denominator,omitempty"`
	Value       float64 `json:"value"`
	Unit        string  `json:"unit"`
	Threshold   float64 `json:"threshold"`
	Operator    string  `json:"operator"`
}

// Parameter is one calibrated rule setting, including defaults and overrides.
type Parameter struct {
	Name  string  `json:"name"`
	Value float64 `json:"value"`
	Unit  string  `json:"unit"`
}

// Finding is a current-policy evaluation of the identified historical facts.
type Finding struct {
	Parameters   []Parameter  `json:"parameters"`
	Object       ObjectRef    `json:"object"`
	Rule         string       `json:"rule"`
	Severity     string       `json:"severity"`
	Confirmation string       `json:"confirmation"`
	Basis        string       `json:"basis"`
	PolicyID     string       `json:"policy_id"`
	Measurement  *Measurement `json:"measurement"`
	EvidenceRefs []string     `json:"evidence_refs"`
}

// Assessment summarizes saved evaluation metadata within the authorized
// scope. LinkedOutcomes counts pass/fail rows with an observation witness.
// LinkedScopeComplete requires the exact set of currently authorized keys.
// Only Compare verifies subjects and whether two decisions are comparable.
type Assessment struct {
	CollectionID        string    `json:"collection_id"`
	Devices             int       `json:"devices"`
	LinkedDevices       int       `json:"linked_devices"`
	LinkedScopeComplete bool      `json:"linked_scope_complete"`
	Outcomes            int       `json:"outcomes"`
	LinkedOutcomes      int       `json:"linked_outcomes"`
	FirstObservedAt     time.Time `json:"first_observed_at,omitzero"`
	LastObservedAt      time.Time `json:"last_observed_at,omitzero"`
	PolicyIDs           []string  `json:"policy_ids"`
}

// Outcome is the public subset of a recorded decision. No raw subject is copied.
type Outcome struct {
	Status        string    `json:"status"`
	Severity      string    `json:"severity"`
	ObservedAt    time.Time `json:"observed_at,omitzero"`
	ObservationID string    `json:"observation_id,omitempty"`
}

// Transition compares saved decisions only, with no inferred historical metrics.
type Transition struct {
	Object ObjectRef `json:"object"`
	Rule   string    `json:"rule"`
	State  string    `json:"state"`
	Reason string    `json:"reason,omitempty"`
	Before *Outcome  `json:"before"`
	After  *Outcome  `json:"after"`
}
