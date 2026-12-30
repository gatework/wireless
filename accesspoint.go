package wireless

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// APState is the controller's view of an AP's CAPWAP state. Values other
// than the declared ones are kept verbatim as the device printed them.
type APState string

// AP states.
const (
	APRun  APState = "Run"
	APIdle APState = "Idle"
)

// Known reports whether the CAPWAP state has defined semantics here.
func (s APState) Known() bool { return s == APRun || s == APIdle }

// TunnelRole describes one AP's relationship to one controller at capture
// time. It is not the controller's stack role or an authority to make changes.
type TunnelRole string

// A running tunnel can carry either master or backup evidence.
const (
	TunnelUnknown TunnelRole = ""
	TunnelMaster  TunnelRole = "master"
	TunnelBackup  TunnelRole = "backup"
	TunnelIdle    TunnelRole = "idle"
)

func (r TunnelRole) String() string { return string(r) }

// Valid reports whether the tunnel role is a recognized observation.
func (r TunnelRole) Valid() bool {
	return r == TunnelMaster || r == TunnelBackup || r == TunnelIdle
}

// AccessPoint is one AP as the controller reports it.
type AccessPoint struct {
	Name       string     `json:"name"`
	ID         int        `json:"id"`
	Group      string     `json:"group,omitempty"`
	State      APState    `json:"state"`
	TunnelRole TunnelRole `json:"tunnel_role,omitempty"`
	Model      string     `json:"model,omitempty"`
	Serial     string     `json:"serial,omitempty"`
	MAC        MAC        `json:"mac,omitzero"`
	IP         netip.Addr `json:"ip,omitzero"`

	Software     string        `json:"software,omitempty"`
	Online       time.Duration `json:"online_ns,omitempty"`
	Uptime       time.Duration `json:"uptime_ns,omitempty"`
	RebootReason string        `json:"reboot_reason,omitempty"`
	Power        string        `json:"power,omitempty"`
	Description  string        `json:"description,omitempty"`

	// EchoRequests and LostEchoes count CAPWAP keepalives; losses point at
	// an unstable path between the AP and the controller.
	EchoRequests        int  `json:"echo_requests"`
	LostEchoes          int  `json:"lost_echoes"`
	EchoRequestsUnknown bool `json:"echo_requests_unknown,omitempty"`
	LostEchoesUnknown   bool `json:"lost_echoes_unknown,omitempty"`
	// EchoLossUnknown marks missing, malformed or contradictory counters.
	EchoLossUnknown bool `json:"echo_loss_unknown,omitempty"`

	Radios []Radio           `json:"radios,omitempty"`
	Extra  map[string]string `json:"extra,omitempty"`
}

// HardwareSerial excludes common placeholder values from cross-controller
// identity checks. The raw serial remains available on the physical record.
func (a *AccessPoint) HardwareSerial() string {
	serial := strings.TrimSpace(a.Serial)
	if strings.Trim(serial, "0- ") == "" {
		return ""
	}
	for _, missing := range [...]string{"unknown", "n/a", "none", "null", "not configured"} {
		if strings.EqualFold(serial, missing) {
			return ""
		}
	}
	return a.Serial
}

// Running reports whether the AP has an established tunnel. A backup
// tunnel can also be running.
func (a *AccessPoint) Running() bool { return a.State == APRun }

// EchoSample returns the observed loss fraction and whether both counters
// describe a possible measurement. Apply sampling thresholds separately.
func (a *AccessPoint) EchoSample() (float64, bool) {
	if a.EchoLossUnknown || a.EchoRequestsUnknown || a.LostEchoesUnknown || a.EchoRequests <= 0 ||
		a.LostEchoes < 0 || a.LostEchoes > a.EchoRequests {
		return 0, false
	}
	return float64(a.LostEchoes) / float64(a.EchoRequests), true
}

// EchoLoss returns the fraction lost, or zero if unmeasured.
// Use EchoSample for decisions that require a measured zero.
func (a *AccessPoint) EchoLoss() float64 {
	loss, _ := a.EchoSample()
	return loss
}

// Radio returns the radio with the given ID.
func (a *AccessPoint) Radio(id int) (*Radio, bool) {
	return uniqueBy(a.Radios, id, func(r *Radio) int { return r.ID })
}

// Radio is one AP radio. A literal without unknown flags retains the
// original wire semantics of a reported state and usage, including 0%.
// For partial observations, start with [NewRadio].
type Radio struct {
	// AdminUp is the explicit administrative setting. Some firmware omits
	// operational state. Keep that distinction even for legacy Up readers.
	AdminUp            *bool `json:"admin_up,omitempty"`
	AdministrativeOnly bool  `json:"administrative_only,omitempty"`
	ID                 int   `json:"id"`
	BSSID              MAC   `json:"bssid,omitzero"`
	Up                 bool  `json:"up"`
	// StateUnknown distinguishes an absent or unfamiliar state from Down.
	StateUnknown bool `json:"state_unknown,omitempty"`
	// Type is the PHY and band, for example "802.11ax(5GHz)".
	Type    string `json:"type,omitempty"`
	Channel int    `json:"channel,omitempty"`
	// ChannelMode is the annotation beside the channel, such as "auto"
	// or "avoid radar".
	ChannelMode string `json:"channel_mode,omitempty"`
	Bandwidth   string `json:"bandwidth,omitempty"`
	// Usage is the channel utilization in percent, as busy airtime.
	Usage int `json:"usage_percent"`
	// UsageUnknown distinguishes a missing reading from a measured zero.
	UsageUnknown bool `json:"usage_unknown,omitempty"`
	// MaxPower is the transmit power ceiling in dBm.
	MaxPower int `json:"max_power_dbm,omitempty"`
	// NoiseFloor is in dBm; zero means not measured.
	NoiseFloor int `json:"noise_floor_dbm,omitempty"`

	Extra map[string]string `json:"extra,omitempty"`
}

// NewRadio returns an inventory record with no observed state or usage.
// Set each value and clear its corresponding unknown flag together.
func NewRadio(id int) Radio {
	return Radio{ID: id, StateUnknown: true, UsageUnknown: true}
}

// Plausible noise floor range. Controllers print 0 or values such as -35
// for radios that did not measure, which must not count as noise.
const (
	minNoiseFloor = -110
	maxNoiseFloor = -60
)

// OperationalKnown reports whether the controller supplied an explicit
// operational state. Older reports can contain only an admin switch.
func (r *Radio) OperationalKnown() bool {
	return !r.StateUnknown && !r.AdministrativeOnly
}

// Noise returns the noise floor when it is a plausible measurement.
func (r *Radio) Noise() (int, bool) {
	if !r.Up || !r.OperationalKnown() || r.NoiseFloor < minNoiseFloor || r.NoiseFloor > maxNoiseFloor {
		return 0, false
	}
	return r.NoiseFloor, true
}

// Measured reports whether the radio's utilization is a measurement: a
// radio that is down reports zero usage, which means nothing.
func (r *Radio) Measured() bool {
	return r.OperationalKnown() && r.Up && !r.UsageUnknown && r.Usage >= 0 && r.Usage <= 100
}

// FixedBandwidth reports one fixed width in MHz. A list of supported
// widths is not a measurement of the operating width.
func (r *Radio) FixedBandwidth() (int, bool) {
	width := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Bandwidth)), "mhz"))
	switch width {
	case "20", "40", "80", "160", "320":
		mhz, _ := strconv.Atoi(width)
		return mhz, true
	}
	return 0, false
}

// Band derives the band from the radio type, falling back to the channel.
func (r *Radio) Band() Band {
	if band := r.ReportedBand(); band != BandUnset || strings.Contains(strings.ToLower(r.Type), "ghz") {
		return band
	}
	return BandOfChannel(r.Channel)
}

// BSS is one advertised network on one radio.
type BSS struct {
	APName   string `json:"ap_name"`
	RadioID  int    `json:"radio_id"`
	BSSID    MAC    `json:"bssid"`
	Template string `json:"template"`
	SSID     string `json:"ssid"`
	VLAN     int    `json:"vlan,omitempty"`
	AKM      string `json:"akm,omitempty"`
	UserAuth string `json:"user_auth,omitempty"`
}

// APCapacity is the controller's AP and license accounting.
type APCapacity struct {
	Total             int `json:"total"`
	Connected         int `json:"connected"`
	Max               int `json:"max"`
	Licenses          int `json:"licenses"`
	LicensesRemaining int `json:"licenses_remaining"`
	// LicensesRemainingUnknown distinguishes a missing or invalid count from zero.
	LicensesRemainingUnknown bool `json:"licenses_remaining_unknown,omitempty"`
}

// AmbiguousRadios reports repeated identifiers within one access point.
func (a *AccessPoint) AmbiguousRadios() bool {
	return ambiguous(a.Radios, func(r Radio) int { return r.ID })
}
