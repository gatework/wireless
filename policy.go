package wireless

// RadioPolicy is the roaming and RF configuration that applies to one
// radio. Missing values inherit from a less specific view. An explicit
// disable or automatic setting prevents that inheritance.
type RadioPolicy struct {
	// Invalid marks a malformed view. A zero policy is a valid empty view.
	Invalid bool `json:"invalid,omitempty"`
	// Enabled records an explicit administrative state. Nil inherits it.
	Enabled *bool `json:"enabled,omitempty"`
	// RejectRSSI refuses new associations below this RSSI
	// ("option client reject enable rssi N").
	RejectRSSI int `json:"reject_rssi,omitempty"`
	// RejectDefault enables the feature without specifying an RSSI.
	RejectDefault  bool `json:"reject_default,omitempty"`
	RejectDisabled bool `json:"reject_disabled,omitempty"`
	// AntiSticky disconnects associated stations whose RSSI stays low
	// ("sacp anti-sticky enable [rssi N] interval S").
	AntiSticky         bool `json:"anti_sticky,omitempty"`
	AntiStickyDisabled bool `json:"anti_sticky_disabled,omitempty"`
	AntiStickyForced   bool `json:"anti_sticky_forced,omitempty"`
	AntiStickyRSSI     int  `json:"anti_sticky_rssi,omitempty"`
	AntiStickyInterval int  `json:"anti_sticky_interval,omitempty"`
	// RoamNavigationRSSI steers stations below this RSSI to roam
	// ("option roam-navigation enable rssi N").
	RoamNavigationRSSI     int  `json:"roam_navigation_rssi,omitempty"`
	RoamNavigationDisabled bool `json:"roam_navigation_disabled,omitempty"`
	MaxPower               int  `json:"max_power,omitempty"`
	// Bandwidth is the configured channel width in MHz.
	Bandwidth int `json:"bandwidth,omitempty"`
	Channel   int `json:"channel,omitempty"`
	// Automatic modes have no fixed width or channel to compare.
	BandwidthAuto bool `json:"bandwidth_auto,omitempty"`
	ChannelAuto   bool `json:"channel_auto,omitempty"`
}

// Merge applies the more specific directive as a unit. An explicit
// override cannot inherit an omitted argument from the same directive.
func (p RadioPolicy) Merge(o RadioPolicy) RadioPolicy {
	applyRadioPolicy(&p, o, "", nil)
	if p.Enabled != nil {
		p.Enabled = new(*p.Enabled)
	}
	return p
}

// applyRadioPolicy shares precedence with the evidence-bearing resolver. A source
// belongs to the logical setting even when automatic or explicitly off.
func applyRadioPolicy(p *RadioPolicy, o RadioPolicy, source string, sources map[string]string) {
	set := func(field string) {
		if sources != nil {
			sources[field] = source
		}
	}
	if p.Invalid || o.Invalid {
		*p = RadioPolicy{Invalid: true}
		return
	}
	if o.Enabled != nil {
		p.Enabled = o.Enabled
		set("enabled")
	}
	if o.RejectRSSI != 0 || o.RejectDisabled || o.RejectDefault {
		p.RejectRSSI, p.RejectDisabled, p.RejectDefault = o.RejectRSSI, o.RejectDisabled, o.RejectDefault
		set("reject_rssi")
	}
	if o.AntiSticky || o.AntiStickyDisabled {
		p.AntiSticky, p.AntiStickyDisabled = o.AntiSticky, o.AntiStickyDisabled
		p.AntiStickyRSSI, p.AntiStickyInterval, p.AntiStickyForced = o.AntiStickyRSSI, o.AntiStickyInterval, o.AntiStickyForced
		set("anti_sticky")
		delete(sources, "anti_sticky_rssi")
		delete(sources, "anti_sticky_interval")
	}
	// A parameter-only override leaves the inherited switch and siblings intact.
	if o.AntiStickyRSSI != 0 {
		p.AntiStickyRSSI = o.AntiStickyRSSI
		set("anti_sticky_rssi")
	}
	if o.AntiStickyInterval != 0 {
		p.AntiStickyInterval = o.AntiStickyInterval
		set("anti_sticky_interval")
	}
	if o.RoamNavigationRSSI != 0 || o.RoamNavigationDisabled {
		p.RoamNavigationRSSI, p.RoamNavigationDisabled = o.RoamNavigationRSSI, o.RoamNavigationDisabled
		set("roam_navigation_rssi")
	}
	if o.MaxPower != 0 {
		p.MaxPower = o.MaxPower
		set("max_power")
	}
	if o.Bandwidth != 0 || o.BandwidthAuto {
		p.Bandwidth, p.BandwidthAuto = o.Bandwidth, o.BandwidthAuto
		set("bandwidth")
	}
	if o.Channel != 0 || o.ChannelAuto {
		p.Channel, p.ChannelAuto = o.Channel, o.ChannelAuto
		set("channel")
	}
}

// APGroup is one "wlan ap-group": its member APs and the radio policy per
// AP model.
type APGroup struct {
	Name string   `json:"name"`
	APs  []string `json:"aps,omitempty"`
	// Bands applies group defaults to a known radio band, independently of ID.
	Bands map[Band]RadioPolicy `json:"bands,omitempty"`
	// Models maps an AP model to its radio policies by radio ID.
	Models map[string]map[int]RadioPolicy `json:"models,omitempty"`
}

// APConfig is one "wlan ap": its model and per-radio overrides.
type APConfig struct {
	Name   string              `json:"name"`
	Model  string              `json:"model,omitempty"`
	Radios map[int]RadioPolicy `json:"radios,omitempty"`
}

// RRM is the controller-wide radio resource management switches.
type RRM struct {
	BandNavigation     bool `json:"band_navigation,omitempty"`
	LoadBalance        bool `json:"load_balance,omitempty"`
	ChannelCalibration bool `json:"channel_calibration,omitempty"`
	PowerCalibration   bool `json:"power_calibration,omitempty"`
}

// PolicyFor resolves the policy of one radio: the AP's group policy for
// its model, overridden by the AP's own radio settings. group may be
// empty, in which case the group listing the AP is used.
func (c *Configuration) PolicyFor(group, model, ap string, radio int) RadioPolicy {
	return c.PolicyForBand(group, model, ap, radio, BandUnset)
}

// PolicyForBand applies the band's group defaults, model radio settings,
// then per-AP overrides. An unknown band uses only numbered settings.
func (c *Configuration) PolicyForBand(group, model, ap string, radio int, band Band) RadioPolicy {
	if c == nil || radio < 1 {
		return RadioPolicy{}
	}
	if group == "" {
		var found bool
		group, found = c.radioGroup(ap)
		if found && group == "" {
			return RadioPolicy{}
		}
	}
	a := c.APs[ap]
	if model == "" {
		model = a.Model
	}
	if a.Model != "" && a.Model != model {
		return RadioPolicy{}
	}
	return c.radioPolicy(group, model, ap, radio, band, nil)
}
