package h3c

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/device"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless"
)

// Platform is the net-connector platform key of H3C wireless controllers.
const Platform = "h3c_wireless"

// Commands. The net-connector h3c driver disables paging after login.
const (
	CommandClients       = "display wlan client verbose"
	CommandDot1X         = "display dot1x connection"
	CommandMAC           = "display mac-authentication connection"
	CommandAccessPoints  = "display wlan ap all verbose"
	CommandBSS           = "display wlan bss all verbose"
	CommandConflicts     = "display wlan statistics client-ip-conflict"
	CommandBlocked       = "display wlan client-security block-mac"
	CommandConfiguration = "display current-configuration"
	// CommandStaticBlacklist lists the operator-managed blacklist. It is
	// read for actions and on demand, not as a collected dimension.
	CommandStaticBlacklist = "display wlan blacklist static"
)

var commands = map[evidence.Dimension]string{
	wireless.DimensionClients:       CommandClients,
	wireless.DimensionDot1X:         CommandDot1X,
	wireless.DimensionMAC:           CommandMAC,
	wireless.DimensionAccessPoints:  CommandAccessPoints,
	wireless.DimensionBSS:           CommandBSS,
	wireless.DimensionConflicts:     CommandConflicts,
	wireless.DimensionBlocked:       CommandBlocked,
	wireless.DimensionConfiguration: CommandConfiguration,
}

// Options configures a Vendor.
type Options struct {
	// Location is the controller's time zone for timestamps it prints
	// without one. The "clock timezone" line of a captured configuration
	// takes precedence; nil means UTC.
	Location *time.Location
}

// Vendor decodes H3C Comware V7 wireless controller output.
type Vendor struct {
	location    *time.Location
	station     wireless.MAC
	stationOnly bool
	scoped      map[evidence.Dimension]string
}

// New returns an H3C vendor.
func New(o Options) *Vendor {
	loc := o.Location
	if loc == nil {
		loc = time.UTC
	}
	return &Vendor{location: loc}
}

// Platform returns [Platform].
func (*Vendor) Platform() string { return Platform }

// ForStation scopes client and authentication reads to one MAC. The command
// itself remains the cache key, distinct from the controller-wide listing.
func (v *Vendor) ForStation(mac wireless.MAC) *Vendor {
	if mac.IsZero() {
		return New(Options{Location: v.location})
	}
	suffix := " user-mac " + mac.H3C()
	return &Vendor{location: v.location, station: mac, scoped: map[evidence.Dimension]string{
		wireless.DimensionClients: stationCommand(mac),
		wireless.DimensionDot1X:   CommandDot1X + suffix,
		wireless.DimensionMAC:     CommandMAC + suffix,
	}}
}

// ForStationOnly scopes a query like ForStation, without requesting a
// radio load. This is sufficient for a station's own association history.
func (v *Vendor) ForStationOnly(mac wireless.MAC) *Vendor {
	scope := v.ForStation(mac)
	scope.stationOnly = true
	return scope
}

// ForCapture resolves each station dimension against the listings present in
// a stored capture. A controller-wide listing can cover the same station.
func (v *Vendor) ForCapture(c capture.Capture) *Vendor {
	scope := *v
	scope.scoped = maps.Clone(v.scoped)
	for dim, command := range v.scoped {
		point, hasPoint := c.Output(command)
		full, hasFull := c.Output(commands[dim])
		if hasFull && (!hasPoint || full.OK() && (!point.OK() || !full.RecordedAt.Before(point.RecordedAt))) {
			delete(scope.scoped, dim)
		}
	}
	return &scope
}

// WithCaptureLocation returns a vendor for timestamped follow-up commands
// on this controller. It preserves station scope and never changes a vendor
// used by another controller.
func (v *Vendor) WithCaptureLocation(ctx context.Context, c capture.Capture) *Vendor {
	o, ok := c.Answer(CommandConfiguration)
	if !ok {
		return v
	}
	_, loc := parseConfigurationContext(ctx, o)
	if loc == nil {
		return v
	}
	scoped := *v
	scoped.location = loc
	return &scoped
}

// CoveringCommands includes both stored spellings of requested station
// dimensions so a point query can use an earlier controller-wide capture.
func (v *Vendor) CoveringCommands(requested []string) []string {
	out := slices.Clone(requested)
	for _, dim := range []evidence.Dimension{wireless.DimensionClients, wireless.DimensionDot1X, wireless.DimensionMAC} {
		point, scoped := v.scoped[dim]
		full := commands[dim]
		if scoped && (slices.Contains(requested, point) || slices.Contains(requested, full)) {
			if !slices.Contains(out, point) {
				out = append(out, point)
			}
			if !slices.Contains(out, full) {
				out = append(out, full)
			}
		}
	}
	return out
}

func stationCommand(mac wireless.MAC) string {
	return "display wlan client mac-address " + mac.H3C() + " verbose"
}

var apCommandName = regexp.MustCompile(`^[a-zA-Z0-9_./\[\]-]{1,64}$`)

// RadioClientsCommand selects the associated radio's peers for the link load
// calculation. Only a scoped station read needs this additional observation.
func (v *Vendor) RadioClientsCommand(c wireless.Client) string {
	if v.stationOnly || v.scoped[wireless.DimensionClients] == "" || c.MAC != v.station || c.RadioID < 1 || !apCommandName.MatchString(c.APName) {
		return ""
	}
	return fmt.Sprintf("display wlan client ap %s radio %d verbose", c.APName, c.RadioID)
}

// CollectCommands returns the collection commands of dims (every
// dimension when none are given) in collection order.
func (v *Vendor) CollectCommands(dims ...evidence.Dimension) []string {
	if len(dims) == 0 {
		dims = wireless.Dimensions()
	}
	var out []string
	for _, d := range wireless.Dimensions() {
		if slices.Contains(dims, d) {
			out = append(out, v.command(d))
		}
	}
	return out
}

// ProbeCommands returns the requested probes in controller collection order.
func (v *Vendor) ProbeCommands(_ device.Device, dims []evidence.Dimension) []string {
	return v.CollectCommands(dims...)
}

// Decode turns a capture into a snapshot. A command that is absent from
// the capture leaves its dimension not_requested; a response that did not
// complete is decoded as far as it goes and marked partial.
func (v *Vendor) Decode(c capture.Capture) *wireless.Snapshot {
	// DecodeContext fails only on cancellation, which Background never signals.
	s, _ := v.DecodeContext(context.Background(), c)
	return s
}

// DecodeContext decodes a capture like Decode. Cancellation returns the
// context error and no snapshot, so interrupted data cannot appear complete.
func (v *Vendor) DecodeContext(ctx context.Context, c capture.Capture) (*wireless.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, loc := v.stationSnapshot(ctx, c)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if o, ok := c.Output(CommandAccessPoints); ok {
		s.AccessPoints, s.Capacity = parseAccessPoints(ctx, o)
	}
	if o, ok := c.Output(CommandBSS); ok {
		s.BSS = parseBSS(ctx, o)
	}
	if o, ok := c.Output(CommandConflicts); ok {
		s.Conflicts = parseConflicts(ctx, o, loc)
	}
	if o, ok := c.Output(CommandBlocked); ok {
		s.Blocked = parseBlocked(ctx, o)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s, nil
}

// Stations decodes client and authentication evidence in the capture's device
// time zone. Other command bodies in a full controller collection are skipped.
func (v *Vendor) Stations(ctx context.Context, c capture.Capture) *wireless.Snapshot {
	s, _ := v.stationSnapshot(ctx, c)
	return s
}

func (v *Vendor) stationSnapshot(ctx context.Context, c capture.Capture) (*wireless.Snapshot, *time.Location) {
	ctrl := wireless.Controller{Host: c.Host.String(), Name: sysname(c.Prompt), Platform: Platform}
	s := wireless.NewSnapshot(ctrl, c.RecordedAt())
	loc := v.location
	if o, ok := c.Output(CommandConfiguration); ok {
		var cfgLoc *time.Location
		s.Configuration, cfgLoc = parseConfigurationContext(ctx, o)
		if cfgLoc != nil {
			loc = cfgLoc
		}
		if cfg, ok := s.Config(); ok {
			s.Controller.Version = cfg.Version
			if s.Controller.Name == "" {
				s.Controller.Name = cfg.Sysname
			}
		}
	}
	s.Clients, s.Station = v.clientListing(ctx, c)
	if o, ok := c.Output(v.command(wireless.DimensionDot1X)); ok {
		s.Dot1X = v.parseSessionsContext(ctx, wireless.DimensionDot1X, wireless.AuthDot1X, o, loc)
	}
	if o, ok := c.Output(v.command(wireless.DimensionMAC)); ok {
		s.MAC = v.parseSessionsContext(ctx, wireless.DimensionMAC, wireless.AuthMAC, o, loc)
	}
	return s, loc
}

// A stored capture can mix full tables and station-specific replies.
func (v *Vendor) stationFor(dim evidence.Dimension) wireless.MAC {
	if v.scoped[dim] != "" {
		return v.station
	}
	return wireless.MAC{}
}

func (v *Vendor) command(dim evidence.Dimension) string {
	if cmd := v.scoped[dim]; cmd != "" {
		return cmd
	}
	return commands[dim]
}

// sysname extracts "AC-1" from "<AC-1>" or "[AC-1]".
func sysname(prompt string) string {
	p := strings.Trim(strings.TrimSpace(strings.ReplaceAll(prompt, "\x00", "")), "<>[]")
	return p
}
