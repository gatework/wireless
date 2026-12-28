package operator

import (
	"context"

	"github.com/gatework/wireless"
)

// One AP census, never a health verdict or an implicit join with a second clock.
type controllerCounts struct {
	RunningAPs     int  `json:"running_aps"`
	IdleAPs        int  `json:"idle_aps"`
	UnknownAPs     int  `json:"unknown_aps"`
	RadiosUp       int  `json:"radios_up"`
	RadiosDown     int  `json:"radios_down"`
	RadiosUnknown  int  `json:"radios_unknown"`
	MeasuredRadios int  `json:"measured_radios"`
	MaxUsage       *int `json:"max_usage_percent,omitempty"`
	Licenses       *int `json:"licenses,omitempty"`
	Remaining      *int `json:"licenses_remaining,omitempty"`
}

func (w *modelWindow) controller(ctx context.Context, s *wireless.Snapshot) error {
	var counts controllerCounts
	if s.Capacity.Licenses > 0 {
		counts.Licenses = new(s.Capacity.Licenses)
		if !s.Capacity.LicensesRemainingUnknown {
			counts.Remaining = new(s.Capacity.LicensesRemaining)
		}
	}
	if counts.Remaining == nil {
		w.gap("license_capacity_unknown")
	}
	for i := range s.AccessPoints.Facts {
		if err := ctx.Err(); err != nil {
			return err
		}
		ap := &s.AccessPoints.Facts[i]
		switch ap.State {
		case wireless.APRun:
			counts.RunningAPs++
			if len(ap.Radios) == 0 {
				w.gap("radio_inventory_unknown")
			}
		case wireless.APIdle:
			counts.IdleAPs++
		default:
			counts.UnknownAPs++
		}
		for j := range ap.Radios {
			if err := ctx.Err(); err != nil {
				return err
			}
			counts.countRadio(ap, &ap.Radios[j])
		}
	}
	if counts.UnknownAPs > 0 {
		w.gap("ap_state_unknown")
	}
	if counts.RadiosUnknown > 0 {
		w.gap("radio_state_unknown")
	}
	if counts.MeasuredRadios < counts.RadiosUp {
		w.gap("usage_unknown")
	}
	row := w.base
	row.APCount = new(len(s.AccessPoints.Facts))
	row.Controller = &counts
	w.page.Add(w.req, row)
	return ctx.Err()
}

func (c *controllerCounts) countRadio(ap *wireless.AccessPoint, r *wireless.Radio) {
	switch {
	case !ap.Running() || !r.OperationalKnown():
		c.RadiosUnknown++
	case !r.Up:
		c.RadiosDown++
	default:
		c.RadiosUp++
		if r.Measured() {
			c.MeasuredRadios++
			if c.MaxUsage == nil {
				c.MaxUsage = new(r.Usage)
			} else {
				*c.MaxUsage = max(*c.MaxUsage, r.Usage)
			}
		}
	}
}
