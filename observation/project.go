// Package observation projects receipt-backed wireless snapshots without device or storage I/O.
package observation

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netparse/observation"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

// IsOverlayCommand reports whether a command contributes to the endpoint projection.
func IsOverlayCommand(command string) bool {
	return command == h3c.CommandClients || command == h3c.CommandAccessPoints
}

// Project decodes the last answer to each relevant command. Step numbers
// remain relative to the whole capture, including unrelated or failed reads.
func Project(ctx context.Context, c capture.Capture) (observation.Projection, error) {
	p, _, err := ProjectClients(ctx, c)
	return p, err
}

// ProjectClients additionally returns the decoded client table for the
// producer's location index, without decoding the same capture twice.
func ProjectClients(ctx context.Context, c capture.Capture) (observation.Projection, evidence.Observation[wireless.Client], error) {
	p, snap, err := ProjectSnapshot(ctx, c)
	if err != nil {
		return observation.Projection{}, evidence.Observation[wireless.Client]{}, err
	}
	return p, snap.Clients, nil
}

// ProjectSnapshot returns the AP and client tables used for projection.
// Consumers can report decoder gaps without parsing the capture a second time.
func ProjectSnapshot(ctx context.Context, c capture.Capture) (observation.Projection, *wireless.Snapshot, error) {
	if !c.Host.IsValid() {
		return observation.Projection{}, nil, fmt.Errorf("wireless: missing projection identity")
	}
	selected := capture.Capture{Host: c.Host}
	for _, command := range []string{h3c.CommandClients, h3c.CommandAccessPoints} {
		if o, ok := c.Output(command); ok {
			selected.Outputs = append(selected.Outputs, o)
		}
	}
	snap, err := h3c.New(h3c.Options{}).DecodeContext(ctx, selected)
	if err != nil {
		return observation.Projection{}, nil, err
	}
	s := observation.Snapshot{Kind: observation.Wireless}
	addWireless(&s, c.Host, snap)
	steps := map[evidence.Dimension]int{}
	for i, o := range c.Outputs {
		switch o.Command {
		case h3c.CommandAccessPoints:
			steps[wireless.DimensionAccessPoints] = i + 1
		case h3c.CommandClients:
			steps[wireless.DimensionClients] = i + 1
		}
	}
	for i, e := range s.Evidence {
		if step := steps[e.Dimension]; step > 0 {
			s.Evidence[i].At = c.Outputs[step-1].RecordedAt.UTC()
		}
	}
	if err := ctx.Err(); err != nil {
		return observation.Projection{}, nil, err
	}
	return observation.NewProjection(s, steps, nil), snap, nil
}

func addWireless(s *observation.Snapshot, host netip.Addr, snap *wireless.Snapshot) {
	clients, aps := snap.Clients, snap.AccessPoints
	ce := observation.Evidence{Device: host, Dimension: clients.Dimension, At: clients.ObservedAt.UTC(), Status: clients.Status}
	ae := observation.Evidence{Device: host, Dimension: aps.Dimension, At: aps.ObservedAt.UTC(), Status: aps.Status}
	s.Evidence = append(s.Evidence, ce, ae)
	radios := wireless.NewServingRadios(aps.Facts)
	for i := range clients.Facts {
		radios.Add(&clients.Facts[i])
	}
	for _, client := range clients.Facts {
		if client.MAC.IsZero() || !client.MAC.Unicast() {
			continue
		}
		b := observation.Binding{Evidence: ce, VLAN: client.VLAN, MAC: client.MAC.String(), Local: true,
			AP: client.APName, SSID: client.SSID, Radio: client.RadioID}
		if radios.Conflicting(client.APName) {
			// The exported binding has no AP ID. It cannot safely name
			// either physical AP when the name was reused.
			b.AP, b.Radio = "", 0
		}
		if !client.BSSID.IsZero() {
			b.BSSID = client.BSSID.String()
		}
		for _, ip := range []netip.Addr{wireless.AssociationAddress(client.IPv4, 32), wireless.AssociationAddress(client.IPv6, 128)} {
			if ip.IsValid() {
				b.IP = ip.Unmap()
				s.Bindings = append(s.Bindings, b)
			}
		}
		if !b.IP.IsValid() {
			s.Bindings = append(s.Bindings, b)
		}
	}
	if snap.AmbiguousIdentity(wireless.DimensionAccessPoints) {
		return
	}
	for _, ap := range aps.Facts {
		r := observation.AccessPoint{Evidence: ae, Name: ap.Name, State: string(ap.State), IP: wireless.AssociationAddress(ap.IP, ap.IP.BitLen())}
		if !ap.MAC.IsZero() {
			r.MAC = ap.MAC.String()
		}
		s.APs = append(s.APs, r)
	}
}
