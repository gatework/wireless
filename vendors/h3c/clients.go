package h3c

import (
	"context"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"

	"github.com/gatework/wireless"
)

// Clients decodes the client listing in this probe's scope. A station
// panel also needs its serving radio's other clients to measure load.
func (v *Vendor) Clients(ctx context.Context, c capture.Capture) evidence.Observation[wireless.Client] {
	obs, _ := v.clientListing(ctx, c)
	return obs
}

func (v *Vendor) clientListing(ctx context.Context, c capture.Capture) (evidence.Observation[wireless.Client], *wireless.StationCoverage) {
	o, ok := c.Output(v.command(wireless.DimensionClients))
	if !ok {
		return evidence.NotRequested[wireless.Client](wireless.DimensionClients), nil
	}
	target := v.stationFor(wireless.DimensionClients)
	obs := parseClientsContext(ctx, o, target)
	if target.IsZero() {
		return obs, nil
	}
	if len(obs.Facts) > 1 {
		obs.Status = evidence.StatusPartial
	}
	scope := &wireless.StationCoverage{MAC: target, Association: obs.Status, ObservedAt: obs.ObservedAt, Peers: evidence.StatusNotRequested}
	if len(obs.Facts) != 1 || v.stationOnly || !obs.Status.Complete() {
		return obs, scope
	}
	client := obs.Facts[0]
	command := v.RadioClientsCommand(client)
	peers, ok := c.Output(command)
	if command == "" || !ok || !peers.OK() {
		scope.Peers, obs.Status = evidence.StatusFailed, evidence.StatusPartial
		return obs, scope
	}
	radio := parseClientsContext(ctx, peers, wireless.MAC{})
	obs.Sources = append(obs.Sources, radio.Sources...)
	obs.Issues = append(obs.Issues, radio.Issues...)
	scope.Peers = radio.Status
	if !radio.Status.Complete() || !wireless.SessionTimeVerified(obs.ObservedAt, radio.ObservedAt) || !sameRadio(client, radio.Facts) {
		if radio.Status.Complete() {
			scope.Peers = evidence.StatusPartial
		}
		obs.Status = evidence.StatusPartial
		return obs, scope
	}
	if radio.ObservedAt.Before(obs.ObservedAt) {
		obs.ObservedAt = radio.ObservedAt
	}
	for _, peer := range radio.Facts {
		if peer.MAC != client.MAC {
			obs.Facts = append(obs.Facts, peer)
		}
	}
	return obs, scope
}

// The station may have moved between the two commands. Its earlier
// association remains useful, but a mismatched listing cannot prove load.
func sameRadio(client wireless.Client, rows []wireless.Client) bool {
	seen := make(map[wireless.MAC]bool, len(rows))
	apID := client.APID
	for _, peer := range rows {
		if seen[peer.MAC] || peer.APName != client.APName || peer.RadioID != client.RadioID {
			return false
		}
		if peer.APID != 0 {
			if apID != 0 && apID != peer.APID {
				return false
			}
			apID = peer.APID
		}
		if peer.MAC == client.MAC && (peer.SSID != "" && client.SSID != "" && peer.SSID != client.SSID ||
			!peer.BSSID.IsZero() && !client.BSSID.IsZero() && peer.BSSID != client.BSSID) {
			return false
		}
		seen[peer.MAC] = true
	}
	return seen[client.MAC]
}

// parseClients decodes "display wlan client verbose".
func parseClients(o capture.Output) evidence.Observation[wireless.Client] {
	return parseClientsContext(context.Background(), o, wireless.MAC{})
}

func parseClientsContext(ctx context.Context, o capture.Output, target wireless.MAC) evidence.Observation[wireless.Client] {
	reply := newReply(o)
	records := reply.parseFlat(ctx, flatSpec{start: "mac", labels: clientLabels})
	clients := make([]wireless.Client, 0, len(records))
	for _, r := range records {
		if reply.cancelled(ctx) {
			break
		}
		c, ok := client(r, reply.sc)
		if !ok {
			reply.sc.Issue("invalid_mac", r.line)
			continue
		}
		if !target.IsZero() && c.MAC != target {
			reply.sc.Issue("station_mismatch", r.line)
			continue
		}
		clients = append(clients, c)
	}
	// An empty table prints no total at all, which means zero clients.
	return observe(wireless.DimensionClients, reply, clients)
}

func client(r *record, sc *parse.Scanner) (wireless.Client, bool) {
	mac := r.mac("mac")
	if mac.IsZero() || !mac.Unicast() {
		return wireless.Client{}, false
	}
	channel, _ := radioChannel(r.str("channel"))
	rssi, _ := parseCount(radioValue(r.str("rssi"), "dB"))
	c := wireless.Client{
		MAC:        mac,
		Username:   r.str("username"),
		APID:       r.identifier(sc, "ap_id", math.MaxInt32),
		APName:     r.str("ap_name"),
		RadioID:    r.identifier(sc, "radio", math.MaxInt32),
		Channel:    channel,
		SSID:       r.str("ssid"),
		BSSID:      r.servingBSSID(sc),
		VLAN:       r.identifier(sc, "vlan", 4094),
		Mode:       r.str("mode"),
		Bandwidth:  r.str("bandwidth"),
		RSSI:       rssi,
		AKM:        r.akm("akm"),
		UserAuth:   r.lower("user_auth"),
		Cipher:     r.lower("cipher"),
		Security:   r.str("security"),
		Roam:       r.str("roam"),
		SleepCount: r.count("sleep"),
		Extra:      r.extras(),
	}
	switch r.lower("forwarding") {
	case "ap":
		c.Forwarding = wireless.ForwardAtAP
	case "ac":
		c.Forwarding = wireless.ForwardAtController
	}
	c.IPv4, c.IPv4State = r.ipv4.parse(sc, r, "ipv4", 32)
	c.IPv6, c.IPv6State = r.ipv6.parse(sc, r, "ipv6", 128)
	if rate := r.str("rate"); rate != "" {
		var valid bool
		c.RxRate, c.TxRate, valid = pair(rate, mbps)
		if !valid {
			sc.Issue("invalid_rate", r.line)
		}
	}
	if speed := r.str("speed"); speed != "" {
		var valid bool
		c.RxKbps, c.TxKbps, valid = pair(speed, kbps)
		if !valid {
			sc.Issue("invalid_speed", r.line)
		}
	}
	c.Online, c.OnlineKnown = duration(r.str("online"))
	return c, true
}

// parseSessions decodes "display dot1x connection" and
// "display mac-authentication connection", which share one layout.
func (v *Vendor) parseSessionsContext(ctx context.Context, dim evidence.Dimension, kind wireless.AuthKind, o capture.Output, loc *time.Location) evidence.Observation[wireless.AuthSession] {
	reply := newReply(o)
	records := reply.parseFlat(ctx, flatSpec{start: "mac", labels: sessionLabels})
	sessions := make([]wireless.AuthSession, 0, len(records))
	for _, r := range records {
		if reply.cancelled(ctx) {
			break
		}
		s := session(kind, r, loc, reply.sc)
		if s.MAC.IsZero() || !s.MAC.Unicast() {
			reply.sc.Issue("invalid_mac", r.line)
			continue
		}
		if target := v.stationFor(dim); !target.IsZero() && s.MAC != target {
			reply.sc.Issue("station_mismatch", r.line)
			continue
		}
		sessions = append(sessions, s)
	}
	return observe(dim, reply, sessions)
}

func session(kind wireless.AuthKind, r *record, loc *time.Location, sc *parse.Scanner) wireless.AuthSession {
	s := wireless.AuthSession{
		Kind:           kind,
		MAC:            r.mac("mac"),
		Username:       r.str("username"),
		Domain:         r.str("domain"),
		Method:         r.str("method"),
		APName:         r.str("ap_name"),
		RadioID:        r.identifier(sc, "radio", math.MaxInt32),
		SSID:           r.str("ssid"),
		BSSID:          r.servingBSSID(sc),
		InitialVLAN:    r.identifier(sc, "initial_vlan", 4094),
		AuthorizedVLAN: r.identifier(sc, "auth_vlan", 4094),
		ACL:            r.str("acl"),
		UserProfile:    r.str("profile"),
		Extra:          r.extras(),
	}
	s.IPv4, s.IPv4State = r.ipv4.parse(sc, r, "ipv4", 32)
	s.IPv6, s.IPv6State = r.ipv6.parse(sc, r, "ipv6", 128)
	if t, err := time.ParseInLocation("2006/01/02 15:04:05", r.str("since"), loc); err == nil {
		s.OnlineSince = t
	}
	s.Online, _ = duration(r.str("online"))
	return s
}

// parseBSS decodes "display wlan bss all verbose".
func parseBSS(ctx context.Context, o capture.Output) evidence.Observation[wireless.BSS] {
	reply := newReply(o)
	records := reply.parseFlat(ctx, flatSpec{start: "ap_name", labels: bssLabels})
	out := make([]wireless.BSS, 0, len(records))
	for _, r := range records {
		if reply.cancelled(ctx) {
			break
		}
		b := wireless.BSS{
			APName:   r.str("ap_name"),
			RadioID:  r.identifier(reply.sc, "radio", math.MaxInt32),
			BSSID:    r.mac("bssid"),
			Template: r.str("template"),
			SSID:     r.str("ssid"),
			AKM:      r.akm("akm"),
			UserAuth: r.lower("user_auth"),
		}
		if b.APName == "" || b.BSSID.IsZero() || !b.BSSID.Unicast() || b.RadioID <= 0 {
			reply.sc.Issue("invalid_bss", r.line)
			continue
		}
		if v := r.str("vlan"); v != "" {
			if vlan, ok := parseCount(v); ok && vlan >= 1 && vlan <= 4094 {
				b.VLAN = vlan
			} else {
				reply.sc.Issue("invalid_bss_vlan", r.line)
			}
		}
		out = append(out, b)
	}
	snapshot := wireless.Snapshot{}
	snapshot.BSS.Facts = out
	if snapshot.AmbiguousIdentity(wireless.DimensionBSS) {
		reply.sc.Issue("ambiguous_identity", 0)
	}
	return observe(wireless.DimensionBSS, reply, out)
}

// Keep field provenance without retaining malformed device text.
type addressField struct {
	line      int
	duplicate bool
}

func (f *addressField) record(line int) {
	f.duplicate = f.line != 0
	f.line = line
}

func (f *addressField) parse(sc *parse.Scanner, r *record, key string, bits int) (netip.Addr, wireless.AddressState) {
	if f.duplicate {
		sc.Issue("duplicate_"+key, f.line)
		return netip.Addr{}, wireless.AddressInvalid
	}
	text := strings.TrimSpace(r.values[key])
	if text == "" || strings.EqualFold(text, "unknown") {
		return netip.Addr{}, wireless.AddressUnknown
	}
	ip := addr(text)
	if bits == 128 && ip.Zone() != "" && ip.IsLinkLocalUnicast() {
		// A link-local scope is meaningful on the source controller only.
		// Keep neither its text nor an unscoped address as an identity.
		return netip.Addr{}, wireless.AddressScoped
	}
	if clean(text) == "" || ip.BitLen() == bits && ip.IsUnspecified() && ip.Zone() == "" {
		return netip.Addr{}, wireless.AddressAbsent
	}
	if !wireless.AssociationAddress(ip, bits).IsValid() {
		sc.Issue("invalid_"+key, f.line)
		return netip.Addr{}, wireless.AddressInvalid
	}
	return ip, wireless.AddressPresent
}

// addr parses an IPv4 or IPv6 address, or returns the zero Addr.
func addr(text string) netip.Addr {
	a, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}
