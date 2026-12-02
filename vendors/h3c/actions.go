package h3c

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/parse"

	"github.com/gatework/wireless"
	"github.com/gatework/wireless/action"
)

// errRejected reports a readback the device refused, such as a command
// unsupported by the release.
var errRejected = errors.New("h3c: command rejected by device")
var errReadback = errors.New("h3c: incomplete station readback")

var _ action.Renderer = (*Vendor)(nil)

// Render returns the Comware commands of an action. Kicking runs in user
// view; the static blacklist is configuration and is changed in system
// view, then the session returns to user view for the readback.
func (*Vendor) Render(kind action.Kind, mac wireless.MAC) (action.Script, error) {
	m := mac.H3C()
	switch kind {
	case action.KindKick:
		return action.Script{
			Commands: []string{"reset wlan client mac-address " + m},
			Readback: stationCommand(mac),
		}, nil
	case action.KindBlock:
		return action.Script{
			Commands: []string{"system-view", "wlan static-blacklist mac-address " + m, "return"},
			Rollback: []string{"system-view", "undo wlan static-blacklist mac-address " + m, "return"},
			Readback: CommandStaticBlacklist,
		}, nil
	case action.KindUnblock:
		return action.Script{
			Commands: []string{"system-view", "undo wlan static-blacklist mac-address " + m, "return"},
			Rollback: []string{"system-view", "wlan static-blacklist mac-address " + m, "return"},
			Readback: CommandStaticBlacklist,
		}, nil
	}
	return action.Script{}, fmt.Errorf("h3c: %w: %q", action.ErrInvalid, kind)
}

// Observe decodes a readback. For a kick it parses the verbose client
// record; for the blacklist it looks for the MAC among the listed entries.
func (v *Vendor) Observe(kind action.Kind, mac wireless.MAC, response string) (action.State, error) {
	if !kind.Valid() {
		return action.State{}, action.ErrInvalid
	}
	o := capture.Output{Raw: response, Command: CommandStaticBlacklist}
	state := action.State{Digest: evidence.DigestString(response)}
	if kind == action.KindKick {
		return observeAssociation(mac, o, state)
	}
	entries, err := v.StaticBlacklist(context.Background(), o)
	if err != nil {
		return action.State{}, err
	}
	for _, e := range entries {
		state.Present = state.Present || e.MAC == mac
	}
	return state, nil
}

func observeAssociation(mac wireless.MAC, o capture.Output, state action.State) (action.State, error) {
	o.Command = stationCommand(mac)
	if strings.HasPrefix(strings.TrimSpace(o.Normalized()), CommandClients+"\n") {
		o.Command = CommandClients
	}
	lines, err := actionBody(context.Background(), o)
	if err != nil {
		return action.State{}, err
	}
	obs := parseClients(o)
	if !obs.Status.Complete() || len(obs.Issues) != 0 {
		return action.State{}, errReadback
	}
	if len(obs.Facts) == 0 && len(lines) != 0 {
		if len(lines) != 1 || !strings.EqualFold(strings.TrimSpace(lines[0].Text), "Total number of clients: 0") {
			return action.State{}, errReadback
		}
	}
	for _, c := range obs.Facts {
		if o.Command != CommandClients && c.MAC != mac {
			return action.State{}, errReadback
		}
		if c.MAC == mac {
			if state.Present {
				return action.State{}, errReadback
			}
			state.Present, state.Online, state.OnlineKnown = true, c.Online, c.OnlineKnown
		}
	}
	return state, nil
}

// StaticBlacklist decodes "display wlan blacklist static".
func (*Vendor) StaticBlacklist(ctx context.Context, o capture.Output) ([]wireless.BlockedMAC, error) {
	lines, err := actionBody(ctx, o)
	if err != nil {
		return nil, err
	}
	var out []wireless.BlockedMAC
	total := -1
	seen := map[wireless.MAC]bool{}
	header := false
	for _, l := range lines {
		words := strings.Fields(l.Text)
		if len(words) == 0 {
			continue
		}
		line := strings.ToLower(strings.Join(words, " "))
		if line == "mac address" || line == "mac address duration" || line == "mac address description" {
			header = true
			continue
		}
		if strings.Trim(line, "- ") == "" {
			continue
		}
		if label, n, ok := strings.Cut(line, ":"); ok && (label == "total number of entries" || label == "total entries") {
			total, err = strconv.Atoi(strings.TrimSpace(n))
			if err != nil || total < 0 {
				return nil, errReadback
			}
			continue
		}
		m, err := wireless.ParseMAC(words[0])
		if err != nil || seen[m] || m.IsZero() || !m.Unicast() {
			return nil, errReadback
		}
		seen[m] = true
		out = append(out, wireless.BlockedMAC{MAC: m, Source: "static", Detail: strings.Join(words[1:], " ")})
	}
	if len(out) == 0 && total < 0 && len(lines) > 0 && !header {
		return nil, errReadback
	}
	if total < 0 && !closedResponse(o) {
		return nil, errReadback
	}
	if total >= 0 && total != len(out) {
		return nil, errReadback
	}
	return out, nil
}

func closedResponse(o capture.Output) bool {
	raw := strings.TrimSpace(o.Normalized())
	i := strings.LastIndexByte(raw, '\n')
	return i >= 0 && promptLine.MatchString(strings.TrimSpace(raw[i+1:]))
}

// Comware can return just the command echo and prompt for an empty table.
func actionBody(ctx context.Context, o capture.Output) ([]parse.Line, error) {
	if !o.OK() || !utf8.ValidString(o.Raw) {
		return nil, errReadback
	}
	lines, err := o.Body(ctx, promptLine.MatchString)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(strings.TrimSpace(o.Normalized()), o.Command+"\n") && !closedResponse(o) {
		return nil, errReadback
	}
	if len(lines) == 0 {
		raw := strings.Split(strings.TrimSpace(o.Normalized()), "\n")
		if len(raw) < 2 || strings.TrimSpace(raw[0]) != o.Command || !promptLine.MatchString(strings.TrimSpace(raw[len(raw)-1])) {
			return nil, errReadback
		}
	}
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l.Text), "%") {
			return nil, errRejected
		}
	}
	return lines, nil
}

// Commands resolves the collection command of a dimension, so that health
// findings can tell the operator how to re-check them; it implements
// assess.VerifyCommands.
func (*Vendor) Commands(d evidence.Dimension) []string {
	if c, ok := commands[d]; ok {
		return []string{c}
	}
	return nil
}
