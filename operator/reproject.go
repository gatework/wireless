package operator

import (
	"context"
	"net/netip"

	op "github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	wire "github.com/gatework/netparse/observation"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/observation"
	"github.com/gatework/wireless/vendors/h3c"
)

// Omit user names, SSIDs, AP names, vendor fields and private command text.
type projectedRow struct {
	MAC   string     `json:"mac,omitempty"`
	IP    netip.Addr `json:"ip,omitzero"`
	VLAN  int        `json:"vlan,omitempty"`
	BSSID string     `json:"bssid,omitempty"`
	Radio int        `json:"radio,omitempty"`
	State string     `json:"state,omitempty"`
}

func reprojectOperation(s scope) op.Operation {
	return replay.Reproject("wireless", "从固定批次的原始回执在内存重建无线观测，分页读取终端绑定或 AP。", s.environment, s.bound, "wireless.observation/1", []string{"bindings", "aps"}, reproject)
}

func reproject(ctx context.Context, req replay.Request) (replay.Page[projectedRow], error) {
	var page replay.Page[projectedRow]
	if req.Member.Device.Platform != h3c.Platform {
		page.Gaps = []string{"unsupported_controller"}
		return page, nil
	}
	p, err := observation.Project(ctx, req.Member.Capture)
	if err != nil {
		return page, err
	}
	steps, ok := wire.ReceiptSteps(&req.Member.Receipt, req.Proofs())
	if !ok || p.ValidateContext(ctx, req.Member.Capture.Host, steps) != nil {
		if err := ctx.Err(); err != nil {
			return page, err
		}
		page.Gaps = []string{"projection_unverified"}
		return page, nil
	}
	for _, n := range p.Positions() {
		if id, ok := req.Reference(n); ok {
			page.Evidence = append(page.Evidence, id)
		}
	}
	if !p.Complete {
		page.Gaps = append(page.Gaps, "projection_incomplete")
	}
	if req.Table == "aps" {
		for _, a := range p.Snapshot.APs {
			if err := ctx.Err(); err != nil {
				return replay.Page[projectedRow]{}, err
			}
			page.Add(req, projectedRow{MAC: a.MAC, IP: a.IP, State: publicAPState(wireless.APState(a.State))})
		}
	} else {
		for _, v := range p.Snapshot.Bindings {
			if err := ctx.Err(); err != nil {
				return replay.Page[projectedRow]{}, err
			}
			page.Add(req, projectedRow{MAC: v.MAC, IP: v.IP, VLAN: v.VLAN, BSSID: v.BSSID, Radio: v.Radio})
		}
	}
	return page, nil
}
