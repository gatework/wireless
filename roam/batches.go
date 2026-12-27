package roam

import (
	"context"

	"github.com/gatework/wireless"
)

// Batch describes exactly the controllers that produced new client tables.
// Empty complete tables disprove continuity on that controller. A failed
// table cannot disprove an association, but prevents movement inference.
type Batch struct {
	Complete map[string]bool
	Clients  []Observation
	Gap      bool
}

// AnalyzeBatches retains one association per station and the resulting
// events. Never order competing claims within an acquisition by poll time.
func (p Params) AnalyzeBatches(ctx context.Context, scan func(func(Batch) error) error) ([]Track, error) {
	stations := map[wireless.MAC]*trackBuilder{}
	claims := map[wireless.MAC]int{}
	err := scan(func(batch Batch) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		clear(claims)
		for _, o := range batch.Clients {
			claims[o.MAC]++
		}
		for mac, b := range stations {
			if batch.Gap || claims[mac] == 0 && batch.Complete[b.last.DeviceKey] {
				b.broken = true
			}
			if batch.Gap {
				b.track.Insufficient = true
			}
		}
		for _, o := range batch.Clients {
			if err := ctx.Err(); err != nil {
				return err
			}
			b := stations[o.MAC]
			if b == nil {
				b = new(trackBuilder)
				stations[o.MAC] = b
			}
			if claims[o.MAC] > 1 || batch.Gap || o.At.Before(b.last.At) {
				b.track.Insufficient = true
				o.Incomplete = true
			}
			b.add(p, o)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]Track, 0, len(stations))
	for _, b := range stations {
		out = append(out, b.finish(p))
	}
	sortTracks(out)
	return out, ctx.Err()
}
