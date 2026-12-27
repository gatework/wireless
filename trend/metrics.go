package trend

import (
	"slices"

	"github.com/gatework/wireless/quality"
)

const (
	weakRSSI  = 20
	busyUsage = 70
)

type counters struct {
	Metrics
	counts []int
	lastID string
	scores [101]int
	total  int
}

func (c *counters) sample(id string) {
	if id != c.lastID {
		c.lastID = id
		c.counts = append(c.counts, 0)
	}
}

func (c *counters) client(id string, rssi, total int, grade quality.Grade) {
	c.sample(id)
	c.counts[len(c.counts)-1]++
	c.Stations++
	if rssi > 0 {
		c.RSSISamples++
		if rssi < weakRSSI {
			c.Weak++
		}
	}
	if grade != quality.GradeUnknown {
		c.Scored++
		c.total += total
		c.scores[total]++
		if grade == quality.GradeFair || grade == quality.GradePoor {
			c.Poor++
		}
	}
}

func (c *counters) radio(usage, load, busyClients int, paired bool) {
	c.Measured++
	if usage >= busyUsage {
		c.Busy++
	}
	if paired {
		c.LoadSamples++
		if usage >= busyUsage && load >= busyClients {
			c.Congested++
		}
	}
}

func ratio(n, d int) *float64 {
	if d == 0 {
		return nil
	}
	v := 100 * float64(n) / float64(d)
	return &v
}

func (c *counters) metrics(infer bool) Metrics {
	m := c.Metrics
	if !infer {
		m.Roams, m.InterAC, m.Reassociations, m.PingPong = 0, 0, 0, 0
		m.StationHours = 0
	}
	m.Samples = len(c.counts)
	if n := m.Samples; n > 0 {
		values := slices.Clone(c.counts)
		slices.Sort(values)
		peak, p95 := values[n-1], values[(95*n-1)/100]
		m.Peak, m.P95 = &peak, &p95
	} else {
		m.Reasons = append(m.Reasons, "no_client_samples")
	}
	if m.Scored > 0 {
		mean := float64(c.total) / float64(m.Scored)
		m.MeanQuality = &mean
		remaining := (m.Scored + 9) / 10
		for v, n := range c.scores {
			remaining -= n
			if remaining <= 0 {
				m.P10 = &v
				break
			}
		}
	}
	m.WeakPercent = ratio(m.Weak, m.RSSISamples)
	m.PoorPercent = ratio(m.Poor, m.Scored)
	m.BusyPercent = ratio(m.Busy, m.Measured)
	m.CongestedPercent = ratio(m.Congested, m.LoadSamples)
	if m.StationHours > 0 {
		rate := 100 * float64(m.Roams+m.InterAC) / m.StationHours
		m.RoamRate = &rate
	} else {
		m.Reasons = append(m.Reasons, "insufficient_track")
	}
	if m.RSSISamples == 0 {
		m.Reasons = append(m.Reasons, "no_rssi")
	}
	if m.Measured == 0 {
		m.Reasons = append(m.Reasons, "no_radio_measurements")
	} else if m.LoadSamples == 0 {
		m.Reasons = append(m.Reasons, "no_paired_load")
	}
	return m
}
