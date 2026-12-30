package wireless

// ServingRadios indexes one controller's inventory and client load. Keep it
// local to the snapshot that owns the AP and radio records. A client-only
// sample can establish peer load without claiming inventory attributes.
type ServingRadios struct {
	aps      map[string]*AccessPoint
	ids      map[string]int
	clients  map[string]int
	loads    map[radioKey]RadioLoad
	conflict map[string]bool
}

type radioKey struct {
	ap string
	id int
}

// NewServingRadios indexes the original AP records. Duplicate AP names,
// AP identifiers or radio identifiers cannot establish unique load.
func NewServingRadios(aps []AccessPoint) *ServingRadios {
	r := &ServingRadios{
		aps: make(map[string]*AccessPoint, len(aps)), ids: map[string]int{},
		clients: map[string]int{}, loads: map[radioKey]RadioLoad{}, conflict: map[string]bool{},
	}
	names := make(map[int]string, len(aps))
	for i := range aps {
		ap := &aps[i]
		if ap.ID > 0 {
			if name, seen := names[ap.ID]; seen {
				r.conflict[name], r.conflict[ap.Name] = true, true
				r.aps[name] = nil
			} else {
				names[ap.ID] = ap.Name
			}
		}
		if _, found := r.aps[ap.Name]; found || ap.Name == "" || r.conflict[ap.Name] || ap.AmbiguousRadios() {
			r.aps[ap.Name] = nil
			r.conflict[ap.Name] = true
			continue
		}
		r.aps[ap.Name] = ap
		r.ids[ap.Name] = ap.ID
	}
	return r
}

// Add includes one client in its serving AP and radio totals. A mismatched
// ID can signal AP replacement. Neither the old nor the new load is known.
func (r *ServingRadios) Add(c *Client) {
	if c.APName == "" {
		return
	}
	if different(r.ids[c.APName], c.APID) {
		r.conflict[c.APName] = true
	} else if c.APID != 0 {
		r.ids[c.APName] = c.APID
	}
	if r.conflict[c.APName] {
		return
	}
	r.clients[c.APName]++
	if c.RadioID == 0 {
		return
	}
	key := radioKey{c.APName, c.RadioID}
	load := r.loads[key]
	load.Clients++
	load.RxKbps += c.RxKbps
	load.TxKbps += c.TxKbps
	r.loads[key] = load
}

// HasAP reports whether the inventory supplied exactly one AP with this
// name. A client can conflict with that AP without invalidating the AP's
// own measurements. Use Conflicting before binding a client or load.
func (r *ServingRadios) HasAP(name string) bool {
	return r != nil && r.aps[name] != nil
}

// Conflicting reports a non-unique AP, changed AP identifier or ambiguous radio inventory.
func (r *ServingRadios) Conflicting(ap string) bool {
	return r.conflict[ap]
}

// Load returns the measured peer load. A conflicting identity cannot
// establish that the radio was idle.
func (r *ServingRadios) Load(ap string, id int) (RadioLoad, bool) {
	if r == nil || ap == "" || id == 0 || r.conflict[ap] {
		return RadioLoad{}, false
	}
	if inventory := r.aps[ap]; inventory != nil {
		if _, ok := inventory.Radio(id); !ok {
			return RadioLoad{}, false
		}
	}
	return r.loads[radioKey{ap, id}], true
}

// Bind assigns compatible inventory and, for complete client samples,
// load evidence to a station view. Raw client fields remain available.
func (r *ServingRadios) Bind(v *ClientView, complete bool) {
	c := v.Client
	v.AP, v.Radio, v.RadioLoad = nil, nil, RadioLoad{}
	v.APVerified = false
	ap := r.aps[c.APName]
	v.APConflict = r.conflict[c.APName] || ap != nil && different(ap.ID, c.APID)
	if v.APConflict {
		return
	}
	if ap != nil {
		v.AP = ap
		v.Radio, _ = ap.Radio(c.RadioID)
	}
	if complete {
		v.RadioLoad, _ = r.Load(c.APName, c.RadioID)
	}
}
