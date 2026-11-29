package main

import "encoding/json"

// MarshalJSON keeps an empty tunnel collection as [] rather than null.
// The dashboard treats tunnels as an array when rendering profile counts.
func (p Profile) MarshalJSON() ([]byte, error) {
	type profileJSON Profile
	normalized := profileJSON(p)
	if normalized.Tunnels == nil {
		normalized.Tunnels = []Tunnel{}
	}
	return json.Marshal(normalized)
}
