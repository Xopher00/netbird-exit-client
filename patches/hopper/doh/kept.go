package doh

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// EnvKept names the file that keeps each name's last good answer across restarts. When every resolver fails, as on a
// network that blocks them, a name is still reached at its last addresses with its last ECH key; a server whose key
// changed sends the new one with its refusal, and that is kept too. Unset, nothing is kept.
const EnvKept = "NB_DOH_CACHE"

// keptFor is how long a kept answer serves before the resolvers are asked again.
const keptFor = time.Minute

type keptEntry struct {
	IPs []string `json:"ips"`
	ECH []byte   `json:"ech,omitempty"`
}

var (
	keptMu   sync.Mutex
	kept     map[string]keptEntry
	keptPath string
)

// loadKept reads the file once per path; keptMu is held.
func loadKept() string {
	path := os.Getenv(EnvKept)
	if path != keptPath || kept == nil {
		keptPath, kept = path, map[string]keptEntry{}
		if raw, err := os.ReadFile(path); path != "" && err == nil {
			_ = json.Unmarshal(raw, &kept)
		}
	}
	return path
}

// keep stores host's answer and writes the file, replacing it whole so a crash never leaves half of it.
func keep(host string, e Entry) {
	keptMu.Lock()
	defer keptMu.Unlock()
	path := loadKept()
	if path == "" {
		return
	}
	kept[host] = keptEntry{IPs: e.IPs, ECH: e.ECH}
	raw, err := json.Marshal(kept)
	if err != nil {
		return
	}
	if os.WriteFile(path+".new", raw, 0o600) == nil {
		_ = os.Rename(path+".new", path)
	}
}

// keptEntryOf is host's last good answer, for when the resolvers give none.
func keptEntryOf(host string) (Entry, bool) {
	keptMu.Lock()
	defer keptMu.Unlock()
	if loadKept() == "" {
		return Entry{}, false
	}
	k, ok := kept[host]
	if !ok || len(k.IPs) == 0 {
		return Entry{}, false
	}
	return Entry{IPs: k.IPs, ECH: k.ECH, until: time.Now().Add(keptFor)}, true
}
