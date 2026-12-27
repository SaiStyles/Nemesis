// Zero-dependency single-file Antithesis-style Property Assertions SDK for Go.
// Copy into any Go package. No-op in production when NEMESIS_ASSERTIONS_FILE is unset.
package nemesisassert

import (
	"encoding/json"
	"math"
	"os"
	"sync"
)

const maxLineBytes = 3800

var (
	pathOnce sync.Once
	propPath string
)

func assertionsPath() string {
	pathOnce.Do(func() {
		propPath = os.Getenv("NEMESIS_ASSERTIONS_FILE")
	})
	return propPath
}

type propEvent struct {
	V        int            `json:"v"`
	ID       string         `json:"id,omitempty"`
	Kind     string         `json:"kind"`
	Cond     *bool          `json:"cond,omitempty"`
	Guidance *float64       `json:"guidance,omitempty"`
	Loc      string         `json:"loc,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
}

type catalogDecl struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

type catalogEvent struct {
	V            int           `json:"v"`
	Kind         string        `json:"kind"`
	Declarations []catalogDecl `json:"declarations"`
}

func writeJSONLine(v any) {
	p := assertionsPath()
	if p == "" {
		return
	}
	b, err := json.Marshal(v)
	if err != nil || len(b) > maxLineBytes {
		return
	}
	b = append(b, '\n')
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o666)
	if err != nil {
		return
	}
	_, _ = f.Write(b)
	_ = f.Close()
}

func DeclareCatalog(decls [][2]string) {
	if assertionsPath() == "" || len(decls) == 0 {
		return
	}
	items := make([]catalogDecl, 0, len(decls))
	for _, d := range decls {
		items = append(items, catalogDecl{ID: d[0], Kind: d[1]})
	}
	writeJSONLine(catalogEvent{V: 1, Kind: "catalog", Declarations: items})
}

func Always(id string, cond bool, loc string, details map[string]any) {
	writeJSONLine(propEvent{V: 1, ID: id, Kind: "always", Cond: &cond, Loc: loc, Details: details})
}

func AlwaysOrUnreachable(id string, cond bool, loc string, details map[string]any) {
	writeJSONLine(propEvent{V: 1, ID: id, Kind: "always_or_unreachable", Cond: &cond, Loc: loc, Details: details})
}

func Sometimes(id string, cond bool, loc string, details map[string]any) {
	writeJSONLine(propEvent{V: 1, ID: id, Kind: "sometimes", Cond: &cond, Loc: loc, Details: details})
}

func SometimesGreaterThan(id string, lhs, rhs float64, loc string) {
	cond := lhs > rhs
	dist := 0.0
	if !cond {
		dist = math.Max(0.0, rhs-lhs)
	}
	writeJSONLine(propEvent{V: 1, ID: id, Kind: "sometimes", Cond: &cond, Guidance: &dist, Loc: loc})
}

func Reachable(id string, loc string) {
	writeJSONLine(propEvent{V: 1, ID: id, Kind: "reachable", Loc: loc})
}

func Unreachable(id string, loc string, details map[string]any) {
	writeJSONLine(propEvent{V: 1, ID: id, Kind: "unreachable", Loc: loc, Details: details})
}
