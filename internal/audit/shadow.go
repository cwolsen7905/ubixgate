package audit

import (
	"bufio"
	"encoding/json"
	"io"
	"time"
)

// Shadow sums up what shadow rules matched in one or more audit logs.
type Shadow struct {
	Records     int       // records read, after Since
	Skipped     int       // lines that are not audit records, such as a pod's own log lines
	Old         int       // records that name only the first rule to match (before shadow_rules)
	First, Last time.Time // the records' time span
	Rules       map[string]*ShadowHits
	Since       time.Time // when set, older records are left out
}

// ShadowHits is one shadow rule's matches. Blocks counts the matched calls that were
// allowed, by who made them and to which tool: what enforcing the rule would change. The
// other matches were refused by another rule anyway.
type ShadowHits struct {
	Matches int
	Last    time.Time
	Blocks  map[Caller]int
}

// Caller is a user and the tool they called.
type Caller struct{ User, Tool string }

// Read adds a log's records.
func (s *Shadow) Read(r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	for sc.Scan() {
		var rec Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil || rec.RequestID == "" || rec.Decision == "" {
			s.Skipped++
			continue
		}
		if rec.Time.Before(s.Since) {
			continue
		}
		s.Records++
		if s.First.IsZero() || rec.Time.Before(s.First) {
			s.First = rec.Time
		}
		if rec.Time.After(s.Last) {
			s.Last = rec.Time
		}
		rules := rec.ShadowRules
		if len(rules) == 0 && rec.ShadowRule != "" {
			rules = []string{rec.ShadowRule}
			s.Old++
		}
		for _, name := range rules {
			h := s.Rules[name]
			if h == nil {
				h = &ShadowHits{Blocks: map[Caller]int{}}
				s.Rules[name] = h
			}
			h.Matches++
			if rec.Time.After(h.Last) {
				h.Last = rec.Time
			}
			if rec.Decision == "allow" {
				h.Blocks[Caller{rec.User, rec.Tool}]++
			}
		}
	}
	return sc.Err()
}
