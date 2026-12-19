package explain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"

	"ostiole/internal/ai/propose"
	"ostiole/internal/model"
	"ostiole/internal/rulecheck"
)

// The caps of a draft's subject: the full ones, and the ones sent when the
// context text is still over propose.MaxContext after every cut.
const (
	maxChanges   = 100
	smallChanges = 20
	maxRisks     = 50
	smallRisks   = 20
	maxRiskName  = 64
	maxRiskText  = 300
)

// ErrNothingToExplain is a draft whose only changes are values that never leave
// the router, such as a password or a key.
var ErrNothingToExplain = errors.New("explain: the draft changes nothing that can be sent")

// The kinds of change a draft's subject holds.
const (
	changeRowAdded   = "row added"
	changeRowRemoved = "row removed"
	changeChanged    = "changed"
	changeOrder      = "order"
)

// change is one line of part 1. A row added or removed goes whole; a value
// that changed goes with its old and new value; a list of values goes as the
// values added and removed; an order goes as the rows whose neighbour above
// changed.
type change struct {
	In      string         `json:"in"`
	ID      string         `json:"id,omitempty"`
	Zone    string         `json:"zone,omitempty"`
	Change  string         `json:"change"`
	Field   string         `json:"field,omitempty"`
	Old     any            `json:"old,omitempty"`
	New     any            `json:"new,omitempty"`
	Added   []string       `json:"values added,omitempty"`
	Removed []string       `json:"values removed,omitempty"`
	Row     map[string]any `json:"row,omitempty"`
	IDs     []string       `json:"ids,omitempty"`
	LeftOut map[string]int `json:"left out,omitempty"`
}

// risk is one risk of the draft, as part 3 holds it: the item and the codes it
// has, and one fixed sentence that names the item by its id or name only.
type risk struct {
	Kind  string   `json:"kind"`
	ID    string   `json:"id,omitempty"`
	Zone  string   `json:"zone,omitempty"`
	Codes []string `json:"codes"`
	Text  string   `json:"text"`
}

type draftSubject struct {
	Changes  []change       `json:"changes"`
	Sections map[string]int `json:"sections"`
	Risks    []risk         `json:"risks"`
	LeftOut  map[string]int `json:"left out,omitempty"`
}

// convertRisks copies rulecheck risks into part 3's wire shape.
func convertRisks(in []rulecheck.Risk) []risk {
	var out []risk
	for _, r := range in {
		out = append(out, risk{Kind: r.Kind, ID: r.ID, Zone: r.Zone, Codes: r.Codes, Text: r.Text})
	}
	return out
}

// Draft builds the subject of an explanation of the draft against the saved
// configuration, in three parts: the changes in the view, with old and new
// values; how many settings changed in each part of the configuration; and the
// risks of the draft. At most 100 changes go (20 when overCap, the context text
// being still over propose.MaxContext), the rest as a count. A draft that
// changes nothing that can be sent is ErrNothingToExplain.
//
// Nothing here compares a raw configuration. The changes come from the view,
// which holds named fields only, the counts and the list URLs from the redacted
// configurations, of which only a section's name and a number go out, and the
// risks from DraftRisks, which compares redacted copies too.
func Draft(saved, draft *model.Config, overCap bool) (Subject, error) {
	if draft == nil {
		return Subject{}, ErrNothingToExplain
	}
	if saved == nil {
		saved = &model.Config{}
	}
	return DraftWithRisks(saved, draft, rulecheck.DraftRisks(saved, draft), overCap)
}

// DraftWithRisks builds the draft subject from risks rulecheck.DraftRisks found for this same saved and
// draft pair.
func DraftWithRisks(saved, draft *model.Config, risks []rulecheck.Risk, overCap bool) (Subject, error) {
	if draft == nil {
		return Subject{}, ErrNothingToExplain
	}
	if saved == nil {
		saved = &model.Config{}
	}
	return buildDraft(saved, draft, convertRisks(risks), overCap)
}

func buildDraft(saved, draft *model.Config, risks []risk, overCap bool) (Subject, error) {
	counts, err := sectionCounts(saved, draft)
	if err != nil {
		return Subject{}, err
	}
	was, now := viewParts(saved), viewParts(draft)
	cp := &comparer{}
	changes := append(cp.parts(was, now), listURLChanges(saved, draft, was, now)...)
	if len(changes) == 0 && len(counts) == 0 {
		return Subject{}, ErrNothingToExplain
	}

	limitChanges, limitRisks := maxChanges, maxRisks
	if overCap {
		limitChanges, limitRisks = smallChanges, smallRisks
	}
	cut := cp.cut
	left := map[string]int{}
	sub := draftSubject{Sections: counts, Risks: []risk{}}

	rows := riskRows(risks, &cut)
	named := map[string]bool{}
	for _, r := range rows {
		if key := riskKey(r); key != "" {
			named[key] = true
		}
	}
	slices.SortStableFunc(changes, func(a, b change) int {
		return changeRank(a, named) - changeRank(b, named)
	})
	if n := len(changes) - limitChanges; n > 0 {
		left["changes"] = n
		changes, cut = changes[:limitChanges], true
	}
	sub.Changes = changes
	if sub.Changes == nil {
		sub.Changes = []change{}
	}
	if n := len(rows) - limitRisks; n > 0 {
		left["risks"] = n
		rows, cut = rows[:limitRisks], true
	}
	sub.Risks = append(sub.Risks, rows...)
	if len(left) > 0 {
		sub.LeftOut = left
	}

	out := Subject{Text: compact(sub), Truncated: cut}
	if n := len(unreadRows(was).union(unreadRows(now))); n > 0 {
		out.Facts = []string{unreadRowsFact(n)}
	}
	return out, nil
}

// unreadRowsFact is the fixed sentence for a draft with rows that hold values
// that did not read: a change to one of them is not in the explanation.
func unreadRowsFact(n int) string {
	if n == 1 {
		return "1 row holds values that could not be read. A change to it is not in this explanation."
	}
	return fmt.Sprintf("%d rows hold values that could not be read. A change to one of them is not in this explanation.", n)
}

// riskCodes is the codes a risk can have, the worst first: the warnings, then
// the checks that read wide, then the notes.
var riskCodes = []string{
	rulecheck.CodeMayLockOut, rulecheck.CodeOpensWAN, rulecheck.CodeAnyToAny, rulecheck.CodeRouterItself, rulecheck.CodeCloses, rulecheck.CodeOpens,
}

func riskRank(r risk) int {
	rank := len(riskCodes)
	for _, c := range r.Codes {
		if i := slices.Index(riskCodes, c); i >= 0 {
			rank = min(rank, i)
		}
	}
	return rank
}

// riskRows are the risks, worst first and each bounded to one line, with the
// order the checks gave kept among equals.
func riskRows(in []risk, cut *bool) []risk {
	out := make([]risk, 0, len(in))
	for _, r := range in {
		r.Kind, r.ID, r.Zone = boundLine(r.Kind, maxRiskName, cut), boundLine(r.ID, maxRiskName, cut), boundLine(r.Zone, maxRiskName, cut)
		r.Text = boundLine(r.Text, maxRiskText, cut)
		codes := make([]string, 0, len(r.Codes))
		for _, c := range r.Codes {
			codes = append(codes, boundLine(c, maxRiskName, cut))
		}
		r.Codes = codes
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b risk) int { return riskRank(a) - riskRank(b) })
	return out
}

// changeSections is how part 1 is ranked after the changes to an item a risk
// names: rules, port forwards and NAT, then management, zones, interfaces, and
// the rest.
var changeSections = []string{
	"rules", "portForwards", "outboundNat", "outboundNat.rules", "oneToOneNat", "management", "zones", "interfaces",
}

func changeRank(c change, named map[string]bool) int {
	if named[changeKey(c)] {
		return 0
	}
	if i := slices.Index(changeSections, c.In); i >= 0 {
		return 1 + i
	}
	return 1 + len(changeSections)
}

// riskKey is where a risk's item shows up in part 1: the part of the view and
// the item's id there, or for a management port the field. A risk of an item
// the view does not hold, such as UPnP, has none.
func riskKey(r risk) string {
	if r.ID == "" {
		return ""
	}
	in := ""
	switch r.Kind {
	case rulecheck.KindRule:
		in = "rules"
	case rulecheck.KindPortForward:
		in = "portForwards"
	case rulecheck.KindOneToOne:
		in = "oneToOneNat"
	case rulecheck.KindZone:
		in = "zones"
	case rulecheck.KindInterface:
		in = "interfaces"
	case rulecheck.KindManagement:
		in = "management"
	default:
		// UPnP and the DNS and NTP services have no row in the view.
		return ""
	}
	return in + "\x00" + r.ID
}

// changeKey is riskKey's counterpart for a change.
func changeKey(c change) string {
	if c.ID != "" {
		return c.In + "\x00" + c.ID
	}
	return c.In + "\x00" + c.Field
}

// viewPart is one part of the view: a list of rows, or the fields of an
// object, which hold no rows.
type viewPart struct {
	in     string
	list   bool
	rows   []keyedRow
	fields map[string]any
}

// keyedRow is a row of the view with the key it pairs by across the two views:
// its id or name; a row with none, or one that another row has, is numbered.
type keyedRow struct {
	key, id string
	row     map[string]any
}

// viewParts is the view of cfg with the devices left out, as generic JSON. No
// lease, static mapping or host override can be in a change: the counts say
// that those settings changed.
func viewParts(cfg *model.Config) []viewPart {
	v := propose.View(cfg, nil)
	v.Devices, v.LeftOut = nil, nil
	// A view of strings, numbers and booleans always marshals.
	raw, _ := json.Marshal(v)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	_ = dec.Decode(&doc)

	var parts []viewPart
	for _, key := range slices.Sorted(maps.Keys(doc)) {
		switch val := doc[key].(type) {
		case []any:
			if rows, ok := keyRows(val); ok {
				parts = append(parts, viewPart{in: key, list: true, rows: rows})
				continue
			}
		case map[string]any:
			fields := map[string]any{}
			for k, x := range val {
				if list, ok := x.([]any); ok {
					if rows, ok := keyRows(list); ok {
						parts = append(parts, viewPart{in: key + "." + k, list: true, rows: rows})
						continue
					}
				}
				fields[k] = x
			}
			parts = append(parts, viewPart{in: key, fields: fields})
			continue
		}
		parts = append(parts, viewPart{in: key, fields: map[string]any{key: doc[key]}})
	}
	return parts
}

// keyRows reads a list of rows; ok is false when an element is no object.
func keyRows(list []any) (rows []keyedRow, ok bool) {
	seen := map[string]bool{}
	unnamed := 0
	for _, e := range list {
		row, isRow := e.(map[string]any)
		if !isRow {
			return nil, false
		}
		id, _ := row["id"].(string)
		if id == "" {
			id, _ = row["name"].(string)
		}
		key := id
		if id == "" || seen[id] {
			unnamed++
			key = "\x00" + strconv.Itoa(unnamed)
		}
		seen[key] = true
		rows = append(rows, keyedRow{key: key, id: id, row: row})
	}
	return rows, true
}

// listURLChanges notes an alias whose list URLs changed past their host. The
// view holds a URL as its host, so when an entry changed and its host did not,
// the views are equal there: the alias's URL entries are compared by host as
// the two redacted configurations have them, and a host on both sides with
// other URLs is a change with no value, whatever happened to the other hosts.
// A draft that rotates only a secret in a URL changes nothing here.
func listURLChanges(saved, draft *model.Config, was, now []viewPart) []change {
	byHost := func(cfg *model.Config) map[string]map[string][]string {
		out := map[string]map[string][]string{}
		for _, a := range cfg.Redacted().Aliases {
			for _, e := range a.Entries {
				if !model.IsURLEntry(e) {
					continue
				}
				if out[a.Name] == nil {
					out[a.Name] = map[string][]string{}
				}
				host := propose.ListHost(e)
				out[a.Name][host] = append(out[a.Name][host], e)
			}
		}
		return out
	}
	rows := func(parts []viewPart) map[string]bool {
		out := map[string]bool{}
		for _, p := range parts {
			if p.in != "aliases" {
				continue
			}
			for _, r := range p.rows {
				if r.id != "" {
					out[r.id] = true
				}
			}
		}
		return out
	}
	before, after := byHost(saved), byHost(draft)
	inWas, inNow := rows(was), rows(now)
	var out []change
	for _, a := range draft.Aliases {
		if !inWas[a.Name] || !inNow[a.Name] {
			continue
		}
		for host, urls := range after[a.Name] {
			old, both := before[a.Name][host]
			if !both {
				continue
			}
			if added, removed, _ := setDiff(toAny(old), toAny(urls)); len(added)+len(removed) > 0 {
				out = append(out, change{In: "aliases", ID: a.Name, Change: changeChanged, Field: "list URL"})
				break
			}
		}
	}
	return out
}

func toAny(list []string) []any {
	out := make([]any, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

// unreadSet is the rows of a view that hold values that did not read, by part
// and key.
type unreadSet map[string]bool

func (s unreadSet) union(o unreadSet) unreadSet {
	out := maps.Clone(s)
	maps.Copy(out, o)
	return out
}

func unreadRows(parts []viewPart) unreadSet {
	out := unreadSet{}
	lost := func(row map[string]any) bool {
		n, _ := row["unparsed"].(json.Number)
		v, _ := n.Int64()
		return v > 0
	}
	for _, p := range parts {
		if !p.list {
			if lost(p.fields) {
				out[p.in] = true
			}
			continue
		}
		for _, r := range p.rows {
			if lost(r.row) {
				out[p.in+"\x00"+r.key] = true
			}
		}
	}
	return out
}

// comparer collects the changes between two views and says whether a cap cut
// one of them.
type comparer struct {
	cut bool
}

func (c *comparer) parts(was, now []viewPart) []change {
	var out []change
	byName := map[string]viewPart{}
	for _, p := range was {
		byName[p.in] = p
	}
	seen := map[string]bool{}
	for _, p := range now {
		seen[p.in] = true
		out = append(out, c.part(byName[p.in], p)...)
	}
	for _, p := range was {
		if !seen[p.in] {
			out = append(out, c.part(p, viewPart{in: p.in, list: p.list})...)
		}
	}
	return out
}

func (c *comparer) part(was, now viewPart) []change {
	if !now.list {
		var out []change
		c.fields(&out, change{In: now.in, Change: changeChanged}, "", was.fields, now.fields)
		return out
	}
	var out []change
	byKey := map[string]keyedRow{}
	for _, r := range was.rows {
		byKey[r.key] = r
	}
	present := map[string]bool{}
	for _, r := range now.rows {
		present[r.key] = true
		old, found := byKey[r.key]
		if !found {
			out = append(out, c.wholeRow(now.in, changeRowAdded, r))
			continue
		}
		c.fields(&out, change{In: now.in, ID: r.id, Change: changeChanged}, "", old.row, r.row)
	}
	for _, r := range was.rows {
		if !present[r.key] {
			out = append(out, c.wholeRow(now.in, changeRowRemoved, r))
		}
	}
	return append(out, c.orders(now.in, was.rows, now.rows)...)
}

func (c *comparer) wholeRow(in, kind string, r keyedRow) change {
	left := map[string]int{}
	row, _ := capDoc(r.row, "", left).(map[string]any)
	ch := change{In: in, ID: r.id, Change: kind, Row: row}
	if len(left) > 0 {
		ch.LeftOut, c.cut = left, true
	}
	return ch
}

// capDoc is a copy of v with every list cut to maxListValues values, and how
// many it left out of each, by path.
func capDoc(v any, path string, left map[string]int) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = capDoc(x, dotted(path, k), left)
		}
		return out
	case []any:
		if n := len(t) - maxListValues; n > 0 {
			left[path] += n
			t = t[:maxListValues]
		}
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = capDoc(x, path, left)
		}
		return out
	}
	return v
}

func dotted(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// fields compares two objects field by field. Every list of plain strings is a
// set, whatever its field: the values added and removed make one change, not
// one per position.
func (c *comparer) fields(out *[]change, base change, path string, was, now map[string]any) {
	keys := map[string]bool{}
	for k := range was {
		keys[k] = true
	}
	for k := range now {
		keys[k] = true
	}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		x, y := was[k], now[k]
		field := dotted(path, k)
		xm, xIsMap := x.(map[string]any)
		ym, yIsMap := y.(map[string]any)
		xl, xIsList := x.([]any)
		yl, yIsList := y.([]any)
		ch := base
		ch.Field = field
		switch {
		case (xIsMap || x == nil) && (yIsMap || y == nil) && (xIsMap || yIsMap):
			c.fields(out, base, field, xm, ym)
		case (xIsList || x == nil) && (yIsList || y == nil) && (xIsList || yIsList):
			if added, removed, ok := setDiff(xl, yl); ok {
				if len(added)+len(removed) > 0 {
					*out = append(*out, c.setChange(ch, added, removed))
				}
			} else if !reflect.DeepEqual(xl, yl) {
				*out = append(*out, ch)
			}
		case reflect.DeepEqual(x, y):
		case xIsMap || yIsMap || xIsList || yIsList:
			*out = append(*out, ch)
		default:
			ch.Old, ch.New = x, y
			*out = append(*out, ch)
		}
	}
}

// setDiff is the strings in b and not in a, and the strings in a and not in b,
// sorted. ok is false when a list holds a value that is no string.
func setDiff(a, b []any) (added, removed []string, ok bool) {
	set := func(list []any) (map[string]bool, bool) {
		out := map[string]bool{}
		for _, e := range list {
			s, isString := e.(string)
			if !isString {
				return nil, false
			}
			out[s] = true
		}
		return out, true
	}
	sa, okA := set(a)
	sb, okB := set(b)
	if !okA || !okB {
		return nil, nil, false
	}
	for s := range sb {
		if !sa[s] {
			added = append(added, s)
		}
	}
	for s := range sa {
		if !sb[s] {
			removed = append(removed, s)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed, true
}

func (c *comparer) setChange(ch change, added, removed []string) change {
	left := map[string]int{}
	if n := len(added) - maxListValues; n > 0 {
		left["values added"], added = n, added[:maxListValues]
	}
	if n := len(removed) - maxListValues; n > 0 {
		left["values removed"], removed = n, removed[:maxListValues]
	}
	if len(left) > 0 {
		ch.LeftOut, c.cut = left, true
	}
	ch.Added, ch.Removed = added, removed
	return ch
}

// orderMatters are the lists whose order is part of what they do: the first
// match decides.
var orderMatters = []string{"rules", "portForwards", "outboundNat.rules", "oneToOneNat"}

// orders gives one change per list whose rows came in another order, worked
// out from the two lists and not from a comparison that reports an order only
// when no row was added or removed. Of the ids on both sides, in each side's
// order, a row is listed when the row above it differs between the sides, so a
// row is not listed because a row above it was added or deleted. Rules go zone
// by zone.
func (c *comparer) orders(in string, was, now []keyedRow) []change {
	if !slices.Contains(orderMatters, in) {
		return nil
	}
	groups := func(rows []keyedRow) map[string][]string {
		out := map[string][]string{}
		for _, r := range rows {
			if r.id == "" {
				continue
			}
			zone := ""
			if in == "rules" {
				zone, _ = r.row["zone"].(string)
			}
			out[zone] = append(out[zone], r.id)
		}
		return out
	}
	before, after := groups(was), groups(now)
	var out []change
	for _, zone := range slices.Sorted(maps.Keys(after)) {
		ids := movedIDs(before[zone], after[zone])
		if len(ids) == 0 {
			continue
		}
		ch := change{In: in, Zone: zone, Change: changeOrder, IDs: ids}
		if n := len(ids) - maxListValues; n > 0 {
			ch.IDs, ch.LeftOut, c.cut = ids[:maxListValues], map[string]int{"ids": n}, true
		}
		out = append(out, ch)
	}
	return out
}

// movedIDs is the ids of now, among those both lists hold, whose neighbour
// above is not the one it has in was.
func movedIDs(was, now []string) []string {
	both := func(list, other []string) []string {
		in := make(map[string]bool, len(other))
		for _, id := range other {
			in[id] = true
		}
		var out []string
		for _, id := range list {
			if in[id] {
				out = append(out, id)
			}
		}
		return out
	}
	above := func(list []string) map[string]string {
		out := make(map[string]string, len(list))
		for i, id := range list {
			if i > 0 {
				out[id] = list[i-1]
			}
		}
		return out
	}
	a, b := both(was, now), both(now, was)
	aboveA, aboveB := above(a), above(b)
	var out []string
	for _, id := range b {
		if aboveA[id] != aboveB[id] {
			out = append(out, id)
		}
	}
	return out
}
