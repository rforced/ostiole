package loganalysis

import (
	"cmp"
	"container/heap"
	"hash/fnv"
	"slices"
	"strings"
	"unicode/utf8"

	"ostiole/internal/ai/propose"
)

const (
	// maxTopKKeys caps unique keys tracked per Space-Saving dimension so a
	// random-IP or random-path flood keeps memory and CPU strictly bounded.
	maxTopKKeys = 2048
	// maxDistinctCap bounds pointer-free distinct slices attached to a key.
	maxDistinctCap = 64
)

type topKSlot[K comparable, V any] struct {
	key   K
	est   int
	exact int
	aux   V
	index int
}

type slotHeap[K comparable, V any] []*topKSlot[K, V]

func (h slotHeap[K, V]) Len() int           { return len(h) }
func (h slotHeap[K, V]) Less(i, j int) bool { return h[i].est < h[j].est }
func (h slotHeap[K, V]) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *slotHeap[K, V]) Push(x any) {
	s := x.(*topKSlot[K, V])
	s.index = len(*h)
	*h = append(*h, s)
}
func (h *slotHeap[K, V]) Pop() any {
	old := *h
	n := len(old)
	s := old[n-1]
	old[n-1] = nil
	s.index = -1
	*h = old[:n-1]
	return s
}

// topK is an O(log K) indexed min-heap Space-Saving counter. est orders heap
// eviction so heavy hitters survive random floods; exact tracks the true count
// observed while the slot holds key and is reset to 1 (along with a zeroed aux)
// whenever a slot is evicted.
type topK[K comparable, V any] struct {
	limit int
	pos   map[K]*topKSlot[K, V]
	h     slotHeap[K, V]
}

func newTopK[K comparable, V any](limit int) *topK[K, V] {
	if limit <= 0 {
		limit = maxTopKKeys
	}
	return &topK[K, V]{
		limit: limit,
		pos:   make(map[K]*topKSlot[K, V], min(limit, 64)),
		h:     make(slotHeap[K, V], 0, min(limit, 64)),
	}
}

// Add increments key and returns a pointer to its auxiliary payload. On
// eviction, the recycled slot's exact count resets to 1 and aux is zeroed so
// state from the evicted key never leaks onto key.
func (t *topK[K, V]) Add(key K) *V {
	if s, ok := t.pos[key]; ok {
		s.est++
		s.exact++
		heap.Fix(&t.h, s.index)
		return &s.aux
	}
	if len(t.h) < t.limit {
		s := &topKSlot[K, V]{key: key, est: 1, exact: 1}
		t.pos[key] = s
		heap.Push(&t.h, s)
		return &s.aux
	}
	minSlot := t.h[0]
	delete(t.pos, minSlot.key)
	var zero V
	minSlot.key = key
	minSlot.est++
	minSlot.exact = 1
	minSlot.aux = zero
	t.pos[key] = minSlot
	heap.Fix(&t.h, 0)
	return &minSlot.aux
}

// Get returns the tracked slot for key, or nil if not tracked.
func (t *topK[K, V]) Get(key K) *topKSlot[K, V] {
	return t.pos[key]
}

// Top returns up to n slots sorted by exact count descending (tie-broken by key).
func (t *topK[K, V]) Top(n int, lessKey func(a, b K) int) []*topKSlot[K, V] {
	if len(t.h) == 0 || n <= 0 {
		return nil
	}
	out := make([]*topKSlot[K, V], len(t.h))
	copy(out, t.h)
	slices.SortFunc(out, func(a, b *topKSlot[K, V]) int {
		return cmp.Or(cmp.Compare(b.exact, a.exact), lessKey(a.key, b.key))
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// distinctU16 is a compact, pointer-free set of up to maxDistinctCap uint16 values.
type distinctU16 struct {
	vals []uint16
}

func (d *distinctU16) add(v uint16) {
	if len(d.vals) >= maxDistinctCap || slices.Contains(d.vals, v) {
		return
	}
	d.vals = append(d.vals, v)
}

func (d *distinctU16) count() int { return len(d.vals) }

// distinctU64 is a compact, pointer-free set of up to maxDistinctCap FNV-1a hashes.
type distinctU64 struct {
	vals []uint64
}

func (d *distinctU64) addString(s string) {
	if len(d.vals) >= maxDistinctCap {
		return
	}
	h := fnv64a(s)
	if slices.Contains(d.vals, h) {
		return
	}
	d.vals = append(d.vals, h)
}

func (d *distinctU64) count() int { return len(d.vals) }

func fnv64a(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// cleanCap strips control/format characters via propose.Clean, trims to maxRunes,
// and clones the string so slices never retain large scanner backing buffers.
func cleanCap(s string, maxRunes int) string {
	s = propose.Clean(s, false)
	if s == "" {
		return ""
	}
	if maxRunes > 0 && utf8.RuneCountInString(s) > maxRunes {
		s = strings.TrimSpace(string([]rune(s)[:maxRunes]))
	}
	return strings.Clone(s)
}

// smallTagCount tracks a tiny bounded list of sub-tags (e.g. top kinds/ports/sites
// on a single IP) using a flat slice instead of a per-IP Go map.
type tagCount struct {
	tag   string
	count int
}

func addTag(list *[]tagCount, tag string, capTags int) {
	if tag == "" {
		return
	}
	for i := range *list {
		if (*list)[i].tag == tag {
			(*list)[i].count++
			return
		}
	}
	if len(*list) < capTags {
		*list = append(*list, tagCount{tag: tag, count: 1})
	}
}

func topTags(list []tagCount, n int) []string {
	if len(list) == 0 {
		return nil
	}
	cp := slices.Clone(list)
	slices.SortFunc(cp, func(a, b tagCount) int {
		return cmp.Or(cmp.Compare(b.count, a.count), strings.Compare(a.tag, b.tag))
	})
	if len(cp) > n {
		cp = cp[:n]
	}
	out := make([]string, len(cp))
	for i, tc := range cp {
		out[i] = tc.tag
	}
	return out
}

type intCount struct {
	id    int
	count int
}

func addIntTag(list *[]intCount, id int, capTags int) {
	if id == 0 {
		return
	}
	for i := range *list {
		if (*list)[i].id == id {
			(*list)[i].count++
			return
		}
	}
	if len(*list) < capTags {
		*list = append(*list, intCount{id: id, count: 1})
	}
}

func topIntTags(list []intCount, n int) []int {
	if len(list) == 0 {
		return nil
	}
	cp := slices.Clone(list)
	slices.SortFunc(cp, func(a, b intCount) int {
		return cmp.Or(cmp.Compare(b.count, a.count), cmp.Compare(a.id, b.id))
	})
	if len(cp) > n {
		cp = cp[:n]
	}
	out := make([]int, len(cp))
	for i, ic := range cp {
		out[i] = ic.id
	}
	return out
}
