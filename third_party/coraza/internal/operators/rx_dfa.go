// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.rx

// Changed by Ostiole: shared lock-free lazy DFA for @rx and binaryRX.

package operators

import (
	"encoding/binary"
	"math"
	"regexp/syntax"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	bsyntax "rsc.io/binaryregexp/syntax"
)

const (
	dfaChunkShift       = 5
	dfaChunkSize        = 1 << dfaChunkShift // 32 states per chunk
	dfaChunkMask        = dfaChunkSize - 1
	dfaMaxStatesCap     = 4096
	dfaMaxChunks        = dfaMaxStatesCap / dfaChunkSize
	dfaTableBaseBytes   = int64(1024 + 256) // dfaTable struct + chunk ptr array + start state
	dfaStateMetaBase    = int64(128)        // dfaState slot + map bucket/key overhead
	dfaMaxPatternBytes  = 256 << 10         // 256 KiB cap per pattern
	dfaMaxGlobalBytes   = 24 << 20          // 24 MiB process-wide cap
	dfaMaxMissesPerCall = 32
	dfaResetCooldown    = 60 * time.Second
	dfaMaxInsts         = 16384

	dfaTransUnknown uint32 = 0
	dfaTransMatch   uint32 = 1
	dfaTransDead    uint32 = 2
	dfaStateBase    uint32 = 3

	dfaEOFUnknown uint32 = 0
	dfaEOFNoMatch uint32 = 1
	dfaEOFMatch   uint32 = 2

	dfaPrevBegin   uint8 = 0
	dfaPrevOther   uint8 = 1
	dfaPrevWord    uint8 = 2
	dfaPrevNewline uint8 = 3
)

var (
	dfaGlobalBytes atomic.Int64
	dfaEpoch       = time.Now()
	dfaNowNano     = func() int64 { return int64(time.Since(dfaEpoch)) + 1 }
	dfaCooldown    = dfaResetCooldown
)

var dfaPrevRep = [4]rune{-1, ' ', 'a', '\n'}

type dfaOp uint8

const (
	dfaAlt dfaOp = iota
	dfaEmptyWidth
	dfaMatch
	dfaFail
	dfaNop
	dfaRune
	dfaRune1
	dfaRuneAny
	dfaRuneAnyNotNL
)

type dfaInst struct {
	op   dfaOp
	out  uint32
	arg  uint32
	rune []rune
}

func (in *dfaInst) matchRune(r rune) bool {
	switch in.op {
	case dfaRuneAny:
		return true
	case dfaRuneAnyNotNL:
		return r != '\n'
	case dfaRune1:
		return r == in.rune[0]
	case dfaRune:
		runes := in.rune
		switch len(runes) {
		case 0:
			return false
		case 1:
			r0 := runes[0]
			if r == r0 {
				return true
			}
			if syntax.Flags(in.arg)&syntax.FoldCase != 0 {
				for r1 := unicode.SimpleFold(r0); r1 != r0; r1 = unicode.SimpleFold(r1) {
					if r == r1 {
						return true
					}
				}
			}
			return false
		case 2:
			return r >= runes[0] && r <= runes[1]
		case 4, 6, 8:
			for j := 0; j < len(runes); j += 2 {
				if r < runes[j] {
					return false
				}
				if r <= runes[j+1] {
					return true
				}
			}
			return false
		default:
			lo, hi := 0, len(runes)/2
			for lo < hi {
				m := lo + (hi-lo)/2
				if runes[2*m] <= r {
					if r <= runes[2*m+1] {
						return true
					}
					lo = m + 1
				} else {
					hi = m
				}
			}
			return false
		}
	default:
		return false
	}
}

type dfaProg struct {
	inst     []dfaInst
	start    uint32
	anchored bool
}

type dfaState struct {
	pcs  []uint32
	prev uint8
}

// dfaAcct is allocated separately from dfaTable so runtime.AddCleanup can
// reference it without keeping dfaTable reachable.
type dfaAcct struct {
	bytes atomic.Int64
}

func releaseDFAAcct(acct *dfaAcct) {
	if n := acct.bytes.Swap(0); n > 0 {
		dfaGlobalBytes.Add(-n)
	}
}

func tryReserveGlobal(need int64) bool {
	for {
		cur := dfaGlobalBytes.Load()
		if cur+need > dfaMaxGlobalBytes {
			return false
		}
		if dfaGlobalBytes.CompareAndSwap(cur, cur+need) {
			return true
		}
	}
}

type dfaTable struct {
	chunks    [dfaMaxChunks]atomic.Pointer[[]atomic.Uint32]
	full      atomic.Bool
	acct      *dfaAcct
	states    []dfaState
	index     map[string]uint32
	numStates uint32
}

type rxDFA struct {
	prog       dfaProg
	bounds     []rune
	ascii      [128]uint16
	byteClass  *[256]uint16
	numClasses uint32
	stride     uint32
	chunkBytes int64

	table         atomic.Pointer[dfaTable]
	nextResetNano atomic.Int64

	mu      sync.Mutex
	mark    []uint32
	gen     uint32
	stack   []uint32
	out     []uint32
	nextPCs []uint32
	keyBuf  []byte
}

func dfaPrevClass(r rune) uint8 {
	switch {
	case r == '\n':
		return dfaPrevNewline
	case syntax.IsWordChar(r):
		return dfaPrevWord
	default:
		return dfaPrevOther
	}
}

func newRXDFA(data string, needByteClass bool) *rxDFA {
	prog, ok := compileStdDFAProg(data)
	if !ok {
		return nil
	}
	return buildRXDFA(prog, unicode.MaxRune, needByteClass)
}

func newBinaryRXDFA(data string) *rxDFA {
	prog, ok := compileBinaryDFAProg(data)
	if !ok {
		return nil
	}
	return buildRXDFA(prog, 255, true)
}

func compileStdDFAProg(data string) (dfaProg, bool) {
	re, err := syntax.Parse(data, syntax.Perl)
	if err != nil {
		return dfaProg{}, false
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return dfaProg{}, false
	}
	n := len(prog.Inst)
	if n == 0 || n > dfaMaxInsts || prog.Start < 0 || prog.Start >= n {
		return dfaProg{}, false
	}
	out := make([]dfaInst, n)
	limit := uint32(n)
	for i := range prog.Inst {
		in := &prog.Inst[i]
		di := dfaInst{out: in.Out, arg: in.Arg, rune: in.Rune}
		switch in.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			di.op = dfaAlt
			if di.out >= limit || di.arg >= limit {
				return dfaProg{}, false
			}
		case syntax.InstEmptyWidth:
			di.op = dfaEmptyWidth
			if di.out >= limit {
				return dfaProg{}, false
			}
		case syntax.InstMatch:
			di.op = dfaMatch
		case syntax.InstFail:
			di.op = dfaFail
		case syntax.InstCapture, syntax.InstNop:
			di.op = dfaNop
			if di.out >= limit {
				return dfaProg{}, false
			}
		case syntax.InstRune:
			di.op = dfaRune
			if di.out >= limit || (len(di.rune) > 1 && len(di.rune)%2 != 0) {
				return dfaProg{}, false
			}
		case syntax.InstRune1:
			di.op = dfaRune1
			if di.out >= limit || !(len(di.rune) == 1 || (len(di.rune) == 2 && di.rune[0] == di.rune[1])) {
				return dfaProg{}, false
			}
		case syntax.InstRuneAny:
			di.op = dfaRuneAny
			if di.out >= limit {
				return dfaProg{}, false
			}
		case syntax.InstRuneAnyNotNL:
			di.op = dfaRuneAnyNotNL
			if di.out >= limit {
				return dfaProg{}, false
			}
		default:
			return dfaProg{}, false
		}
		out[i] = di
	}
	return dfaProg{
		inst:     out,
		start:    uint32(prog.Start),
		anchored: prog.StartCond()&syntax.EmptyBeginText != 0,
	}, true
}

func compileBinaryDFAProg(data string) (dfaProg, bool) {
	re, err := bsyntax.Parse(data, bsyntax.Perl)
	if err != nil {
		return dfaProg{}, false
	}
	prog, err := bsyntax.Compile(re.Simplify())
	if err != nil {
		return dfaProg{}, false
	}
	n := len(prog.Inst)
	if n == 0 || n > dfaMaxInsts || prog.Start < 0 || prog.Start >= n {
		return dfaProg{}, false
	}
	out := make([]dfaInst, n)
	limit := uint32(n)
	for i := range prog.Inst {
		in := &prog.Inst[i]
		di := dfaInst{out: in.Out, arg: in.Arg, rune: in.Rune}
		switch in.Op {
		case bsyntax.InstAlt, bsyntax.InstAltMatch:
			di.op = dfaAlt
			if di.out >= limit || di.arg >= limit {
				return dfaProg{}, false
			}
		case bsyntax.InstEmptyWidth:
			di.op = dfaEmptyWidth
			if di.out >= limit {
				return dfaProg{}, false
			}
		case bsyntax.InstMatch:
			di.op = dfaMatch
		case bsyntax.InstFail:
			di.op = dfaFail
		case bsyntax.InstCapture, bsyntax.InstNop:
			di.op = dfaNop
			if di.out >= limit {
				return dfaProg{}, false
			}
		case bsyntax.InstRune:
			di.op = dfaRune
			if di.out >= limit || (len(di.rune) > 1 && len(di.rune)%2 != 0) {
				return dfaProg{}, false
			}
		case bsyntax.InstRune1:
			di.op = dfaRune1
			if di.out >= limit || !(len(di.rune) == 1 || (len(di.rune) == 2 && di.rune[0] == di.rune[1])) {
				return dfaProg{}, false
			}
		case bsyntax.InstRuneAny:
			di.op = dfaRuneAny
			if di.out >= limit {
				return dfaProg{}, false
			}
		case bsyntax.InstRuneAnyNotNL:
			di.op = dfaRuneAnyNotNL
			if di.out >= limit {
				return dfaProg{}, false
			}
		default:
			return dfaProg{}, false
		}
		out[i] = di
	}
	return dfaProg{
		inst:     out,
		start:    uint32(prog.Start),
		anchored: prog.StartCond()&bsyntax.EmptyBeginText != 0,
	}, true
}

func buildRXDFA(prog dfaProg, maxVal rune, needByteClass bool) *rxDFA {
	set := map[rune]struct{}{
		0: {}, '\n': {}, '\n' + 1: {},
		'0': {}, '9' + 1: {},
		'A': {}, 'Z' + 1: {},
		'_': {}, '_' + 1: {},
		'a': {}, 'z' + 1: {},
	}
	addRange := func(lo, hi rune) {
		if hi < 0 || lo > maxVal {
			return
		}
		if lo < 0 {
			lo = 0
		}
		if hi > maxVal {
			hi = maxVal
		}
		set[lo] = struct{}{}
		if hi < maxVal {
			set[hi+1] = struct{}{}
		}
	}
	for i := range prog.inst {
		in := &prog.inst[i]
		if in.op != dfaRune && in.op != dfaRune1 {
			continue
		}
		if len(in.rune) == 1 {
			r0 := in.rune[0]
			addRange(r0, r0)
			if syntax.Flags(in.arg)&syntax.FoldCase != 0 {
				for r := unicode.SimpleFold(r0); r != r0; r = unicode.SimpleFold(r) {
					addRange(r, r)
				}
			}
		} else {
			for j := 0; j+1 < len(in.rune); j += 2 {
				addRange(in.rune[j], in.rune[j+1])
			}
		}
	}
	bounds := make([]rune, 0, len(set))
	for r := range set {
		bounds = append(bounds, r)
	}
	slices.Sort(bounds)
	if len(bounds) == 0 || len(bounds) > math.MaxUint16 {
		return nil
	}
	stride := uint32(len(bounds) + 1)
	chunkBytes := int64(dfaChunkSize) * int64(stride) * 4
	if chunkBytes+dfaTableBaseBytes+dfaChunkSize*dfaStateMetaBase > dfaMaxPatternBytes {
		return nil
	}
	d := &rxDFA{
		prog:       prog,
		bounds:     bounds,
		numClasses: uint32(len(bounds)),
		stride:     stride,
		chunkBytes: chunkBytes,
		mark:       make([]uint32, len(prog.inst)),
	}
	for r := range rune(128) {
		d.ascii[r] = uint16(d.class(r))
	}
	if needByteClass {
		var bc [256]uint16
		for b := range 256 {
			bc[b] = uint16(d.class(rune(b)))
		}
		d.byteClass = &bc
	}
	return d
}

func (d *rxDFA) class(r rune) int {
	idx, found := slices.BinarySearch(d.bounds, r)
	if !found {
		idx--
	}
	return idx
}

func (d *rxDFA) loadOrInitTable() *dfaTable {
	if tbl := d.table.Load(); tbl != nil {
		return tbl
	}
	if next := d.nextResetNano.Load(); next != 0 && dfaNowNano() < next {
		return nil
	}
	return d.initTable()
}

func (d *rxDFA) initTable() *dfaTable {
	d.mu.Lock()
	defer d.mu.Unlock()
	if tbl := d.table.Load(); tbl != nil {
		return tbl
	}
	now := dfaNowNano()
	if next := d.nextResetNano.Load(); next != 0 && now < next {
		return nil
	}
	tbl := d.newTableLocked()
	if tbl == nil {
		d.nextResetNano.Store(now + int64(dfaCooldown))
		return nil
	}
	d.table.Store(tbl)
	return tbl
}

func (d *rxDFA) newTableLocked() *dfaTable {
	initBytes := d.chunkBytes + dfaTableBaseBytes
	if !tryReserveGlobal(initBytes) {
		return nil
	}
	chunk0 := make([]atomic.Uint32, dfaChunkSize*int(d.stride))
	acct := &dfaAcct{}
	acct.bytes.Store(initBytes)
	tbl := &dfaTable{
		acct:      acct,
		states:    []dfaState{{prev: dfaPrevBegin}},
		index:     map[string]uint32{string([]byte{dfaPrevBegin}): 0},
		numStates: 1,
	}
	tbl.chunks[0].Store(&chunk0)
	registerDFACleanup(tbl, acct)
	return tbl
}

func (d *rxDFA) nextGenLocked() {
	d.gen++
	if d.gen == 0 {
		clear(d.mark)
		d.gen = 1
	}
}

func (d *rxDFA) pushLocked(pc uint32) {
	if d.mark[pc] != d.gen {
		d.mark[pc] = d.gen
		d.stack = append(d.stack, pc)
	}
}

// closureLocked populates d.out with reachable consuming instructions from s
// when the next character is nextRune, and reports whether dfaMatch is reached.
func (d *rxDFA) closureLocked(s *dfaState, nextRune rune) bool {
	flags := syntax.EmptyOpContext(dfaPrevRep[s.prev], nextRune)
	d.nextGenLocked()
	d.out = d.out[:0]
	d.stack = d.stack[:0]
	if !d.prog.anchored || s.prev == dfaPrevBegin {
		d.pushLocked(d.prog.start)
	}
	for _, pc := range s.pcs {
		d.pushLocked(pc)
	}
	for len(d.stack) > 0 {
		pc := d.stack[len(d.stack)-1]
		d.stack = d.stack[:len(d.stack)-1]
		in := &d.prog.inst[pc]
		switch in.op {
		case dfaMatch:
			return true
		case dfaAlt:
			d.pushLocked(in.out)
			d.pushLocked(in.arg)
		case dfaEmptyWidth:
			if syntax.EmptyOp(in.arg)&^flags == 0 {
				d.pushLocked(in.out)
			}
		case dfaNop:
			d.pushLocked(in.out)
		case dfaFail:
		default:
			d.out = append(d.out, pc)
		}
	}
	return false
}

func (d *rxDFA) stepOrBail(tbl *dfaTable, si, c uint32) uint32 {
	if tbl.full.Load() && dfaNowNano() < d.nextResetNano.Load() {
		return dfaTransUnknown
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.table.Load() != tbl {
		return dfaTransUnknown
	}
	chunk := *tbl.chunks[si>>dfaChunkShift].Load()
	slot := &chunk[(si&dfaChunkMask)*d.stride+c]
	if existing := slot.Load(); existing != dfaTransUnknown {
		return existing
	}
	if tbl.full.Load() {
		now := dfaNowNano()
		if now < d.nextResetNano.Load() {
			return dfaTransUnknown
		}
		releaseDFAAcct(tbl.acct)
		newTbl := d.newTableLocked()
		d.nextResetNano.Store(now + int64(dfaCooldown))
		d.table.Store(newTbl)
		return dfaTransUnknown
	}

	rep := d.bounds[c]
	s := &tbl.states[si]
	if d.closureLocked(s, rep) {
		slot.Store(dfaTransMatch)
		return dfaTransMatch
	}
	d.nextGenLocked()
	d.nextPCs = d.nextPCs[:0]
	for _, pc := range d.out {
		in := &d.prog.inst[pc]
		if in.matchRune(rep) && d.mark[in.out] != d.gen {
			d.mark[in.out] = d.gen
			d.nextPCs = append(d.nextPCs, in.out)
		}
	}
	if d.prog.anchored && len(d.nextPCs) == 0 {
		slot.Store(dfaTransDead)
		return dfaTransDead
	}
	slices.Sort(d.nextPCs)
	nextPrev := dfaPrevClass(rep)

	d.keyBuf = append(d.keyBuf[:0], nextPrev)
	for _, pc := range d.nextPCs {
		d.keyBuf = binary.LittleEndian.AppendUint32(d.keyBuf, pc)
	}
	if existingIdx, ok := tbl.index[string(d.keyBuf)]; ok {
		val := dfaStateBase + existingIdx
		slot.Store(val)
		return val
	}

	siNew := tbl.numStates
	needChunk := siNew&dfaChunkMask == 0
	need := int64(len(d.nextPCs))*8 + dfaStateMetaBase
	if needChunk {
		need += d.chunkBytes
	}
	if siNew >= dfaMaxStatesCap || tbl.acct.bytes.Load()+need > dfaMaxPatternBytes || !tryReserveGlobal(need) {
		d.nextResetNano.Store(dfaNowNano() + int64(dfaCooldown))
		tbl.full.Store(true)
		return dfaTransUnknown
	}
	tbl.acct.bytes.Add(need)
	if needChunk {
		newChunk := make([]atomic.Uint32, dfaChunkSize*int(d.stride))
		tbl.chunks[siNew>>dfaChunkShift].Store(&newChunk)
	}
	tbl.states = append(tbl.states, dfaState{pcs: slices.Clone(d.nextPCs), prev: nextPrev})
	tbl.index[string(d.keyBuf)] = siNew
	tbl.numStates = siNew + 1

	val := dfaStateBase + siNew
	slot.Store(val)
	return val
}

func (d *rxDFA) checkEOF(tbl *dfaTable, si uint32, misses int) (matched, ok bool) {
	chunk := *tbl.chunks[si>>dfaChunkShift].Load()
	slot := &chunk[(si&dfaChunkMask)*d.stride+d.numClasses]
	if v := slot.Load(); v != dfaEOFUnknown {
		return v == dfaEOFMatch, true
	}
	if misses+1 > dfaMaxMissesPerCall {
		return false, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.table.Load() != tbl {
		return false, false
	}
	if v := slot.Load(); v != dfaEOFUnknown {
		return v == dfaEOFMatch, true
	}
	if d.closureLocked(&tbl.states[si], -1) {
		slot.Store(dfaEOFMatch)
		return true, true
	}
	slot.Store(dfaEOFNoMatch)
	return false, true
}

func (d *rxDFA) matchUTF8(v string) (matched, ok, multi bool) {
	tbl := d.loadOrInitTable()
	if tbl == nil {
		return false, false, false
	}
	var si uint32
	misses := 0
	for i := 0; i < len(v); {
		var c uint32
		b := v[i]
		if b < utf8.RuneSelf {
			c = uint32(d.ascii[b])
			i++
		} else {
			r, w := utf8.DecodeRuneInString(v[i:])
			if w > 1 {
				multi = true
			}
			c = uint32(d.class(r))
			i += w
		}
		chunk := *tbl.chunks[si>>dfaChunkShift].Load()
		next := chunk[(si&dfaChunkMask)*d.stride+c].Load()
		if next == dfaTransUnknown {
			misses++
			if misses > dfaMaxMissesPerCall {
				return false, false, multi
			}
			next = d.stepOrBail(tbl, si, c)
			if next == dfaTransUnknown {
				return false, false, multi
			}
		}
		switch next {
		case dfaTransMatch:
			return true, true, multi
		case dfaTransDead:
			return false, true, multi
		default:
			si = next - dfaStateBase
		}
	}
	m, eofOK := d.checkEOF(tbl, si, misses)
	return m, eofOK, multi
}

func (d *rxDFA) matchBytes(v string) (matched, ok bool) {
	tbl := d.loadOrInitTable()
	if tbl == nil {
		return false, false
	}
	bc := d.byteClass
	var si uint32
	misses := 0
	for i := 0; i < len(v); i++ {
		c := uint32(bc[v[i]])
		chunk := *tbl.chunks[si>>dfaChunkShift].Load()
		next := chunk[(si&dfaChunkMask)*d.stride+c].Load()
		if next == dfaTransUnknown {
			misses++
			if misses > dfaMaxMissesPerCall {
				return false, false
			}
			next = d.stepOrBail(tbl, si, c)
			if next == dfaTransUnknown {
				return false, false
			}
		}
		switch next {
		case dfaTransMatch:
			return true, true
		case dfaTransDead:
			return false, true
		default:
			si = next - dfaStateBase
		}
	}
	return d.checkEOF(tbl, si, misses)
}

// binaryMinMatchLength computes the minimum byte length an input must have for
// a binaryregexp pattern to possibly match. Every rune in binaryregexp is one
// byte (0x00..0xFF).
func binaryMinMatchLength(pattern string) int {
	re, err := bsyntax.Parse(pattern, bsyntax.Perl)
	if err != nil {
		return 0
	}
	memo := map[*bsyntax.Regexp]int{}
	var walk func(*bsyntax.Regexp) int
	walk = func(n *bsyntax.Regexp) int {
		if n == nil {
			return 0
		}
		if v, ok := memo[n]; ok {
			return v
		}
		var out int
		switch n.Op {
		case bsyntax.OpLiteral:
			out = len(n.Rune)
		case bsyntax.OpAnyCharNotNL, bsyntax.OpAnyChar, bsyntax.OpCharClass:
			out = 1
		case bsyntax.OpCapture, bsyntax.OpPlus:
			out = walk(n.Sub[0])
		case bsyntax.OpConcat:
			for _, sub := range n.Sub {
				out += walk(sub)
			}
		case bsyntax.OpAlternate:
			if len(n.Sub) > 0 {
				out = walk(n.Sub[0])
				for _, sub := range n.Sub[1:] {
					if v := walk(sub); v < out {
						out = v
					}
				}
			}
		case bsyntax.OpRepeat:
			if n.Min > 0 {
				out = n.Min * walk(n.Sub[0])
			}
		}
		memo[n] = out
		return out
	}
	return walk(re.Simplify())
}
