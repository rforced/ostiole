package loganalysis

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"ostiole/internal/ai/propose"
	"ostiole/internal/fwlog"
	"ostiole/internal/model"
	"ostiole/internal/requestlog"
	"ostiole/internal/wafevent"
	"ostiole/internal/waflog"
)

const (
	maxSamples       = 20
	maxTopRows       = 15
	maxInternalRows  = 10
	maxSlowRows      = 10
	maxStatusRows    = 12
	maxUnmatchedRows = 10
	maxContextRules  = 30
	maxContextDevs   = 50
	slowThresholdMs  = 2000

	capPath    = 160
	capHost    = 120
	capAgent   = 120
	capMessage = 140
	capEvid    = 120
	capDevice  = 64
	capDesc    = 120
)

var (
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	limitedBroadcast = netip.MustParseAddr("255.255.255.255")
)

// CollectorConfig supplies the window, running configuration, live prefixes,
// and DHCP devices for one streaming log analysis build.
type CollectorConfig struct {
	Window       WindowSpec
	From         time.Time
	To           time.Time
	Cfg          *model.Config
	Devices      []propose.Device
	LivePrefixes []netip.Prefix
}

type resolvedDevice struct {
	name    string
	namedBy string
}

type fwSourceAux struct {
	ports    distinctU16
	topKinds []tagCount
	topPorts []tagCount
}

type fwPortKey struct {
	proto string
	port  uint16
}

type fwPortAux struct {
	sources distinctU64
}

type fwRuleKey struct {
	kind   string
	ruleID string
	action string
}

type wafSiteAux struct {
	blocked    int
	wouldBlock int
	matched    int
	clients    distinctU64
}

type wafClientAux struct {
	blocked    int
	wouldBlock int
	matched    int
	sites      []tagCount
	rules      []intCount
}

type wafRuleAux struct {
	message    string
	severity   string
	blocked    int
	wouldBlock int
	clients    distinctU64
	topPaths   []tagCount
}

type wafPathKey struct {
	site   string
	method string
	path   string
}

type wafPathAux struct {
	blocked    int
	wouldBlock int
}

type reqSiteAux struct {
	s2xx          int
	s3xx          int
	s4xx          int
	s5xx          int
	byProxy       int
	byWAF         int
	maxDurationMs int64
	slowCount     int
	bytes         int64
}

type reqClientAux struct {
	s4xx  int
	s5xx  int
	byWAF int
	paths distinctU64
	sites []tagCount
}

type reqErrKey struct {
	site   string
	method string
	path   string
	status int
	by     string
}

type reqErrAux struct {
	clients distinctU64
}

type reqSlowKey struct {
	site   string
	method string
	path   string
}

type reqSlowAux struct {
	totalMs int64
	maxMs   int64
}

type reqAgentAux struct {
	errors  int
	clients distinctU64
}

// Collector streams firewall, WAF, and request log entries into bounded
// Space-Saving accumulators and produces a deterministic Analysis.
type Collector struct {
	window         WindowSpec
	from           time.Time
	to             time.Time
	baseFrom       time.Time
	bucketSpan     time.Duration
	cfg            *model.Config
	redactPrefixes []string
	routerIPs      map[netip.Addr]bool
	broadcasts     map[netip.Addr]bool
	devices        map[netip.Addr]resolvedDevice

	statuses map[string]SourceStatus
	timeline []TimelineBucket

	// Firewall accumulators.
	fwTotal       int
	fwAllowed     int
	fwBlocked     int
	fwUnknown     int
	fwBaseBlocked int
	fwByKind      *topK[string, struct{}]
	fwBaseByKind  *topK[string, struct{}]
	fwByZone      *topK[string, struct{}]
	fwByProto     *topK[string, struct{}]
	fwBlockedSrc  *topK[string, fwSourceAux]
	fwInternalSrc *topK[string, fwSourceAux]
	fwPorts       *topK[fwPortKey, fwPortAux]
	fwRules       *topK[fwRuleKey, struct{}]
	fwHardSamples []FWSample
	fwIntSamples  []FWSample
	fwGenSamples  []FWSample
	fwFallSamples []FWSample
	fwSampleKeys  map[string]bool
	fwSampleSrc   map[string]int
	fwSampleKind  map[string]int

	// WAF accumulators.
	wafTotal         int
	wafBlocked       int
	wafWouldBlock    int
	wafMatched       int
	wafBaseBlocked   int
	wafBaseWouldBlk  int
	wafBySite        *topK[string, wafSiteAux]
	wafClients       *topK[string, wafClientAux]
	wafIntClients    *topK[string, wafClientAux]
	wafRules         *topK[int, wafRuleAux]
	wafPaths         *topK[wafPathKey, wafPathAux]
	wafPriSamples    []WAFSample
	wafGenSamples    []WAFSample
	wafFallSamples   []WAFSample
	wafSampleKeys    map[string]bool
	wafSampleClients map[string]int
	wafSampleRules   map[int]int

	// Request accumulators.
	reqTotal       int
	req2xx         int
	req3xx         int
	req4xx         int
	req5xx         int
	reqBySite      int
	reqByWAF       int
	reqByProxy     int
	reqBytes       int64
	reqSlowTotal   int
	reqMaxDurMs    int64
	reqBaseTotal   int
	reqBase4xx     int
	reqBase5xx     int
	reqSites       *topK[string, reqSiteAux]
	reqStatus      *topK[int, struct{}]
	reqClients     *topK[string, reqClientAux]
	reqErrPaths    *topK[reqErrKey, reqErrAux]
	reqSlowPaths   *topK[reqSlowKey, reqSlowAux]
	reqAgents      *topK[string, reqAgentAux]
	reqUnmatched   *topK[string, struct{}]
	req5xxSamples  []ReqSample
	reqSlowSamples []ReqSample
	reqUnmSamples  []ReqSample
	req4xxSamples  []ReqSample
	reqSampleKeys  map[string]bool
}

// NewCollector creates a streaming Collector for cfg.
func NewCollector(cfg CollectorConfig) *Collector {
	win := cfg.Window
	if win.Name == "" || win.Span <= 0 || win.BucketCount <= 0 {
		win, _ = ParseWindow("24h")
	}
	to := cfg.To
	if to.IsZero() {
		to = time.Now()
	}
	from := cfg.From
	if from.IsZero() {
		from = to.Add(-win.Span)
	}
	var baseFrom time.Time
	if win.HasBaseline {
		baseFrom = from.Add(-win.Span)
	}
	bucketSpan := win.Span / time.Duration(win.BucketCount)
	timeline := make([]TimelineBucket, win.BucketCount)
	for i := range timeline {
		timeline[i].From = from.Add(time.Duration(i) * bucketSpan)
	}
	routerIPs, broadcasts := routerAddrsAndBroadcasts(cfg.Cfg, cfg.LivePrefixes)
	return &Collector{
		window:         win,
		from:           from,
		to:             to,
		baseFrom:       baseFrom,
		bucketSpan:     bucketSpan,
		cfg:            cfg.Cfg,
		redactPrefixes: allRedactPrefixes(cfg.Cfg),
		routerIPs:      routerIPs,
		broadcasts:     broadcasts,
		devices:        buildDeviceMap(cfg.Cfg, cfg.Devices),
		statuses:       map[string]SourceStatus{},
		timeline:       timeline,

		fwByKind:      newTopK[string, struct{}](128),
		fwBaseByKind:  newTopK[string, struct{}](128),
		fwByZone:      newTopK[string, struct{}](64),
		fwByProto:     newTopK[string, struct{}](64),
		fwBlockedSrc:  newTopK[string, fwSourceAux](maxTopKKeys),
		fwInternalSrc: newTopK[string, fwSourceAux](512),
		fwPorts:       newTopK[fwPortKey, fwPortAux](maxTopKKeys),
		fwRules:       newTopK[fwRuleKey, struct{}](512),
		fwSampleKeys:  map[string]bool{},
		fwSampleSrc:   map[string]int{},
		fwSampleKind:  map[string]int{},

		wafBySite:        newTopK[string, wafSiteAux](128),
		wafClients:       newTopK[string, wafClientAux](maxTopKKeys),
		wafIntClients:    newTopK[string, wafClientAux](512),
		wafRules:         newTopK[int, wafRuleAux](512),
		wafPaths:         newTopK[wafPathKey, wafPathAux](maxTopKKeys),
		wafSampleKeys:    map[string]bool{},
		wafSampleClients: map[string]int{},
		wafSampleRules:   map[int]int{},

		reqSites:      newTopK[string, reqSiteAux](128),
		reqStatus:     newTopK[int, struct{}](64),
		reqClients:    newTopK[string, reqClientAux](maxTopKKeys),
		reqErrPaths:   newTopK[reqErrKey, reqErrAux](maxTopKKeys),
		reqSlowPaths:  newTopK[reqSlowKey, reqSlowAux](512),
		reqAgents:     newTopK[string, reqAgentAux](maxTopKKeys),
		reqUnmatched:  newTopK[string, struct{}](256),
		reqSampleKeys: map[string]bool{},
	}
}

// BaseFrom returns the earliest timestamp the caller should scan back to.
func (c *Collector) BaseFrom() time.Time {
	if c.window.HasBaseline {
		return c.baseFrom
	}
	return c.from
}

// SetSourceStatus records availability, inclusion, scan count, and coverage for a source.
func (c *Collector) SetSourceStatus(st SourceStatus) {
	c.statuses[st.Source] = st
}

// To returns the inclusive upper timestamp bound of the analysis window.
func (c *Collector) To() time.Time { return c.to }

// InPrimary reports whether t falls within the primary analysis window [From, To].
func (c *Collector) InPrimary(t time.Time) bool {
	return !t.IsZero() && !t.Before(c.from) && !t.After(c.to)
}

// InBaseline reports whether t falls within the prior baseline window [BaseFrom, From).
func (c *Collector) InBaseline(t time.Time) bool {
	return c.window.HasBaseline && !t.IsZero() && !t.Before(c.baseFrom) && t.Before(c.from)
}

func (c *Collector) inPrimary(t time.Time) bool {
	return c.InPrimary(t)
}

func (c *Collector) inBaseline(t time.Time) bool {
	return c.InBaseline(t)
}

func (c *Collector) bucket(t time.Time) *TimelineBucket {
	if len(c.timeline) == 0 || c.bucketSpan <= 0 || t.Before(c.from) || t.After(c.to) {
		return nil
	}
	idx := int(t.Sub(c.from) / c.bucketSpan)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(c.timeline) {
		idx = len(c.timeline) - 1
	}
	return &c.timeline[idx]
}

// AddFirewall ingests one firewall log entry into primary or baseline counters.
func (c *Collector) AddFirewall(e *fwlog.Entry) {
	if e == nil {
		return
	}
	primary := c.inPrimary(e.Time)
	base := !primary && c.inBaseline(e.Time)
	if !primary && !base {
		return
	}
	kind := cleanCap(e.Kind, 48)
	if kind == "" {
		kind = "other"
	}
	action := cleanCap(e.Action, 16)
	blocked, allowed := classifyFWAction(action, kind)

	if base {
		if blocked {
			c.fwBaseBlocked++
			c.fwBaseByKind.Add(kind)
		}
		return
	}

	c.fwTotal++
	switch {
	case blocked:
		c.fwBlocked++
		if b := c.bucket(e.Time); b != nil {
			b.FWBlocked++
		}
	case allowed:
		c.fwAllowed++
		if b := c.bucket(e.Time); b != nil {
			b.FWAllowed++
		}
		return
	default:
		c.fwUnknown++
		return
	}

	c.fwByKind.Add(kind)
	if zone := cleanCap(fwZone(e, c.cfg), 64); zone != "" {
		c.fwByZone.Add(zone)
	}
	proto := cleanCap(e.Proto, 16)
	if proto != "" {
		c.fwByProto.Add(proto)
	}
	ruleID := ""
	if kind == "rule" {
		ruleID = cleanCap(e.RuleID, 64)
	}
	c.fwRules.Add(fwRuleKey{kind: kind, ruleID: ruleID, action: action})

	src := cleanCap(e.Src, 64)
	var srcScope string
	if src != "" {
		srcScope = c.addrScopeStr(src)
		aux := c.fwBlockedSrc.Add(src)
		recordFWSourceAux(aux, proto, e.DstPort, kind)
		if isInternalScope(srcScope) {
			iAux := c.fwInternalSrc.Add(src)
			recordFWSourceAux(iAux, proto, e.DstPort, kind)
		}
	}
	if e.DstPort != 0 && (proto == "tcp" || proto == "udp" || proto == "") {
		pAux := c.fwPorts.Add(fwPortKey{proto: proto, port: e.DstPort})
		if src != "" {
			pAux.sources.addString(src)
		}
	}
	c.maybeAddFWSample(e, kind, action, ruleID, proto, src, srcScope)
}

func recordFWSourceAux(aux *fwSourceAux, proto string, dstPort uint16, kind string) {
	if dstPort != 0 {
		aux.ports.add(dstPort)
		addTag(&aux.topPorts, portLabel(proto, dstPort), 12)
	}
	addTag(&aux.topKinds, kind, 12)
}

func (c *Collector) maybeAddFWSample(e *fwlog.Entry, kind, action, ruleID, proto, src, srcScope string) {
	key := src + "|" + kind + "|" + strconv.Itoa(int(e.DstPort))
	makeSample := func() FWSample {
		var icmp *uint8
		if e.ICMPType != nil {
			v := *e.ICMPType
			icmp = &v
		}
		return FWSample{
			Time:     e.Time,
			Action:   action,
			Kind:     kind,
			RuleID:   ruleID,
			Zone:     cleanCap(fwZone(e, c.cfg), 64),
			In:       cleanCap(e.InIface, 32),
			Out:      cleanCap(e.OutIface, 32),
			Proto:    proto,
			Src:      src,
			Dst:      cleanCap(e.Dst, 64),
			DstPort:  e.DstPort,
			TCPFlags: cleanCap(e.TCPFlags, 24),
			ICMPType: icmp,
		}
	}
	if isHighSignalFWKind(kind) && len(c.fwHardSamples) < 6 && !c.fwSampleKeys["h|"+key] {
		c.fwSampleKeys["h|"+key] = true
		c.fwHardSamples = append(c.fwHardSamples, makeSample())
		return
	}
	if isInternalScope(srcScope) && len(c.fwIntSamples) < 6 && !c.fwSampleKeys["i|"+key] {
		c.fwSampleKeys["i|"+key] = true
		c.fwIntSamples = append(c.fwIntSamples, makeSample())
		return
	}
	if len(c.fwGenSamples) < maxSamples && !c.fwSampleKeys["g|"+key] && c.fwSampleSrc[src] < 2 && c.fwSampleKind[kind] < 6 {
		c.fwSampleKeys["g|"+key] = true
		c.fwSampleSrc[src]++
		c.fwSampleKind[kind]++
		c.fwGenSamples = append(c.fwGenSamples, makeSample())
		return
	}
	if len(c.fwFallSamples) < maxSamples {
		c.fwFallSamples = append(c.fwFallSamples, makeSample())
	}
}

// AddWAF ingests one WAF log entry, always keyed on e.Logged (never Event.Time),
// and re-redacts URIs and rule evidence against all configured RedactPaths.
func (c *Collector) AddWAF(e *waflog.Entry) {
	if e == nil {
		return
	}
	at := e.Logged
	primary := c.inPrimary(at)
	base := !primary && c.inBaseline(at)
	if !primary && !base {
		return
	}
	verdict := cleanCap(e.Verdict, 24)
	if base {
		switch verdict {
		case wafevent.VerdictBlocked:
			c.wafBaseBlocked++
		case wafevent.VerdictWouldBlock:
			c.wafBaseWouldBlk++
		}
		return
	}

	ev := e.Event.Redacted().HidingPaths(c.redactPrefixes)
	c.wafTotal++
	isBlocked := verdict == wafevent.VerdictBlocked
	isWould := verdict == wafevent.VerdictWouldBlock
	switch {
	case isBlocked:
		c.wafBlocked++
		if b := c.bucket(at); b != nil {
			b.WAFBlocked++
		}
	case isWould:
		c.wafWouldBlock++
		if b := c.bucket(at); b != nil {
			b.WAFWouldBlock++
		}
	default:
		c.wafMatched++
	}

	site := cleanCap(ev.Site, 64)
	client := cleanCap(ev.Client, 64)
	method := cleanCap(ev.Method, 16)
	uri := cleanCap(ev.URI, capPath)
	path := cleanCap(wafevent.RedactPath(ev.URI, c.redactPrefixes), capPath)

	if site != "" {
		sAux := c.wafBySite.Add(site)
		recordWAFSiteAux(sAux, isBlocked, isWould, client)
	}

	seenRule := make(map[int]bool, len(ev.Rules))
	ruleIDs := make([]int, 0, min(len(ev.Rules), 8))
	var firstMsg, specMsg, firstEvid, specEvid string
	for _, h := range ev.Rules {
		if h.ID == 0 || seenRule[h.ID] {
			continue
		}
		seenRule[h.ID] = true
		if len(ruleIDs) < 8 {
			ruleIDs = append(ruleIDs, h.ID)
		}
		msg := cleanCap(h.Message, capMessage)
		evid := cleanCap(h.Data, capEvid)
		if firstMsg == "" && msg != "" {
			firstMsg = msg
		}
		if firstEvid == "" && evid != "" {
			firstEvid = evid
		}
		if h.ID != 949110 && h.ID != 959100 {
			if specMsg == "" && msg != "" {
				specMsg = msg
			}
			if specEvid == "" && evid != "" {
				specEvid = evid
			}
		}
		rAux := c.wafRules.Add(h.ID)
		if rAux.message == "" && msg != "" {
			rAux.message = msg
		}
		if rAux.severity == "" {
			rAux.severity = cleanCap(h.Severity, 24)
		}
		if isBlocked {
			rAux.blocked++
		} else if isWould {
			rAux.wouldBlock++
		}
		if client != "" {
			rAux.clients.addString(client)
		}
		if path != "" {
			addTag(&rAux.topPaths, path, 8)
		}
	}

	var clientScope string
	if client != "" {
		clientScope = c.addrScopeStr(client)
		cAux := c.wafClients.Add(client)
		recordWAFClientAux(cAux, isBlocked, isWould, site, ruleIDs)
		if isInternalScope(clientScope) {
			iAux := c.wafIntClients.Add(client)
			recordWAFClientAux(iAux, isBlocked, isWould, site, ruleIDs)
		}
	}

	if path != "" {
		pAux := c.wafPaths.Add(wafPathKey{site: site, method: method, path: path})
		if isBlocked {
			pAux.blocked++
		} else if isWould {
			pAux.wouldBlock++
		}
	}

	msg := specMsg
	if msg == "" {
		msg = firstMsg
	}
	evid := specEvid
	if evid == "" {
		evid = firstEvid
	}
	c.maybeAddWAFSample(at, site, client, clientScope, method, uri, ev.Status, verdict, ruleIDs, msg, evid)
}

func recordWAFSiteAux(aux *wafSiteAux, blocked, would bool, client string) {
	switch {
	case blocked:
		aux.blocked++
	case would:
		aux.wouldBlock++
	default:
		aux.matched++
	}
	if client != "" {
		aux.clients.addString(client)
	}
}

func recordWAFClientAux(aux *wafClientAux, blocked, would bool, site string, ruleIDs []int) {
	switch {
	case blocked:
		aux.blocked++
	case would:
		aux.wouldBlock++
	default:
		aux.matched++
	}
	if site != "" {
		addTag(&aux.sites, site, 8)
	}
	for _, id := range ruleIDs {
		addIntTag(&aux.rules, id, 12)
	}
}

func (c *Collector) maybeAddWAFSample(at time.Time, site, client, clientScope, method, uri string, status int, verdict string, ruleIDs []int, msg, evid string) {
	primaryRule := 0
	if len(ruleIDs) > 0 {
		primaryRule = ruleIDs[0]
	}
	key := site + "|" + client + "|" + strconv.Itoa(primaryRule) + "|" + verdict
	s := WAFSample{
		Time:        at,
		Site:        site,
		Client:      client,
		Method:      method,
		URI:         uri,
		Status:      status,
		Verdict:     verdict,
		RuleIDs:     ruleIDs,
		RuleMessage: msg,
		Evidence:    evid,
	}
	if (verdict == wafevent.VerdictBlocked || isInternalScope(clientScope)) && len(c.wafPriSamples) < 10 && !c.wafSampleKeys["p|"+key] {
		c.wafSampleKeys["p|"+key] = true
		c.wafPriSamples = append(c.wafPriSamples, s)
		return
	}
	if len(c.wafGenSamples) < maxSamples && !c.wafSampleKeys["g|"+key] && c.wafSampleClients[client] < 2 && (primaryRule == 0 || c.wafSampleRules[primaryRule] < 4) {
		c.wafSampleKeys["g|"+key] = true
		c.wafSampleClients[client]++
		if primaryRule != 0 {
			c.wafSampleRules[primaryRule]++
		}
		c.wafGenSamples = append(c.wafGenSamples, s)
		return
	}
	if len(c.wafFallSamples) < maxSamples {
		c.wafFallSamples = append(c.wafFallSamples, s)
	}
}

// AddRequest ingests one reverse proxy request entry, re-redacting Path against
// all configured RedactPaths prefixes and JWT patterns.
func (c *Collector) AddRequest(e *requestlog.Request) {
	if e == nil {
		return
	}
	primary := c.inPrimary(e.Time)
	base := !primary && c.inBaseline(e.Time)
	if !primary && !base {
		return
	}
	is4xx := e.Status >= 400 && e.Status < 500
	is5xx := e.Status >= 500 && e.Status < 600
	if base {
		c.reqBaseTotal++
		if is4xx {
			c.reqBase4xx++
		} else if is5xx {
			c.reqBase5xx++
		}
		return
	}

	c.reqTotal++
	switch {
	case e.Status >= 200 && e.Status < 300:
		c.req2xx++
	case e.Status >= 300 && e.Status < 400:
		c.req3xx++
	case is4xx:
		c.req4xx++
	case is5xx:
		c.req5xx++
	}
	by := cleanCap(e.By, 16)
	switch by {
	case requestlog.BySite:
		c.reqBySite++
	case requestlog.ByWAF:
		c.reqByWAF++
	case requestlog.ByProxy:
		c.reqByProxy++
	}
	bytesOut := max(e.Bytes, 0)
	c.reqBytes += bytesOut
	if b := c.bucket(e.Time); b != nil {
		b.ProxyTotal++
		if is4xx {
			b.Proxy4xx++
		} else if is5xx {
			b.Proxy5xx++
		}
	}

	if e.Status > 0 {
		c.reqStatus.Add(e.Status)
	}
	site := cleanCap(e.Site, 64)
	client := cleanCap(e.Client, 64)
	method := cleanCap(e.Method, 16)
	host := cleanCap(e.Host, capHost)
	path := cleanCap(wafevent.RedactPath(e.Path, c.redactPrefixes), capPath)
	agent := cleanCap(e.Agent, capAgent)
	durMs := max(int64(math.Round(e.Duration*1000)), 0)
	slow := durMs >= slowThresholdMs
	if durMs > c.reqMaxDurMs {
		c.reqMaxDurMs = durMs
	}
	if slow {
		c.reqSlowTotal++
	}

	if site != "" {
		sAux := c.reqSites.Add(site)
		switch {
		case e.Status >= 200 && e.Status < 300:
			sAux.s2xx++
		case e.Status >= 300 && e.Status < 400:
			sAux.s3xx++
		case is4xx:
			sAux.s4xx++
		case is5xx:
			sAux.s5xx++
		}
		switch by {
		case requestlog.ByProxy:
			sAux.byProxy++
		case requestlog.ByWAF:
			sAux.byWAF++
		}
		if durMs > sAux.maxDurationMs {
			sAux.maxDurationMs = durMs
		}
		if slow {
			sAux.slowCount++
		}
		sAux.bytes += bytesOut
	} else if by == requestlog.ByProxy && host != "" {
		c.reqUnmatched.Add(host)
	}

	if client != "" {
		cAux := c.reqClients.Add(client)
		if is4xx {
			cAux.s4xx++
		} else if is5xx {
			cAux.s5xx++
		}
		if by == requestlog.ByWAF {
			cAux.byWAF++
		}
		if path != "" {
			cAux.paths.addString(path)
		}
		if site != "" {
			addTag(&cAux.sites, site, 8)
		}
	}

	if is4xx || is5xx {
		epAux := c.reqErrPaths.Add(reqErrKey{site: site, method: method, path: path, status: e.Status, by: by})
		if client != "" {
			epAux.clients.addString(client)
		}
	}
	if slow {
		spAux := c.reqSlowPaths.Add(reqSlowKey{site: site, method: method, path: path})
		spAux.totalMs += durMs
		if durMs > spAux.maxMs {
			spAux.maxMs = durMs
		}
	}
	if agent != "" {
		agAux := c.reqAgents.Add(agent)
		if is4xx || is5xx {
			agAux.errors++
		}
		if client != "" {
			agAux.clients.addString(client)
		}
	}

	c.maybeAddReqSample(e.Time, site, client, method, host, path, e.Status, by, durMs, bytesOut, agent, is4xx, is5xx, slow)
}

func (c *Collector) maybeAddReqSample(at time.Time, site, client, method, host, path string, status int, by string, durMs, bytesOut int64, agent string, is4xx, is5xx, slow bool) {
	unmatched := site == "" && by == requestlog.ByProxy
	if !is5xx && !slow && !unmatched && !is4xx {
		return
	}
	s := ReqSample{
		Time:       at,
		Site:       site,
		Client:     client,
		Method:     method,
		Host:       host,
		Path:       path,
		Status:     status,
		By:         by,
		DurationMs: durMs,
		Bytes:      bytesOut,
		Agent:      agent,
	}
	switch {
	case is5xx && len(c.req5xxSamples) < 8:
		key := "5|" + site + "|" + method + "|" + path + "|" + strconv.Itoa(status)
		if !c.reqSampleKeys[key] {
			c.reqSampleKeys[key] = true
			c.req5xxSamples = append(c.req5xxSamples, s)
		}
	case slow && len(c.reqSlowSamples) < 6:
		key := "s|" + site + "|" + method + "|" + path
		if !c.reqSampleKeys[key] {
			c.reqSampleKeys[key] = true
			c.reqSlowSamples = append(c.reqSlowSamples, s)
		}
	case unmatched && len(c.reqUnmSamples) < 4:
		key := "u|" + host + "|" + path
		if !c.reqSampleKeys[key] {
			c.reqSampleKeys[key] = true
			c.reqUnmSamples = append(c.reqUnmSamples, s)
		}
	case is4xx && len(c.req4xxSamples) < 10:
		key := "4|" + site + "|" + client + "|" + path + "|" + strconv.Itoa(status)
		if !c.reqSampleKeys[key] {
			c.reqSampleKeys[key] = true
			c.req4xxSamples = append(c.req4xxSamples, s)
		}
	}
}

// Finish finalizes all digests, baseline comparisons, cross-log correlations,
// deterministic findings, and the safe config context snapshot.
func (c *Collector) Finish(by string) Analysis {
	sources := make([]SourceStatus, 0, len(AllSources))
	for _, name := range AllSources {
		if st, ok := c.statuses[name]; ok {
			sources = append(sources, st)
		} else {
			sources = append(sources, SourceStatus{Source: name})
		}
	}

	seenRuleIDs := map[string]bool{}
	seenIPs := map[string]bool{}

	var fw *FirewallDigest
	if st := c.statuses[SourceFirewall]; st.Included {
		fw = c.finishFirewall(st, seenRuleIDs, seenIPs)
	}
	var waf *WAFDigest
	if st := c.statuses[SourceWAF]; st.Included {
		waf = c.finishWAF(st, seenIPs)
	}
	var req *RequestsDigest
	if st := c.statuses[SourceRequests]; st.Included {
		req = c.finishRequests(st, seenIPs)
	}

	corr := c.finishCorrelations(seenIPs)
	findings := c.buildFindings(fw, waf, req, corr)

	level := LevelOK
	for _, f := range findings {
		level = worse(level, f.Level)
	}

	return Analysis{
		ID:           NewID(),
		At:           c.to,
		From:         c.from,
		To:           c.to,
		Window:       c.window.Name,
		By:           by,
		Level:        level,
		Sources:      sources,
		Findings:     findings,
		Firewall:     fw,
		WAF:          waf,
		Requests:     req,
		Correlations: corr,
		Timeline:     c.timeline,
		Context:      c.buildContext(seenRuleIDs, seenIPs),
	}
}

func (c *Collector) baselineHours(st SourceStatus) (has bool, hours float64) {
	if !st.Included || st.CoveredFrom == nil {
		return false, 0
	}
	cov := *st.CoveredFrom
	if c.window.HasBaseline {
		if !cov.Before(c.from) {
			return false, 0
		}
		eff := cov
		if eff.Before(c.baseFrom) {
			eff = c.baseFrom
		}
		span := c.from.Sub(eff)
		if float64(span) < float64(c.window.Span)*0.8 {
			return false, 0
		}
		return true, span.Hours()
	}
	// 7d window compares the latest 24h against the covered portion of the prior 6 days.
	if c.window.Name == "7d" && len(c.timeline) == 14 {
		eff := cov
		if eff.Before(c.from) {
			eff = c.from
		}
		span := c.to.Sub(eff)
		if float64(span) < float64(c.window.Span)*0.8 {
			return false, 0
		}
		baseSpan := c.timeline[12].From.Sub(eff)
		if baseSpan <= 0 {
			return false, 0
		}
		return true, baseSpan.Hours()
	}
	return false, 0
}

func (c *Collector) primaryHours(st SourceStatus) float64 {
	if c.window.Name == "7d" && len(c.timeline) == 14 {
		return 24
	}
	if st.CoveredFrom == nil || !st.CoveredFrom.After(c.from) {
		return c.window.Span.Hours()
	}
	span := c.to.Sub(*st.CoveredFrom)
	if span <= 0 {
		return 0
	}
	return span.Hours()
}

func (c *Collector) finishFirewall(st SourceStatus, seenRuleIDs, seenIPs map[string]bool) *FirewallDigest {
	hasBase, baseHours := c.baselineHours(st)
	baseBlocked := c.fwBaseBlocked
	if c.window.Name == "7d" && hasBase && len(c.timeline) == 14 {
		baseBlocked = 0
		for i := range 12 {
			baseBlocked += c.timeline[i].FWBlocked
		}
	}
	if !hasBase {
		baseBlocked = 0
	}

	d := &FirewallDigest{
		Total:                c.fwTotal,
		Allowed:              c.fwAllowed,
		Blocked:              c.fwBlocked,
		UnknownAction:        c.fwUnknown,
		BaselineBlocked:      baseBlocked,
		BaselineCoveredHours: roundHours(baseHours),
		HasBaseline:          hasBase,
	}

	for _, slot := range c.fwByKind.Top(maxTopRows, strings.Compare) {
		item := CountItem{Key: slot.key, Count: slot.exact}
		if hasBase && c.window.HasBaseline {
			if bs := c.fwBaseByKind.Get(slot.key); bs != nil {
				item.Baseline = bs.exact
			}
		}
		d.ByKind = append(d.ByKind, item)
	}
	for _, slot := range c.fwByZone.Top(maxTopRows, strings.Compare) {
		d.ByZone = append(d.ByZone, CountItem{Key: slot.key, Count: slot.exact})
	}
	for _, slot := range c.fwByProto.Top(maxTopRows, strings.Compare) {
		d.ByProto = append(d.ByProto, CountItem{Key: slot.key, Count: slot.exact})
	}
	for _, slot := range c.fwBlockedSrc.Top(maxTopRows, strings.Compare) {
		item := c.makeFWSourceItem(slot)
		seenIPs[item.IP] = true
		d.TopBlockedSources = append(d.TopBlockedSources, item)
	}
	for _, slot := range c.fwInternalSrc.Top(maxInternalRows, strings.Compare) {
		item := c.makeFWSourceItem(slot)
		seenIPs[item.IP] = true
		d.InternalBlocked = append(d.InternalBlocked, item)
	}
	for _, slot := range c.fwPorts.Top(maxTopRows, compareFWPortKey) {
		d.TopTargetedPorts = append(d.TopTargetedPorts, FWPortItem{
			Proto:           slot.key.proto,
			Port:            slot.key.port,
			Count:           slot.exact,
			DistinctSources: slot.aux.sources.count(),
		})
	}
	ruleDesc := c.ruleDescriptionMap()
	for _, slot := range c.fwRules.Top(maxTopRows, compareFWRuleKey) {
		desc := ""
		if slot.key.kind == "rule" && slot.key.ruleID != "" {
			seenRuleIDs[slot.key.ruleID] = true
			desc = ruleDesc[slot.key.ruleID]
		}
		d.TopRules = append(d.TopRules, FWRuleItem{
			Kind:        slot.key.kind,
			RuleID:      slot.key.ruleID,
			Description: desc,
			Action:      slot.key.action,
			Count:       slot.exact,
		})
	}

	samples := mergeFWSamples(c.fwHardSamples, c.fwIntSamples, c.fwGenSamples, c.fwFallSamples, maxSamples)
	for _, s := range samples {
		if s.Kind == "rule" && s.RuleID != "" {
			seenRuleIDs[s.RuleID] = true
		}
		if s.Src != "" {
			seenIPs[s.Src] = true
		}
		if s.Dst != "" {
			seenIPs[s.Dst] = true
		}
	}
	d.Samples = samples
	return d
}

func (c *Collector) makeFWSourceItem(slot *topKSlot[string, fwSourceAux]) FWSourceItem {
	scope, dev := c.lookupIP(slot.key)
	return FWSourceItem{
		IP:            slot.key,
		Scope:         scope,
		Device:        dev.name,
		NamedBy:       dev.namedBy,
		Count:         slot.exact,
		DistinctPorts: slot.aux.ports.count(),
		TopKinds:      topTags(slot.aux.topKinds, 3),
		TopPorts:      topTags(slot.aux.topPorts, 5),
	}
}

func (c *Collector) finishWAF(st SourceStatus, seenIPs map[string]bool) *WAFDigest {
	hasBase, baseHours := c.baselineHours(st)
	baseBlocked, baseWould := c.wafBaseBlocked, c.wafBaseWouldBlk
	if c.window.Name == "7d" && hasBase && len(c.timeline) == 14 {
		baseBlocked, baseWould = 0, 0
		for i := range 12 {
			baseBlocked += c.timeline[i].WAFBlocked
			baseWould += c.timeline[i].WAFWouldBlock
		}
	}
	if !hasBase {
		baseBlocked, baseWould = 0, 0
	}

	d := &WAFDigest{
		Total:                c.wafTotal,
		Blocked:              c.wafBlocked,
		WouldBlock:           c.wafWouldBlock,
		Matched:              c.wafMatched,
		BaselineBlocked:      baseBlocked,
		BaselineWouldBlock:   baseWould,
		BaselineCoveredHours: roundHours(baseHours),
		HasBaseline:          hasBase,
	}

	siteWAF := c.siteWAFInfo()
	for _, slot := range c.wafBySite.Top(maxTopRows, strings.Compare) {
		info := siteWAF[slot.key]
		d.BySite = append(d.BySite, WAFSiteItem{
			Site:            slot.key,
			WAFMode:         info.mode,
			WAFProfile:      info.profile,
			Blocked:         slot.aux.blocked,
			WouldBlock:      slot.aux.wouldBlock,
			Matched:         slot.aux.matched,
			DistinctClients: slot.aux.clients.count(),
		})
	}
	for _, slot := range c.wafClients.Top(maxTopRows, strings.Compare) {
		scope, dev := c.lookupIP(slot.key)
		seenIPs[slot.key] = true
		d.TopClients = append(d.TopClients, WAFClientItem{
			Client:     slot.key,
			Scope:      scope,
			Device:     dev.name,
			NamedBy:    dev.namedBy,
			Blocked:    slot.aux.blocked,
			WouldBlock: slot.aux.wouldBlock,
			Matched:    slot.aux.matched,
			Sites:      topTags(slot.aux.sites, 4),
			TopRules:   topIntTags(slot.aux.rules, 5),
		})
	}
	for _, slot := range c.wafIntClients.Top(5, strings.Compare) {
		if slot.aux.blocked+slot.aux.wouldBlock >= 5 {
			seenIPs[slot.key] = true
		}
	}
	for _, slot := range c.wafRules.Top(maxTopRows, cmp.Compare) {
		d.TopRules = append(d.TopRules, WAFRuleItem{
			ID:              slot.key,
			Message:         slot.aux.message,
			Severity:        slot.aux.severity,
			Count:           slot.exact,
			Blocked:         slot.aux.blocked,
			WouldBlock:      slot.aux.wouldBlock,
			DistinctClients: slot.aux.clients.count(),
			TopPaths:        topTags(slot.aux.topPaths, 5),
		})
	}
	for _, slot := range c.wafPaths.Top(maxTopRows, compareWAFPathKey) {
		d.TopPaths = append(d.TopPaths, WAFPathItem{
			Site:       slot.key.site,
			Method:     slot.key.method,
			Path:       slot.key.path,
			Count:      slot.exact,
			Blocked:    slot.aux.blocked,
			WouldBlock: slot.aux.wouldBlock,
		})
	}
	samples := mergeWAFSamples(c.wafPriSamples, c.wafGenSamples, c.wafFallSamples, maxSamples)
	for _, s := range samples {
		if s.Client != "" {
			seenIPs[s.Client] = true
		}
	}
	d.Samples = samples
	return d
}

func (c *Collector) finishRequests(st SourceStatus, seenIPs map[string]bool) *RequestsDigest {
	hasBase, baseHours := c.baselineHours(st)
	baseTotal, base4xx, base5xx := c.reqBaseTotal, c.reqBase4xx, c.reqBase5xx
	if c.window.Name == "7d" && hasBase && len(c.timeline) == 14 {
		baseTotal, base4xx, base5xx = 0, 0, 0
		for i := range 12 {
			baseTotal += c.timeline[i].ProxyTotal
			base4xx += c.timeline[i].Proxy4xx
			base5xx += c.timeline[i].Proxy5xx
		}
	}
	if !hasBase {
		baseTotal, base4xx, base5xx = 0, 0, 0
	}

	d := &RequestsDigest{
		Total:                c.reqTotal,
		Status2xx:            c.req2xx,
		Status3xx:            c.req3xx,
		Status4xx:            c.req4xx,
		Status5xx:            c.req5xx,
		BySite:               c.reqBySite,
		ByWAF:                c.reqByWAF,
		ByProxy:              c.reqByProxy,
		BytesTotal:           c.reqBytes,
		BaselineTotal:        baseTotal,
		Baseline4xx:          base4xx,
		Baseline5xx:          base5xx,
		BaselineCoveredHours: roundHours(baseHours),
		HasBaseline:          hasBase,
	}

	for _, slot := range c.reqSites.Top(maxTopRows, strings.Compare) {
		d.Sites = append(d.Sites, ReqSiteItem{
			Site:          slot.key,
			Total:         slot.exact,
			S2xx:          slot.aux.s2xx,
			S3xx:          slot.aux.s3xx,
			S4xx:          slot.aux.s4xx,
			S5xx:          slot.aux.s5xx,
			ByProxy:       slot.aux.byProxy,
			ByWAF:         slot.aux.byWAF,
			MaxDurationMs: slot.aux.maxDurationMs,
			SlowCount:     slot.aux.slowCount,
			Bytes:         slot.aux.bytes,
		})
	}
	for _, slot := range c.reqStatus.Top(maxStatusRows, cmp.Compare) {
		d.TopStatus = append(d.TopStatus, StatusCount{Status: slot.key, Count: slot.exact})
	}
	for _, slot := range c.reqClients.Top(maxTopRows, strings.Compare) {
		scope, dev := c.lookupIP(slot.key)
		seenIPs[slot.key] = true
		d.TopClients = append(d.TopClients, ReqClientItem{
			Client:        slot.key,
			Scope:         scope,
			Device:        dev.name,
			NamedBy:       dev.namedBy,
			Total:         slot.exact,
			S4xx:          slot.aux.s4xx,
			S5xx:          slot.aux.s5xx,
			ByWAF:         slot.aux.byWAF,
			DistinctPaths: slot.aux.paths.count(),
		})
	}
	for _, slot := range c.reqErrPaths.Top(maxTopRows, compareReqErrKey) {
		d.TopErrorPaths = append(d.TopErrorPaths, ReqPathItem{
			Site:            slot.key.site,
			Method:          slot.key.method,
			Path:            slot.key.path,
			Status:          slot.key.status,
			By:              slot.key.by,
			Count:           slot.exact,
			DistinctClients: slot.aux.clients.count(),
		})
	}
	for _, slot := range c.reqSlowPaths.Top(maxSlowRows, compareReqSlowKey) {
		avgMs := int64(0)
		if slot.exact > 0 {
			avgMs = slot.aux.totalMs / int64(slot.exact)
		}
		d.SlowPaths = append(d.SlowPaths, ReqSlowItem{
			Site:          slot.key.site,
			Method:        slot.key.method,
			Path:          slot.key.path,
			Count:         slot.exact,
			MaxDurationMs: slot.aux.maxMs,
			AvgDurationMs: avgMs,
		})
	}
	for _, slot := range c.reqAgents.Top(maxTopRows, strings.Compare) {
		d.TopAgents = append(d.TopAgents, ReqAgentItem{
			Agent:           slot.key,
			Count:           slot.exact,
			ErrorCount:      slot.aux.errors,
			DistinctClients: slot.aux.clients.count(),
		})
	}
	for _, slot := range c.reqUnmatched.Top(maxUnmatchedRows, strings.Compare) {
		d.UnmatchedHosts = append(d.UnmatchedHosts, CountItem{Key: slot.key, Count: slot.exact})
	}
	samples := mergeReqSamples(c.req5xxSamples, c.reqSlowSamples, c.reqUnmSamples, c.req4xxSamples, maxSamples)
	for _, s := range samples {
		if s.Client != "" {
			seenIPs[s.Client] = true
		}
	}
	d.Samples = samples
	return d
}

func (c *Collector) finishCorrelations(seenIPs map[string]bool) *Correlations {
	// Intersect bounded Space-Saving IP accumulators strictly using exact counts.
	ips := map[string]struct{}{}
	for ip := range c.fwBlockedSrc.pos {
		ips[ip] = struct{}{}
	}
	for ip := range c.fwInternalSrc.pos {
		ips[ip] = struct{}{}
	}
	for ip := range c.wafClients.pos {
		ips[ip] = struct{}{}
	}
	for ip := range c.wafIntClients.pos {
		ips[ip] = struct{}{}
	}
	for ip := range c.reqClients.pos {
		ips[ip] = struct{}{}
	}

	var actors []CrossActor
	for ip := range ips {
		fwSlot := bestSlot(c.fwBlockedSrc.Get(ip), c.fwInternalSrc.Get(ip))
		wafSlot := bestSlot(c.wafClients.Get(ip), c.wafIntClients.Get(ip))
		reqSlot := c.reqClients.Get(ip)

		inFW := fwSlot != nil && fwSlot.exact > 0
		inWAF := wafSlot != nil && (wafSlot.aux.blocked > 0 || wafSlot.aux.wouldBlock > 0)
		inReq := reqSlot != nil && (reqSlot.aux.s4xx+reqSlot.aux.s5xx >= 5 || reqSlot.exact >= 20)
		count := 0
		if inFW {
			count++
		}
		if inWAF {
			count++
		}
		if inReq {
			count++
		}
		if count < 2 {
			continue
		}
		scope, dev := c.lookupIP(ip)
		act := CrossActor{
			IP:      ip,
			Scope:   scope,
			Device:  dev.name,
			NamedBy: dev.namedBy,
		}
		var siteSet []tagCount
		if inFW {
			act.FWBlocked = fwSlot.exact
			act.FWKinds = topTags(fwSlot.aux.topKinds, 3)
		}
		if inWAF {
			act.WAFBlocked = wafSlot.aux.blocked
			act.WAFWouldBlock = wafSlot.aux.wouldBlock
			for _, tc := range wafSlot.aux.sites {
				addTag(&siteSet, tc.tag, 6)
			}
		}
		if inReq {
			act.ProxyRequests = reqSlot.exact
			act.Proxy4xx = reqSlot.aux.s4xx
			act.Proxy5xx = reqSlot.aux.s5xx
			for _, tc := range reqSlot.aux.sites {
				addTag(&siteSet, tc.tag, 6)
			}
		}
		act.Sites = topTags(siteSet, 4)
		actors = append(actors, act)
	}
	slices.SortFunc(actors, func(a, b CrossActor) int {
		sa := a.FWBlocked + a.WAFBlocked*3 + a.WAFWouldBlock*2 + a.Proxy5xx*3 + a.Proxy4xx
		sb := b.FWBlocked + b.WAFBlocked*3 + b.WAFWouldBlock*2 + b.Proxy5xx*3 + b.Proxy4xx
		return cmp.Or(cmp.Compare(sb, sa), cmp.Compare(b.ProxyRequests, a.ProxyRequests), strings.Compare(a.IP, b.IP))
	})
	if len(actors) > maxTopRows {
		actors = actors[:maxTopRows]
	}
	for _, a := range actors {
		seenIPs[a.IP] = true
	}

	var bursts []TimelineBucket
	if len(c.timeline) > 0 {
		totalScore := 0
		for _, b := range c.timeline {
			totalScore += bucketScore(b)
		}
		avg := float64(totalScore) / float64(len(c.timeline))
		for _, b := range c.timeline {
			sc := bucketScore(b)
			if sc >= 20 && float64(sc) > 3.0*avg {
				bursts = append(bursts, b)
			}
		}
	}
	if len(actors) == 0 && len(bursts) == 0 {
		return nil
	}
	return &Correlations{SharedActors: actors, BurstBuckets: bursts}
}

func bucketScore(b TimelineBucket) int {
	return b.FWBlocked + b.WAFBlocked + b.WAFWouldBlock + b.Proxy5xx
}

func (c *Collector) buildFindings(fw *FirewallDigest, waf *WAFDigest, req *RequestsDigest, corr *Correlations) []AnalysisFinding {
	out := []AnalysisFinding{}
	add := func(code string, level AnalysisLevel, source, title, detail string) {
		out = append(out, AnalysisFinding{
			ID:     "f-" + code,
			Code:   code,
			Level:  level,
			Source: source,
			Title:  title,
			Detail: detail,
		})
	}

	if fw != nil {
		kindCount := func(k string) int {
			if s := c.fwByKind.Get(k); s != nil {
				return s.exact
			}
			return 0
		}
		scan := kindCount("protect-scanner")
		syn := kindCount("protect-synflood")
		icmp := kindCount("protect-icmpflood")
		if scan+syn+icmp >= 20 || syn+icmp >= 10 {
			add("fw_scanner_flood", LevelWarn, SourceFirewall,
				"Scan or flood protection triggered",
				fmt.Sprintf("%d scanner drops, %d SYN-flood drops, %d ICMP-flood drops.", scan, syn, icmp))
		}

		hard := kindCount("block-spoofed") + kindCount("block-tcp-flags") + kindCount("block-impossible") +
			kindCount("block-ip-options") + kindCount("block-routing-header") + kindCount("block-hop-by-hop")
		if hard >= 10 {
			add("fw_hardening", LevelWarn, SourceFirewall,
				"Malformed or spoofed packets dropped",
				fmt.Sprintf("%d packets hit packet hardening or anti-spoofing rules.", hard))
		}

		if fw.HasBaseline && fw.BaselineCoveredHours > 0 {
			st := c.statuses[SourceFirewall]
			pHours := c.primaryHours(st)
			cur := fw.Blocked
			if c.window.Name == "7d" && len(c.timeline) == 14 {
				cur = c.timeline[12].FWBlocked + c.timeline[13].FWBlocked
			}
			if spiked(cur, pHours, fw.BaselineBlocked, fw.BaselineCoveredHours, 50, 100) {
				add("fw_block_spike", LevelWarn, SourceFirewall,
					"Firewall blocks spiked above baseline",
					fmt.Sprintf("%.1f blocked/hr vs %.1f blocked/hr in the baseline.",
						ratePerHour(cur, pHours), ratePerHour(fw.BaselineBlocked, fw.BaselineCoveredHours)))
			}
		}

		for _, src := range fw.TopBlockedSources {
			if src.DistinctPorts >= 10 && src.Count >= 20 {
				add("fw_port_sweep", LevelWarn, SourceFirewall,
					"Port sweep detected",
					fmt.Sprintf("%s hit %d distinct ports (%d blocked packets).", labelActor(src.IP, src.Device), src.DistinctPorts, src.Count))
				break
			}
		}

		intTotal := 0
		for _, src := range fw.InternalBlocked {
			intTotal += src.Count
		}
		if len(fw.InternalBlocked) > 0 && (fw.InternalBlocked[0].Count >= 10 || intTotal >= 25) {
			top := fw.InternalBlocked[0]
			add("fw_internal_blocks", LevelWarn, SourceFirewall,
				"Internal device generating blocked traffic",
				fmt.Sprintf("%d blocked packets from %d internal source(s); top %s (%d).",
					intTotal, len(fw.InternalBlocked), labelActor(top.IP, top.Device), top.Count))
		}

		dnsEnf := kindCount("block-dot") + kindCount("block-doh")
		if dnsEnf >= 5 {
			lvl := LevelInfo
			if dnsEnf >= 50 {
				lvl = LevelWarn
			}
			add("fw_dns_enforcement", lvl, SourceFirewall,
				"Clients attempting external DoT or DoH",
				fmt.Sprintf("%d packets blocked by DNS enforcement (DoT/DoH).", dnsEnf))
		}
	}

	if waf != nil {
		if waf.HasBaseline && waf.BaselineCoveredHours > 0 {
			st := c.statuses[SourceWAF]
			pHours := c.primaryHours(st)
			cur := waf.Blocked + waf.WouldBlock
			if c.window.Name == "7d" && len(c.timeline) == 14 {
				cur = c.timeline[12].WAFBlocked + c.timeline[12].WAFWouldBlock +
					c.timeline[13].WAFBlocked + c.timeline[13].WAFWouldBlock
			}
			base := waf.BaselineBlocked + waf.BaselineWouldBlock
			if spiked(cur, pHours, base, waf.BaselineCoveredHours, 20, 50) {
				add("waf_block_spike", LevelWarn, SourceWAF,
					"WAF blocks spiked above baseline",
					fmt.Sprintf("%.1f events/hr vs %.1f events/hr in the baseline.",
						ratePerHour(cur, pHours), ratePerHour(base, waf.BaselineCoveredHours)))
			}
		}

		if waf.WouldBlock >= 10 {
			lvl := LevelInfo
			if waf.WouldBlock >= 50 {
				lvl = LevelWarn
			}
			add("waf_high_would_block", lvl, SourceWAF,
				"Detection-only WAF rules matching frequently",
				fmt.Sprintf("%d would-block events; review for false positives or probing on detect-only sites.", waf.WouldBlock))
		}

		for _, cl := range waf.TopClients {
			if cl.Blocked+cl.WouldBlock >= 20 {
				add("waf_concentrated_client", LevelWarn, SourceWAF,
					"Single client triggering repeated WAF hits",
					fmt.Sprintf("%s triggered %d blocked and %d would-block events.",
						labelActor(cl.Client, cl.Device), cl.Blocked, cl.WouldBlock))
				break
			}
		}

		for _, slot := range c.wafIntClients.Top(5, strings.Compare) {
			if slot.aux.blocked+slot.aux.wouldBlock >= 5 {
				_, dev := c.lookupIP(slot.key)
				add("waf_lan_hits", LevelWarn, SourceWAF,
					"Internal client triggering WAF rules",
					fmt.Sprintf("%s had %d blocked and %d would-block WAF events.",
						labelActor(slot.key, dev.name), slot.aux.blocked, slot.aux.wouldBlock))
				break
			}
		}
	}

	if req != nil {
		s5Spiked := false
		if req.HasBaseline && req.BaselineCoveredHours > 0 {
			st := c.statuses[SourceRequests]
			pHours := c.primaryHours(st)
			cur5 := req.Status5xx
			if c.window.Name == "7d" && len(c.timeline) == 14 {
				cur5 = c.timeline[12].Proxy5xx + c.timeline[13].Proxy5xx
			}
			s5Spiked = spiked(cur5, pHours, req.Baseline5xx, req.BaselineCoveredHours, 5, 10)
		}
		if req.Status5xx >= 10 || (req.Status5xx >= 5 && req.Total > 0 && req.Status5xx*20 >= req.Total) || s5Spiked {
			add("proxy_5xx_spike", LevelWarn, SourceRequests,
				"Reverse proxy 5xx server errors",
				fmt.Sprintf("%d 5xx responses out of %d requests.", req.Status5xx, req.Total))
		}

		if req.Total > 0 {
			pct4 := float64(req.Status4xx) * 100 / float64(req.Total)
			if req.Status4xx >= 100 && pct4 >= 25 {
				add("proxy_4xx_heavy", LevelWarn, SourceRequests,
					"High rate of 4xx client errors",
					fmt.Sprintf("%d 4xx responses (%.0f%% of %d requests).", req.Status4xx, pct4, req.Total))
			} else if req.Status4xx >= 50 && pct4 >= 20 {
				add("proxy_4xx_heavy", LevelInfo, SourceRequests,
					"Elevated 4xx client errors",
					fmt.Sprintf("%d 4xx responses (%.0f%% of %d requests).", req.Status4xx, pct4, req.Total))
			}
		}

		slowTotal := c.reqSlowTotal
		maxDur := c.reqMaxDurMs
		if slowTotal >= 20 || (slowTotal > 0 && maxDur >= 10000) {
			add("proxy_slow", LevelWarn, SourceRequests,
				"Slow proxy responses",
				fmt.Sprintf("%d responses took 2s or longer (peak %.1fs).", slowTotal, float64(maxDur)/1000))
		} else if slowTotal >= 5 {
			add("proxy_slow", LevelInfo, SourceRequests,
				"Some slow proxy responses",
				fmt.Sprintf("%d responses took 2s or longer (peak %.1fs).", slowTotal, float64(maxDur)/1000))
		}

		unmatchedTotal := 0
		for _, u := range req.UnmatchedHosts {
			unmatchedTotal += u.Count
		}
		if unmatchedTotal >= 10 {
			add("proxy_unmatched_hosts", LevelInfo, SourceRequests,
				"Requests for unconfigured hostnames",
				fmt.Sprintf("%d requests hit hostnames no reverse proxy site claims.", unmatchedTotal))
		}
	}

	if corr != nil && len(corr.SharedActors) > 0 {
		top := corr.SharedActors[0]
		add("cross_log_actor", LevelWarn, SourceCrossLog,
			"Clients active across multiple log layers",
			fmt.Sprintf("%d address(es) appeared across multiple logs; top %s.",
				len(corr.SharedActors), labelActor(top.IP, top.Device)))
	}

	slices.SortFunc(out, func(a, b AnalysisFinding) int {
		return cmp.Or(cmp.Compare(a.Level.rank(), b.Level.rank()), strings.Compare(a.Source, b.Source), strings.Compare(a.Code, b.Code))
	})
	return out
}

func (c *Collector) buildContext(seenRuleIDs, seenIPs map[string]bool) AnalysisContext {
	ctx := AnalysisContext{Timezone: "UTC"}
	if c.cfg != nil {
		if tz := cleanCap(c.cfg.System.Timezone, 64); tz != "" {
			ctx.Timezone = tz
		}
		for _, z := range c.cfg.Zones {
			if name := cleanCap(z.Name, 64); name != "" {
				ctx.Zones = append(ctx.Zones, ContextZone{Name: name, External: z.External})
			}
		}
		if c.cfg.ProxyEnabled() {
			siteWAF := c.siteWAFInfo()
			for _, s := range c.cfg.Services.Proxy.Sites {
				if !s.Enabled {
					continue
				}
				hosts := make([]string, 0, min(len(s.Hosts), 8))
				for _, h := range s.Hosts {
					if len(hosts) == 8 {
						break
					}
					if ch := cleanCap(h, capHost); ch != "" {
						hosts = append(hosts, ch)
					}
				}
				info := siteWAF[s.ID]
				ctx.Sites = append(ctx.Sites, ContextSite{
					ID:         cleanCap(s.ID, 64),
					Hosts:      hosts,
					WAFMode:    info.mode,
					WAFProfile: info.profile,
				})
			}
		}
		for _, r := range c.cfg.Rules {
			if !seenRuleIDs[r.ID] {
				continue
			}
			ctx.Rules = append(ctx.Rules, ContextRule{
				ID:          cleanCap(r.ID, 64),
				Zone:        cleanCap(r.Zone, 64),
				Action:      cleanCap(string(r.Action), 16),
				Description: cleanCap(r.Description, capDesc),
			})
			if len(ctx.Rules) >= maxContextRules {
				break
			}
		}
	}

	var devs []ContextDevice
	addedDev := map[netip.Addr]bool{}
	for raw := range seenIPs {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || ip.Is4In6() {
			continue
		}
		u := ip.Unmap()
		if addedDev[u] {
			continue
		}
		if d, ok := c.devices[u]; ok && d.name != "" {
			addedDev[u] = true
			devs = append(devs, ContextDevice{IP: u.String(), Name: d.name, NamedBy: d.namedBy})
		}
	}
	slices.SortFunc(devs, func(a, b ContextDevice) int { return strings.Compare(a.IP, b.IP) })
	if len(devs) > maxContextDevs {
		devs = devs[:maxContextDevs]
	}
	ctx.Devices = devs
	return ctx
}

type siteWAFMeta struct {
	mode    string
	profile string
}

func (c *Collector) siteWAFInfo() map[string]siteWAFMeta {
	out := map[string]siteWAFMeta{}
	if c.cfg == nil {
		return out
	}
	for _, s := range c.cfg.Services.Proxy.Sites {
		if s.WAF == "" {
			continue
		}
		mode := "detect"
		if p, ok := c.cfg.Services.Proxy.Profile(s.WAF); ok && p.Mode != "" {
			mode = cleanCap(p.Mode, 16)
		}
		out[s.ID] = siteWAFMeta{mode: mode, profile: cleanCap(s.WAF, 64)}
	}
	return out
}

func (c *Collector) ruleDescriptionMap() map[string]string {
	out := map[string]string{}
	if c.cfg == nil {
		return out
	}
	for _, r := range c.cfg.Rules {
		if r.ID != "" && r.Description != "" {
			out[r.ID] = cleanCap(r.Description, capDesc)
		}
	}
	return out
}

func (c *Collector) lookupIP(raw string) (string, resolvedDevice) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || ip.Zone() != "" {
		return "", resolvedDevice{}
	}
	if ip.Is4In6() {
		return "ipv4-mapped", resolvedDevice{}
	}
	ip = ip.Unmap()
	return addrScope(ip, c.routerIPs, c.broadcasts), c.devices[ip]
}

func (c *Collector) addrScopeStr(raw string) string {
	scope, _ := c.lookupIP(raw)
	return scope
}

// allRedactPrefixes collects RedactPaths across ALL sites (enabled or disabled)
// so historical logs written before a site was disabled are still redacted.
func allRedactPrefixes(cfg *model.Config) []string {
	if cfg == nil {
		return nil
	}
	var out []string
	for _, s := range cfg.Services.Proxy.Sites {
		out = append(out, s.RedactPaths...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func buildDeviceMap(cfg *model.Config, leases []propose.Device) map[netip.Addr]resolvedDevice {
	out := map[netip.Addr]resolvedDevice{}
	if cfg != nil {
		local := model.NormalizeDomain(cfg.Services.DNS.Domain)
		for _, l := range cfg.Services.DHCP.StaticLeases {
			name := cleanCap(l.Hostname, capDevice)
			if name == "" {
				continue
			}
			if a, err := netip.ParseAddr(strings.TrimSpace(l.IP)); err == nil && a.Zone() == "" {
				out[a.Unmap()] = resolvedDevice{name: name, namedBy: "admin"}
			}
			for _, a := range l.IPv6Addrs(cfg) {
				out[a.Unmap()] = resolvedDevice{name: name, namedBy: "admin"}
			}
		}
		for _, h := range cfg.Services.DNS.HostOverrides {
			name := cleanCap(h.FQDN(local), capDevice)
			if name == "" {
				continue
			}
			if a, err := netip.ParseAddr(strings.TrimSpace(h.IP)); err == nil && a.Zone() == "" {
				if _, exists := out[a.Unmap()]; !exists {
					out[a.Unmap()] = resolvedDevice{name: name, namedBy: "admin"}
				}
			}
		}
	}
	for _, d := range leases {
		name := cleanCap(d.Name, capDevice)
		if name == "" {
			continue
		}
		for _, a := range d.Addrs {
			if !a.IsValid() || a.Zone() != "" {
				continue
			}
			u := a.Unmap()
			if _, exists := out[u]; !exists {
				out[u] = resolvedDevice{name: name, namedBy: "device"}
			}
		}
	}
	return out
}

func routerAddrsAndBroadcasts(cfg *model.Config, live []netip.Prefix) (routerIPs, broadcasts map[netip.Addr]bool) {
	routerIPs = make(map[netip.Addr]bool, len(live))
	broadcasts = map[netip.Addr]bool{}
	add := func(p netip.Prefix) {
		if !p.IsValid() || p.Addr().Zone() != "" {
			return
		}
		routerIPs[p.Addr().Unmap()] = true
		if b, ok := directedBroadcast(p); ok {
			broadcasts[b] = true
		}
	}
	for _, p := range live {
		add(p)
	}
	if cfg == nil {
		return routerIPs, broadcasts
	}
	for _, in := range cfg.Interfaces {
		if !in.Enabled {
			continue
		}
		for _, raw := range []string{in.IPv4.Address, in.IPv6.Address} {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				add(p)
			}
		}
	}
	return routerIPs, broadcasts
}

func directedBroadcast(p netip.Prefix) (netip.Addr, bool) {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() <= 0 || p.Bits() > 30 {
		return netip.Addr{}, false
	}
	b := p.Masked().Addr().As4()
	host := ^uint32(0) >> p.Bits()
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(b[:])|host)
	return netip.AddrFrom4(b), true
}

func addrScope(ip netip.Addr, routerIPs, broadcasts map[netip.Addr]bool) string {
	switch {
	case ip.Is4In6():
		return "ipv4-mapped"
	case ip.IsUnspecified():
		return "unspecified"
	case ip == limitedBroadcast || broadcasts[ip]:
		return "broadcast"
	case ip.IsMulticast():
		return "multicast"
	case ip.IsLoopback():
		return "loopback"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	case routerIPs[ip]:
		return "this router"
	case cgnatPrefix.Contains(ip):
		return "shared"
	case ip.IsPrivate():
		return "private"
	default:
		return "public"
	}
}

func isInternalScope(scope string) bool {
	return scope == "private" || scope == "shared" || scope == "link-local"
}

func classifyFWAction(action, kind string) (blocked, allowed bool) {
	switch action {
	case "drop", "reject":
		return true, false
	case "accept":
		return false, true
	case "":
		if kind == "zone-drop" || kind == "default-drop" || kind == "block-private" || kind == "block-bogons" || fwlog.SystemKinds[kind] {
			return true, false
		}
	}
	return false, false
}

func isHighSignalFWKind(kind string) bool {
	return fwlog.SystemKinds[kind]
}

func fwZone(e *fwlog.Entry, cfg *model.Config) string {
	if e.Zone != "" || e.InIface == "" || cfg == nil {
		return e.Zone
	}
	if in, ok := cfg.Interface(e.InIface); ok && in.Enabled && in.Zone != "" {
		return in.Zone
	}
	return ""
}

func portLabel(proto string, port uint16) string {
	if proto == "" {
		return strconv.Itoa(int(port))
	}
	return proto + "/" + strconv.Itoa(int(port))
}

func ratePerHour(count int, hours float64) float64 {
	if hours <= 0 {
		return 0
	}
	return float64(count) / hours
}

func spiked(cur int, curHours float64, base int, baseHours float64, minCur, zeroBaseMin int) bool {
	if curHours <= 0 || baseHours <= 0 || cur < minCur {
		return false
	}
	curRate := ratePerHour(cur, curHours)
	baseRate := ratePerHour(base, baseHours)
	if base == 0 {
		return cur >= zeroBaseMin
	}
	return curRate >= 2.5*baseRate
}

func roundHours(h float64) float64 {
	return math.Round(h*100) / 100
}

func labelActor(ip, device string) string {
	if device == "" {
		return ip
	}
	return fmt.Sprintf("%s (%s)", ip, device)
}

func mergeFWSamples(hard, internal, gen, fall []FWSample, limit int) []FWSample {
	out := make([]FWSample, 0, limit)
	for _, list := range [][]FWSample{hard, internal, gen, fall} {
		for _, s := range list {
			if len(out) >= limit {
				break
			}
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b FWSample) int { return b.Time.Compare(a.Time) })
	return out
}

func mergeWAFSamples(pri, gen, fall []WAFSample, limit int) []WAFSample {
	out := make([]WAFSample, 0, limit)
	for _, list := range [][]WAFSample{pri, gen, fall} {
		for _, s := range list {
			if len(out) >= limit {
				break
			}
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b WAFSample) int { return b.Time.Compare(a.Time) })
	return out
}

func mergeReqSamples(s5, slow, unm, s4 []ReqSample, limit int) []ReqSample {
	out := make([]ReqSample, 0, limit)
	for _, list := range [][]ReqSample{s5, slow, unm, s4} {
		for _, s := range list {
			if len(out) >= limit {
				break
			}
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b ReqSample) int { return b.Time.Compare(a.Time) })
	return out
}

func compareFWPortKey(a, b fwPortKey) int {
	return cmp.Or(strings.Compare(a.proto, b.proto), cmp.Compare(a.port, b.port))
}

func compareFWRuleKey(a, b fwRuleKey) int {
	return cmp.Or(strings.Compare(a.kind, b.kind), strings.Compare(a.ruleID, b.ruleID), strings.Compare(a.action, b.action))
}

func compareWAFPathKey(a, b wafPathKey) int {
	return cmp.Or(strings.Compare(a.site, b.site), strings.Compare(a.method, b.method), strings.Compare(a.path, b.path))
}

func compareReqErrKey(a, b reqErrKey) int {
	return cmp.Or(strings.Compare(a.site, b.site), strings.Compare(a.method, b.method), strings.Compare(a.path, b.path), cmp.Compare(a.status, b.status), strings.Compare(a.by, b.by))
}

func compareReqSlowKey(a, b reqSlowKey) int {
	return cmp.Or(strings.Compare(a.site, b.site), strings.Compare(a.method, b.method), strings.Compare(a.path, b.path))
}

func bestSlot[K comparable, V any](a, b *topKSlot[K, V]) *topKSlot[K, V] {
	if a == nil {
		return b
	}
	if b == nil || a.exact >= b.exact {
		return a
	}
	return b
}
