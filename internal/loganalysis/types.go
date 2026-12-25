// Package loganalysis aggregates firewall, reverse proxy WAF, and reverse
// proxy request logs over a time window, computes deterministic anomaly checks
// and cross-log correlations, keeps recent runs in memory, and builds/decodes
// optional AI analysis calls.
package loganalysis

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// AnalysisLevel is the severity of a deterministic Ostiole finding or overall run.
type AnalysisLevel string

// Finding levels, worst first.
const (
	LevelWarn AnalysisLevel = "warn"
	LevelInfo AnalysisLevel = "info"
	LevelOK   AnalysisLevel = "ok"
)

func (l AnalysisLevel) rank() int {
	switch l {
	case LevelWarn:
		return 0
	case LevelInfo:
		return 1
	}
	return 2
}

func worse(a, b AnalysisLevel) AnalysisLevel {
	if b.rank() < a.rank() {
		return b
	}
	return a
}

// Source identifiers accepted by the API and reported in digests.
const (
	SourceFirewall = "firewall"
	SourceWAF      = "waf"
	SourceRequests = "requests"
	SourceCrossLog = "cross-log"
)

// AllSources lists every log source in canonical display order.
var AllSources = []string{SourceFirewall, SourceWAF, SourceRequests}

// WindowSpec defines one supported analysis time window.
type WindowSpec struct {
	Name        string
	Span        time.Duration
	BucketCount int
	HasBaseline bool
}

// ParseWindow validates a window token ("1h", "6h", "24h", "7d"; empty is "24h").
func ParseWindow(raw string) (WindowSpec, bool) {
	switch raw {
	case "1h":
		return WindowSpec{Name: "1h", Span: time.Hour, BucketCount: 12, HasBaseline: true}, true
	case "6h":
		return WindowSpec{Name: "6h", Span: 6 * time.Hour, BucketCount: 12, HasBaseline: true}, true
	case "", "24h":
		return WindowSpec{Name: "24h", Span: 24 * time.Hour, BucketCount: 24, HasBaseline: true}, true
	case "7d":
		return WindowSpec{Name: "7d", Span: 7 * 24 * time.Hour, BucketCount: 14, HasBaseline: false}, true
	}
	return WindowSpec{}, false
}

// NewID generates a random 128-bit hex analysis identifier.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// AI state values stored on AIResult.
const (
	AIStateOK     = "ok"
	AIStateFailed = "failed"
)

// AI failure reasons matching report/propose conventions.
const (
	ReasonRefused   = "refused"
	ReasonTruncated = "truncated_reply"
	ReasonBadReply  = "bad_reply"
)

// SourceStatus reports whether a log source was available, enabled, included,
// and how much of the requested window was actually scanned.
type SourceStatus struct {
	Source          string     `json:"source"`
	Available       bool       `json:"available"`
	Enabled         bool       `json:"enabled"`
	Included        bool       `json:"included"`
	Reason          string     `json:"reason,omitempty"`
	Scanned         int        `json:"scanned"`
	BaselineScanned int        `json:"baselineScanned,omitempty"`
	CoveredFrom     *time.Time `json:"coveredFrom,omitempty"`
	Truncated       bool       `json:"truncated,omitempty"`
	SampledCap      bool       `json:"sampledCap,omitempty"`
}

// CountItem is a ranked key and exact observed count, with optional baseline.
type CountItem struct {
	Key      string `json:"key"`
	Count    int    `json:"count"`
	Baseline int    `json:"baseline,omitempty"`
}

// FWSourceItem summarises one top blocked source IP in the firewall log.
type FWSourceItem struct {
	IP            string   `json:"ip"`
	Scope         string   `json:"scope,omitempty"`
	Device        string   `json:"device,omitempty"`
	NamedBy       string   `json:"namedBy,omitempty"`
	Count         int      `json:"count"`
	DistinctPorts int      `json:"distinctPorts"`
	TopKinds      []string `json:"topKinds,omitempty"`
	TopPorts      []string `json:"topPorts,omitempty"`
}

// FWPortItem summarises one top targeted destination port in the firewall log.
type FWPortItem struct {
	Proto           string `json:"proto"`
	Port            uint16 `json:"port"`
	Count           int    `json:"count"`
	DistinctSources int    `json:"distinctSources"`
}

// FWRuleItem summarises one top matched rule or system drop kind.
type FWRuleItem struct {
	Kind        string `json:"kind"`
	RuleID      string `json:"ruleId,omitempty"`
	Description string `json:"description,omitempty"`
	Action      string `json:"action,omitempty"`
	Count       int    `json:"count"`
}

// FWSample is one bounded sample blocked firewall packet.
type FWSample struct {
	Time     time.Time `json:"time"`
	Action   string    `json:"action,omitempty"`
	Kind     string    `json:"kind"`
	RuleID   string    `json:"ruleId,omitempty"`
	Zone     string    `json:"zone,omitempty"`
	In       string    `json:"in,omitempty"`
	Out      string    `json:"out,omitempty"`
	Proto    string    `json:"proto,omitempty"`
	Src      string    `json:"src,omitempty"`
	Dst      string    `json:"dst,omitempty"`
	DstPort  uint16    `json:"dstPort,omitempty"`
	TCPFlags string    `json:"tcpFlags,omitempty"`
	ICMPType *uint8    `json:"icmpType,omitempty"`
}

// FirewallDigest is the deterministic summary of the firewall log.
type FirewallDigest struct {
	Total                int            `json:"total"`
	Allowed              int            `json:"allowed"`
	Blocked              int            `json:"blocked"`
	UnknownAction        int            `json:"unknownAction,omitempty"`
	BaselineBlocked      int            `json:"baselineBlocked,omitempty"`
	BaselineCoveredHours float64        `json:"baselineCoveredHours,omitempty"`
	HasBaseline          bool           `json:"hasBaseline,omitempty"`
	ByKind               []CountItem    `json:"byKind,omitempty"`
	ByZone               []CountItem    `json:"byZone,omitempty"`
	ByProto              []CountItem    `json:"byProto,omitempty"`
	TopBlockedSources    []FWSourceItem `json:"topBlockedSources,omitempty"`
	TopTargetedPorts     []FWPortItem   `json:"topTargetedPorts,omitempty"`
	TopRules             []FWRuleItem   `json:"topRules,omitempty"`
	InternalBlocked      []FWSourceItem `json:"internalBlocked,omitempty"`
	Samples              []FWSample     `json:"samples,omitempty"`
}

// WAFSiteItem summarises WAF events for one reverse proxy site.
type WAFSiteItem struct {
	Site            string `json:"site"`
	WAFMode         string `json:"wafMode,omitempty"`
	WAFProfile      string `json:"wafProfile,omitempty"`
	Blocked         int    `json:"blocked"`
	WouldBlock      int    `json:"wouldBlock"`
	Matched         int    `json:"matched"`
	DistinctClients int    `json:"distinctClients"`
}

// WAFClientItem summarises WAF events from one client IP.
type WAFClientItem struct {
	Client     string   `json:"client"`
	Scope      string   `json:"scope,omitempty"`
	Device     string   `json:"device,omitempty"`
	NamedBy    string   `json:"namedBy,omitempty"`
	Blocked    int      `json:"blocked"`
	WouldBlock int      `json:"wouldBlock"`
	Matched    int      `json:"matched"`
	Sites      []string `json:"sites,omitempty"`
	TopRules   []int    `json:"topRules,omitempty"`
}

// WAFRuleItem summarises one triggered WAF rule ID.
type WAFRuleItem struct {
	ID              int      `json:"id"`
	Message         string   `json:"message,omitempty"`
	Severity        string   `json:"severity,omitempty"`
	Count           int      `json:"count"`
	Blocked         int      `json:"blocked"`
	WouldBlock      int      `json:"wouldBlock"`
	DistinctClients int      `json:"distinctClients"`
	TopPaths        []string `json:"topPaths,omitempty"`
}

// WAFPathItem summarises one targeted path in WAF events.
type WAFPathItem struct {
	Site       string `json:"site,omitempty"`
	Method     string `json:"method,omitempty"`
	Path       string `json:"path"`
	Count      int    `json:"count"`
	Blocked    int    `json:"blocked"`
	WouldBlock int    `json:"wouldBlock"`
}

// WAFSample is one bounded redacted sample WAF event (timed by Entry.Logged).
type WAFSample struct {
	Time        time.Time `json:"time"`
	Site        string    `json:"site,omitempty"`
	Client      string    `json:"client,omitempty"`
	Method      string    `json:"method,omitempty"`
	URI         string    `json:"uri,omitempty"`
	Status      int       `json:"status,omitempty"`
	Verdict     string    `json:"verdict"`
	RuleIDs     []int     `json:"ruleIds,omitempty"`
	RuleMessage string    `json:"ruleMessage,omitempty"`
	Evidence    string    `json:"evidence,omitempty"`
}

// WAFDigest is the deterministic summary of reverse proxy WAF events.
type WAFDigest struct {
	Total                int             `json:"total"`
	Blocked              int             `json:"blocked"`
	WouldBlock           int             `json:"wouldBlock"`
	Matched              int             `json:"matched"`
	BaselineBlocked      int             `json:"baselineBlocked,omitempty"`
	BaselineWouldBlock   int             `json:"baselineWouldBlock,omitempty"`
	BaselineCoveredHours float64         `json:"baselineCoveredHours,omitempty"`
	HasBaseline          bool            `json:"hasBaseline,omitempty"`
	BySite               []WAFSiteItem   `json:"bySite,omitempty"`
	TopClients           []WAFClientItem `json:"topClients,omitempty"`
	TopRules             []WAFRuleItem   `json:"topRules,omitempty"`
	TopPaths             []WAFPathItem   `json:"topPaths,omitempty"`
	Samples              []WAFSample     `json:"samples,omitempty"`
}

// ReqSiteItem summarises proxy requests for one site.
type ReqSiteItem struct {
	Site          string `json:"site"`
	Total         int    `json:"total"`
	S2xx          int    `json:"s2xx"`
	S3xx          int    `json:"s3xx"`
	S4xx          int    `json:"s4xx"`
	S5xx          int    `json:"s5xx"`
	ByProxy       int    `json:"byProxy"`
	ByWAF         int    `json:"byWaf"`
	MaxDurationMs int64  `json:"maxDurationMs"`
	SlowCount     int    `json:"slowCount"`
	Bytes         int64  `json:"bytes"`
}

// StatusCount counts responses of one HTTP status code.
type StatusCount struct {
	Status int `json:"status"`
	Count  int `json:"count"`
}

// ReqClientItem summarises proxy requests from one client IP.
type ReqClientItem struct {
	Client        string `json:"client"`
	Scope         string `json:"scope,omitempty"`
	Device        string `json:"device,omitempty"`
	NamedBy       string `json:"namedBy,omitempty"`
	Total         int    `json:"total"`
	S4xx          int    `json:"s4xx"`
	S5xx          int    `json:"s5xx"`
	ByWAF         int    `json:"byWaf"`
	DistinctPaths int    `json:"distinctPaths"`
}

// ReqPathItem summarises one error path (4xx or 5xx) in proxy requests.
type ReqPathItem struct {
	Site            string `json:"site,omitempty"`
	Method          string `json:"method,omitempty"`
	Path            string `json:"path"`
	Status          int    `json:"status"`
	By              string `json:"by,omitempty"`
	Count           int    `json:"count"`
	DistinctClients int    `json:"distinctClients"`
}

// ReqSlowItem summarises one slow path (>= 2s) in proxy requests.
type ReqSlowItem struct {
	Site          string `json:"site,omitempty"`
	Method        string `json:"method,omitempty"`
	Path          string `json:"path"`
	Count         int    `json:"count"`
	MaxDurationMs int64  `json:"maxDurationMs"`
	AvgDurationMs int64  `json:"avgDurationMs"`
}

// ReqAgentItem summarises one user agent string in proxy requests.
type ReqAgentItem struct {
	Agent           string `json:"agent"`
	Count           int    `json:"count"`
	ErrorCount      int    `json:"errorCount"`
	DistinctClients int    `json:"distinctClients"`
}

// ReqSample is one bounded redacted anomalous proxy request.
type ReqSample struct {
	Time       time.Time `json:"time"`
	Site       string    `json:"site,omitempty"`
	Client     string    `json:"client,omitempty"`
	Method     string    `json:"method,omitempty"`
	Host       string    `json:"host,omitempty"`
	Path       string    `json:"path,omitempty"`
	Status     int       `json:"status"`
	By         string    `json:"by,omitempty"`
	DurationMs int64     `json:"durationMs"`
	Bytes      int64     `json:"bytes"`
	Agent      string    `json:"agent,omitempty"`
}

// RequestsDigest is the deterministic summary of reverse proxy requests.
type RequestsDigest struct {
	Total                int             `json:"total"`
	Status2xx            int             `json:"status2xx"`
	Status3xx            int             `json:"status3xx"`
	Status4xx            int             `json:"status4xx"`
	Status5xx            int             `json:"status5xx"`
	BySite               int             `json:"bySite"`
	ByWAF                int             `json:"byWaf"`
	ByProxy              int             `json:"byProxy"`
	BytesTotal           int64           `json:"bytesTotal"`
	BaselineTotal        int             `json:"baselineTotal,omitempty"`
	Baseline4xx          int             `json:"baseline4xx,omitempty"`
	Baseline5xx          int             `json:"baseline5xx,omitempty"`
	BaselineCoveredHours float64         `json:"baselineCoveredHours,omitempty"`
	HasBaseline          bool            `json:"hasBaseline,omitempty"`
	Sites                []ReqSiteItem   `json:"sites,omitempty"`
	TopStatus            []StatusCount   `json:"topStatus,omitempty"`
	TopClients           []ReqClientItem `json:"topClients,omitempty"`
	TopErrorPaths        []ReqPathItem   `json:"topErrorPaths,omitempty"`
	SlowPaths            []ReqSlowItem   `json:"slowPaths,omitempty"`
	TopAgents            []ReqAgentItem  `json:"topAgents,omitempty"`
	UnmatchedHosts       []CountItem     `json:"unmatchedHosts,omitempty"`
	Samples              []ReqSample     `json:"samples,omitempty"`
}

// CrossActor is a client IP appearing across multiple log sources.
type CrossActor struct {
	IP            string   `json:"ip"`
	Scope         string   `json:"scope,omitempty"`
	Device        string   `json:"device,omitempty"`
	NamedBy       string   `json:"namedBy,omitempty"`
	FWBlocked     int      `json:"fwBlocked,omitempty"`
	WAFBlocked    int      `json:"wafBlocked,omitempty"`
	WAFWouldBlock int      `json:"wafWouldBlock,omitempty"`
	ProxyRequests int      `json:"proxyRequests,omitempty"`
	Proxy4xx      int      `json:"proxy4xx,omitempty"`
	Proxy5xx      int      `json:"proxy5xx,omitempty"`
	FWKinds       []string `json:"fwKinds,omitempty"`
	Sites         []string `json:"sites,omitempty"`
}

// TimelineBucket counts key events across one time slice of the window.
type TimelineBucket struct {
	From          time.Time `json:"from"`
	FWBlocked     int       `json:"fwBlocked"`
	FWAllowed     int       `json:"fwAllowed"`
	WAFBlocked    int       `json:"wafBlocked"`
	WAFWouldBlock int       `json:"wafWouldBlock"`
	ProxyTotal    int       `json:"proxyTotal"`
	Proxy4xx      int       `json:"proxy4xx"`
	Proxy5xx      int       `json:"proxy5xx"`
}

// Correlations holds cross-log actor overlaps and multi-log burst buckets.
type Correlations struct {
	SharedActors []CrossActor     `json:"sharedActors,omitempty"`
	BurstBuckets []TimelineBucket `json:"burstBuckets,omitempty"`
}

// AnalysisFinding is one deterministic anomaly or issue flagged by Ostiole's own checks.
type AnalysisFinding struct {
	ID     string        `json:"id"`
	Code   string        `json:"code"`
	Level  AnalysisLevel `json:"level"`
	Source string        `json:"source"`
	Title  string        `json:"title"`
	Detail string        `json:"detail,omitempty"`
}

// ContextZone is a safe snapshot of one configured firewall zone.
type ContextZone struct {
	Name     string `json:"name"`
	External bool   `json:"external,omitempty"`
}

// ContextSite is a safe snapshot of one configured reverse proxy site.
type ContextSite struct {
	ID         string   `json:"id"`
	Hosts      []string `json:"hosts,omitempty"`
	WAFMode    string   `json:"wafMode,omitempty"`
	WAFProfile string   `json:"wafProfile,omitempty"`
}

// ContextRule is a safe snapshot of one referenced firewall filter rule.
type ContextRule struct {
	ID          string `json:"id"`
	Zone        string `json:"zone,omitempty"`
	Action      string `json:"action,omitempty"`
	Description string `json:"description,omitempty"`
}

// ContextDevice is a safe snapshot of one matched LAN device.
type ContextDevice struct {
	IP      string `json:"ip"`
	Name    string `json:"name,omitempty"`
	NamedBy string `json:"namedBy,omitempty"`
}

// AnalysisContext snapshots only safe, relevant metadata at build time so
// previews and AI calls are deterministic and never leak secrets.
type AnalysisContext struct {
	Timezone string          `json:"timezone,omitempty"`
	Zones    []ContextZone   `json:"zones,omitempty"`
	Sites    []ContextSite   `json:"sites,omitempty"`
	Rules    []ContextRule   `json:"rules,omitempty"`
	Devices  []ContextDevice `json:"devices,omitempty"`
}

// AIAnomaly is one anomaly identified by the model, ordered most important first.
type AIAnomaly struct {
	Source   string `json:"source"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence,omitempty"`
}

// AIRecommendation is one model suggestion with an optional validated config ref.
type AIRecommendation struct {
	Kind string `json:"kind,omitempty"`
	Ref  string `json:"ref,omitempty"`
	Text string `json:"text"`
}

// AnalysisAIUsage records token counts reported by the AI endpoint.
type AnalysisAIUsage struct {
	In  int64 `json:"in"`
	Out int64 `json:"out"`
}

// AIResult is the optional AI narrative report attached to an Analysis.
type AIResult struct {
	State           string             `json:"state"`
	Reason          string             `json:"reason,omitempty"`
	Model           string             `json:"model,omitempty"`
	At              time.Time          `json:"at"`
	Summary         string             `json:"summary,omitempty"`
	Anomalies       []AIAnomaly        `json:"anomalies,omitempty"`
	TrafficSummary  []string           `json:"trafficSummary,omitempty"`
	Recommendations []AIRecommendation `json:"recommendations,omitempty"`
	Caveats         []string           `json:"caveats,omitempty"`
	Truncated       bool               `json:"truncated,omitempty"`
	Cut             bool               `json:"cut,omitempty"`
	Usage           *AnalysisAIUsage   `json:"usage,omitempty"`
}

// Analysis is one complete log analysis run (plain digest + findings + optional AI).
type Analysis struct {
	ID           string            `json:"id"`
	At           time.Time         `json:"at"`
	From         time.Time         `json:"from"`
	To           time.Time         `json:"to"`
	Window       string            `json:"window"`
	By           string            `json:"by,omitempty"`
	Level        AnalysisLevel     `json:"level"`
	Sources      []SourceStatus    `json:"sources"`
	Findings     []AnalysisFinding `json:"findings"`
	Firewall     *FirewallDigest   `json:"firewall,omitempty"`
	WAF          *WAFDigest        `json:"waf,omitempty"`
	Requests     *RequestsDigest   `json:"requests,omitempty"`
	Correlations *Correlations     `json:"correlations,omitempty"`
	Timeline     []TimelineBucket  `json:"timeline,omitempty"`
	Context      AnalysisContext   `json:"context"`
	AI           *AIResult         `json:"ai,omitempty"`
}

// AnalysisEntry is one summary row in the list of kept analyses.
type AnalysisEntry struct {
	ID           string        `json:"id"`
	At           time.Time     `json:"at"`
	From         time.Time     `json:"from"`
	To           time.Time     `json:"to"`
	Window       string        `json:"window"`
	By           string        `json:"by,omitempty"`
	Level        AnalysisLevel `json:"level"`
	Sources      []string      `json:"sources"`
	FindingCount int           `json:"findingCount"`
	Analysed     bool          `json:"analysed"`
}

// SummaryEntry projects Analysis to its compact list AnalysisEntry.
func (a Analysis) SummaryEntry() AnalysisEntry {
	srcs := make([]string, 0, len(a.Sources))
	for _, s := range a.Sources {
		if s.Included {
			srcs = append(srcs, s.Source)
		}
	}
	return AnalysisEntry{
		ID:           a.ID,
		At:           a.At,
		From:         a.From,
		To:           a.To,
		Window:       a.Window,
		By:           a.By,
		Level:        a.Level,
		Sources:      srcs,
		FindingCount: len(a.Findings),
		Analysed:     a.AI != nil && a.AI.State == AIStateOK,
	}
}
