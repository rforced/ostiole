package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"ostiole/internal/ai"
	"ostiole/internal/ai/endpoint"
	"ostiole/internal/audit"
	"ostiole/internal/auth"
	"ostiole/internal/fwlog"
	"ostiole/internal/loganalysis"
	"ostiole/internal/logfile"
	"ostiole/internal/logring"
	"ostiole/internal/logsearch"
	"ostiole/internal/model"
	"ostiole/internal/requestlog"
	"ostiole/internal/waflog"
)

const (
	logAnalysisClearName           = "log-analysis"
	logAnalysisMaxEntriesPerSource = 250_000
	logAnalysisTotalWallBudget     = 5 * time.Second
	logAnalysisMinSourceBudget     = 1500 * time.Millisecond
	logAnalysisBatchSize           = 256
)

func (a *api) registerLogAnalysis(mux *router) {
	mux.HandleFunc("GET /api/v1/diagnostics/log-analysis", a.read(a.logAnalysisList))
	mux.HandleFunc("POST /api/v1/diagnostics/log-analysis", a.read(a.logAnalysisBuild))
	mux.HandleFunc("DELETE /api/v1/diagnostics/log-analysis", a.admin(a.logAnalysisClear))
	mux.HandleFunc("GET /api/v1/diagnostics/log-analysis/sources", a.read(a.logAnalysisSources))
	mux.HandleFunc("GET /api/v1/diagnostics/log-analysis/{id}", a.read(a.logAnalysisGet))
	mux.HandleFunc("GET /api/v1/diagnostics/log-analysis/{id}/outgoing", a.write(a.needAI(a.logAnalysisOutgoing)))
	mux.HandleFunc("POST /api/v1/diagnostics/log-analysis/{id}/ai", a.write(a.needAI(a.logAnalysisAI)))
}

// analysisView strips By for callers who are not administrators.
func (a *api) analysisView(r *http.Request, an loganalysis.Analysis) loganalysis.Analysis {
	if !a.isAdmin(r) {
		an.By = ""
	}
	return an
}

func logAnalysisNeeds(s ai.Settings) *aiRefusal {
	if !s.LogAnalysis {
		return &aiRefusal{status: http.StatusConflict, code: "log_analysis_ai_off", msg: "AI log analysis is off"}
	}
	return nil
}

func (a *api) clearLogAnalyses() {
	if a.logAnalyses != nil {
		a.logAnalyses.Clear()
	}
}

func (a *api) logAnalysisList(w http.ResponseWriter, r *http.Request) error {
	entries := a.logAnalyses.List(time.Now(), a.memoryKeep())
	if !a.isAdmin(r) {
		for i := range entries {
			entries[i].By = ""
		}
	}
	writeJSON(w, http.StatusOK, entries)
	return nil
}

func (a *api) logAnalysisGet(w http.ResponseWriter, r *http.Request) error {
	an, ok := a.logAnalyses.Get(r.PathValue("id"), time.Now(), a.memoryKeep())
	if !ok {
		return &notFound{errors.New("no such log analysis; it may have aged out or been cleared")}
	}
	writeJSON(w, http.StatusOK, a.analysisView(r, an))
	return nil
}

func (a *api) logAnalysisClear(w http.ResponseWriter, r *http.Request) error {
	a.clearLogAnalyses()
	a.noteCleared(r, logAnalysisClearName)
	writeJSON(w, http.StatusOK, clearedReply{Cleared: true})
	return nil
}

func (a *api) logAnalysisSources(w http.ResponseWriter, _ *http.Request) error {
	cfg := a.engine.Effective()
	if cfg == nil {
		return &unavailable{errors.New("nothing is running yet")}
	}
	writeJSON(w, http.StatusOK, logAnalysisSourcesReply{
		Sources: a.sourceInfos(cfg),
		InFiles: a.logFiles != nil && cfg.System.Logging.Files.Enabled,
	})
	return nil
}

func (a *api) sourceInfos(cfg *model.Config) []logAnalysisSourceInfo {
	hasWAFSite := cfg.ProxyEnabled() && slices.ContainsFunc(cfg.Services.Proxy.Sites, func(s model.ProxySite) bool {
		return s.Enabled && s.WAF != ""
	})

	fwInfo := logAnalysisSourceInfo{Source: loganalysis.SourceFirewall}
	if a.fwlog != nil {
		fwInfo.Available = true
		fwInfo.Enabled = true
		held, oldest := a.fwlog.Held()
		fwInfo.Held = held
		if !oldest.IsZero() {
			fwInfo.Oldest = &oldest
		}
	} else {
		fwInfo.Reason = "Firewall log is not available on this daemon."
	}

	wafInfo := logAnalysisSourceInfo{Source: loganalysis.SourceWAF}
	if a.waflog != nil {
		wafInfo.Available = true
		held, oldest := a.waflog.Held()
		wafInfo.Held = held
		if !oldest.IsZero() {
			wafInfo.Oldest = &oldest
		}
		switch {
		case !cfg.ProxyEnabled():
			wafInfo.Reason = "Reverse proxy is disabled."
		case !hasWAFSite:
			wafInfo.Reason = "No enabled reverse proxy site uses a WAF profile."
		default:
			wafInfo.Enabled = true
		}
	} else {
		wafInfo.Reason = "WAF event log is not available."
	}

	reqInfo := logAnalysisSourceInfo{Source: loganalysis.SourceRequests}
	if a.requests != nil {
		reqInfo.Available = true
		held, oldest := a.requests.Held()
		reqInfo.Held = held
		if !oldest.IsZero() {
			reqInfo.Oldest = &oldest
		}
		switch {
		case !cfg.ProxyEnabled():
			reqInfo.Reason = "Reverse proxy is disabled."
		case !requestlog.Kept(cfg):
			reqInfo.Reason = "Log level does not record proxy requests (requires Info or Debug)."
		default:
			reqInfo.Enabled = true
		}
	} else {
		reqInfo.Reason = "Proxy request log is not available."
	}

	return []logAnalysisSourceInfo{fwInfo, wafInfo, reqInfo}
}

func (a *api) logAnalysisBuild(w http.ResponseWriter, r *http.Request) error {
	var req logAnalysisRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	win, ok := loganalysis.ParseWindow(req.Window)
	if !ok {
		return &badRequest{errors.New(`window must be "1h", "6h", "24h" or "7d"`)}
	}
	cfg := a.engine.Effective()
	if cfg == nil {
		return &unavailable{errors.New("nothing is running yet")}
	}
	infos := a.sourceInfos(cfg)
	byName := make(map[string]logAnalysisSourceInfo, len(infos))
	for _, info := range infos {
		byName[info.Source] = info
	}

	selected := map[string]bool{}
	if len(req.Sources) == 0 {
		for _, info := range infos {
			if info.Available && info.Enabled {
				selected[info.Source] = true
			}
		}
		if len(selected) == 0 {
			return &badRequest{errors.New("no enabled log sources are available to analyse")}
		}
	} else {
		for _, s := range req.Sources {
			info, known := byName[s]
			if !known {
				return &badRequest{fmt.Errorf("unknown source %q; expected firewall, waf or requests", s)}
			}
			if !info.Available || !info.Enabled {
				return &badRequest{fmt.Errorf("source %q is not enabled or available", s)}
			}
			selected[s] = true
		}
	}

	who := a.limiterKey(r)
	release, err := a.limits.holdLogAnalysis(who)
	if err != nil {
		return err
	}
	defer release()
	if err := a.limits.take("log-analysis-build", who); err != nil {
		return err
	}

	// Read Clear generation BEFORE touching any ring or file so a Clear during
	// the scan causes Add to reject the stale analysis.
	gen := a.logAnalyses.Gen()
	to := time.Now().UTC()
	from := to.Add(-win.Span)

	col := loganalysis.NewCollector(loganalysis.CollectorConfig{
		Window:       win,
		From:         from,
		To:           to,
		Cfg:          cfg,
		Devices:      a.aiDevices(),
		LivePrefixes: a.liveRouterPrefixes(),
	})

	active := make([]string, 0, len(selected))
	for _, name := range loganalysis.AllSources {
		info := byName[name]
		if selected[name] {
			active = append(active, name)
		} else {
			col.SetSourceStatus(loganalysis.SourceStatus{
				Source:    name,
				Available: info.Available,
				Enabled:   info.Enabled,
				Included:  false,
				Reason:    info.Reason,
			})
		}
	}

	inFiles := a.logFiles != nil && cfg.System.Logging.Files.Enabled
	deadline := time.Now().Add(logAnalysisTotalWallBudget)
	for i, name := range active {
		if err := r.Context().Err(); err != nil {
			return err
		}
		remSources := len(active) - i
		srcBudget := max(time.Until(deadline)/time.Duration(remSources), logAnalysisMinSourceBudget)
		var st loganalysis.SourceStatus
		var scanErr error
		switch name {
		case loganalysis.SourceFirewall:
			st, scanErr = a.scanFirewall(r.Context(), col, cfg, inFiles, srcBudget)
		case loganalysis.SourceWAF:
			st, scanErr = a.scanWAF(r.Context(), col, cfg, inFiles, srcBudget)
		case loganalysis.SourceRequests:
			st, scanErr = a.scanRequests(r.Context(), col, cfg, inFiles, srcBudget)
		}
		if scanErr != nil {
			return scanErr
		}
		col.SetSourceStatus(st)
	}

	an := col.Finish(a.actor(r).Name)
	if p, ok := a.caller(r); ok && p.Role.Allows(auth.RoleOperator) {
		if kept, ok := a.logAnalyses.Add(an, gen, time.Now(), a.memoryKeep()); ok {
			an = kept
		}
	}
	writeJSON(w, http.StatusOK, a.analysisView(r, an))
	return nil
}

func (a *api) scanFirewall(ctx context.Context, col *loganalysis.Collector, cfg *model.Config, inFiles bool, budget time.Duration) (loganalysis.SourceStatus, error) {
	st := loganalysis.SourceStatus{
		Source:     loganalysis.SourceFirewall,
		Available:  true,
		Enabled:    true,
		Included:   true,
		SampledCap: true,
	}
	cutoff := col.BaseFrom()
	started := time.Now()
	actions := ruleActions(cfg)

	var (
		before        uint64
		lastSeq       uint64
		oldestWalked  time.Time
		totalWalked   int
		primaryCount  int
		baseCount     int
		reachedCutoff bool
		hitBudget     bool
	)
	buf := make([]fwlog.Entry, logAnalysisBatchSize)
	for {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		n, more := a.fwlog.Before(before, buf)
		if n == 0 {
			break
		}
		for i := range n {
			e := withAction(buf[i], actions)
			lastSeq = e.Seq
			if e.Time.After(col.To()) {
				continue
			}
			if e.Time.Before(cutoff) {
				reachedCutoff = true
				break
			}
			totalWalked++
			if oldestWalked.IsZero() || e.Time.Before(oldestWalked) {
				oldestWalked = e.Time
			}
			col.AddFirewall(&e)
			if col.InPrimary(e.Time) {
				primaryCount++
			} else if col.InBaseline(e.Time) {
				baseCount++
			}
			if totalWalked >= logAnalysisMaxEntriesPerSource {
				hitBudget = true
				break
			}
		}
		if reachedCutoff || hitBudget || !more {
			break
		}
		if time.Since(started) >= budget {
			hitBudget = true
			break
		}
		before = lastSeq
	}

	var fileLastAt time.Time
	logSpec := fwlog.Files(a.fwlog)
	if !reachedCutoff && !hitBudget && inFiles && logSpec.On(cfg) {
		remEntries := logAnalysisMaxEntriesPerSource - totalWalked
		remTime := budget - time.Since(started)
		if remEntries <= 0 || remTime <= 0 {
			hitBudget = true
		} else {
			since := cutoff
			if floor := time.Now().Add(-logSpec.Kept(cfg)); floor.After(since) {
				since = floor
			}
			_, wHit, wLast, err := logfile.Walk(ctx, a.logFiles, fwlog.FileName, fwlog.FileVersion,
				lastSeq, since, logsearch.Budget{Entries: remEntries, Time: remTime},
				fwlog.ParseLine, func(e *fwlog.Entry) uint64 { return e.Seq },
				func(e *fwlog.Entry, at time.Time) bool {
					if at.After(col.To()) {
						return true
					}
					en := withAction(*e, actions)
					col.AddFirewall(&en)
					if col.InPrimary(at) {
						primaryCount++
					} else if col.InBaseline(at) {
						baseCount++
					}
					return true
				})
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return st, err
				}
				slog.Warn("log analysis firewall file walk failed", "err", err)
				hitBudget = true
			} else {
				if wHit {
					hitBudget = true
				}
				fileLastAt = wLast
			}
		}
	}

	_, ringOldest := a.fwlog.Held()
	cov := a.computeCoveredFrom(cutoff, hitBudget, inFiles && logSpec.On(cfg), logSpec.Kept(cfg), fileLastAt, oldestWalked, ringOldest, a.fwlog.Lost())
	st.Scanned = primaryCount
	st.BaselineScanned = baseCount
	st.Truncated = hitBudget
	st.CoveredFrom = &cov
	return st, nil
}

func (a *api) scanWAF(ctx context.Context, col *loganalysis.Collector, cfg *model.Config, inFiles bool, budget time.Duration) (loganalysis.SourceStatus, error) {
	st := loganalysis.SourceStatus{
		Source:    loganalysis.SourceWAF,
		Available: true,
		Enabled:   true,
		Included:  true,
	}
	cutoff := col.BaseFrom()
	started := time.Now()

	var (
		before        uint64
		lastSeq       uint64
		oldestWalked  time.Time
		totalWalked   int
		primaryCount  int
		baseCount     int
		reachedCutoff bool
		hitBudget     bool
	)
	buf := make([]waflog.Entry, logAnalysisBatchSize)
	for {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		n, more := a.waflog.Before(before, buf)
		if n == 0 {
			break
		}
		for i := range n {
			e := buf[i]
			lastSeq = e.Seq
			// Always order and filter WAF entries by Entry.Logged, never Event.Time.
			if e.Logged.After(col.To()) {
				continue
			}
			if e.Logged.Before(cutoff) {
				reachedCutoff = true
				break
			}
			totalWalked++
			if oldestWalked.IsZero() || e.Logged.Before(oldestWalked) {
				oldestWalked = e.Logged
			}
			col.AddWAF(&e)
			if col.InPrimary(e.Logged) {
				primaryCount++
			} else if col.InBaseline(e.Logged) {
				baseCount++
			}
			if totalWalked >= logAnalysisMaxEntriesPerSource {
				hitBudget = true
				break
			}
		}
		if reachedCutoff || hitBudget || !more {
			break
		}
		if time.Since(started) >= budget {
			hitBudget = true
			break
		}
		before = lastSeq
	}

	var fileLastAt time.Time
	logSpec := a.waflog.Files()
	if !reachedCutoff && !hitBudget && inFiles && logSpec.On(cfg) {
		remEntries := logAnalysisMaxEntriesPerSource - totalWalked
		remTime := budget - time.Since(started)
		if remEntries <= 0 || remTime <= 0 {
			hitBudget = true
		} else {
			since := cutoff
			if floor := time.Now().Add(-logSpec.Kept(cfg)); floor.After(since) {
				since = floor
			}
			_, wHit, wLast, err := logfile.Walk(ctx, a.logFiles, waflog.FileName, waflog.FileVersion,
				lastSeq, since, logsearch.Budget{Entries: remEntries, Time: remTime},
				waflog.ParseLine, func(e *waflog.Entry) uint64 { return e.Seq },
				func(e *waflog.Entry, at time.Time) bool {
					if at.After(col.To()) {
						return true
					}
					col.AddWAF(e)
					if col.InPrimary(at) {
						primaryCount++
					} else if col.InBaseline(at) {
						baseCount++
					}
					return true
				})
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return st, err
				}
				slog.Warn("log analysis WAF file walk failed", "err", err)
				hitBudget = true
			} else {
				if wHit {
					hitBudget = true
				}
				fileLastAt = wLast
			}
		}
	}

	_, ringOldest := a.waflog.Held()
	cov := a.computeCoveredFrom(cutoff, hitBudget, inFiles && logSpec.On(cfg), logSpec.Kept(cfg), fileLastAt, oldestWalked, ringOldest, a.waflog.Lost())
	st.Scanned = primaryCount
	st.BaselineScanned = baseCount
	st.Truncated = hitBudget
	st.CoveredFrom = &cov
	return st, nil
}

func (a *api) scanRequests(ctx context.Context, col *loganalysis.Collector, cfg *model.Config, inFiles bool, budget time.Duration) (loganalysis.SourceStatus, error) {
	st := loganalysis.SourceStatus{
		Source:    loganalysis.SourceRequests,
		Available: true,
		Enabled:   true,
		Included:  true,
	}
	cutoff := col.BaseFrom()
	started := time.Now()

	var (
		before        uint64
		lastSeq       uint64
		oldestWalked  time.Time
		totalWalked   int
		primaryCount  int
		baseCount     int
		reachedCutoff bool
		hitBudget     bool
	)
	buf := make([]requestlog.Request, logAnalysisBatchSize)
	for {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		n, more := a.requests.Before(before, buf)
		if n == 0 {
			break
		}
		for i := range n {
			e := buf[i]
			lastSeq = e.Seq
			if e.Time.After(col.To()) {
				continue
			}
			if e.Time.Before(cutoff) {
				reachedCutoff = true
				break
			}
			totalWalked++
			if oldestWalked.IsZero() || e.Time.Before(oldestWalked) {
				oldestWalked = e.Time
			}
			col.AddRequest(&e)
			if col.InPrimary(e.Time) {
				primaryCount++
			} else if col.InBaseline(e.Time) {
				baseCount++
			}
			if totalWalked >= logAnalysisMaxEntriesPerSource {
				hitBudget = true
				break
			}
		}
		if reachedCutoff || hitBudget || !more {
			break
		}
		if time.Since(started) >= budget {
			hitBudget = true
			break
		}
		before = lastSeq
	}

	var fileLastAt time.Time
	logSpec := requestlog.Files(a.requests)
	if !reachedCutoff && !hitBudget && inFiles && logSpec.On(cfg) {
		remEntries := logAnalysisMaxEntriesPerSource - totalWalked
		remTime := budget - time.Since(started)
		if remEntries <= 0 || remTime <= 0 {
			hitBudget = true
		} else {
			since := cutoff
			if floor := time.Now().Add(-logSpec.Kept(cfg)); floor.After(since) {
				since = floor
			}
			_, wHit, wLast, err := logfile.Walk(ctx, a.logFiles, requestlog.FileName, requestlog.FileVersion,
				lastSeq, since, logsearch.Budget{Entries: remEntries, Time: remTime},
				requestlog.ParseLine, logring.Seq[requestlog.Request, *requestlog.Request],
				func(e *requestlog.Request, at time.Time) bool {
					if at.After(col.To()) {
						return true
					}
					col.AddRequest(e)
					if col.InPrimary(at) {
						primaryCount++
					} else if col.InBaseline(at) {
						baseCount++
					}
					return true
				})
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return st, err
				}
				slog.Warn("log analysis request file walk failed", "err", err)
				hitBudget = true
			} else {
				if wHit {
					hitBudget = true
				}
				fileLastAt = wLast
			}
		}
	}

	_, ringOldest := a.requests.Held()
	cov := a.computeCoveredFrom(cutoff, hitBudget, inFiles && logSpec.On(cfg), logSpec.Kept(cfg), fileLastAt, oldestWalked, ringOldest, a.requests.Lost())
	st.Scanned = primaryCount
	st.BaselineScanned = baseCount
	st.Truncated = hitBudget
	st.CoveredFrom = &cov
	return st, nil
}

func (a *api) computeCoveredFrom(cutoff time.Time, hitBudget, filesActive bool, fileKeep time.Duration, fileLastAt, oldestWalked, ringOldest, lost time.Time) time.Time {
	now := time.Now().UTC()
	cov := cutoff
	if hitBudget {
		bound := fileLastAt
		if bound.IsZero() {
			bound = oldestWalked
		}
		if bound.IsZero() {
			bound = now
		}
		if bound.After(cov) {
			cov = bound
		}
	}
	if filesActive {
		if fileKeep > 0 {
			if floor := now.Add(-fileKeep); floor.After(cov) {
				cov = floor
			}
		}
		return cov.UTC()
	}
	// Memory-only mode: bounded by daemon start (or earlier backfilled/seeded
	// entry held in the ring), memory retention, and newest evicted/cleared entry.
	began := a.began
	if !ringOldest.IsZero() && ringOldest.Before(began) {
		began = ringOldest
	}
	if began.After(cov) {
		cov = began
	}
	if keep := a.memoryKeep(); keep > 0 {
		if floor := now.Add(-keep); floor.After(cov) {
			cov = floor
		}
	}
	if !lost.IsZero() && lost.After(cov) {
		cov = lost
	}
	return cov.UTC()
}

func (a *api) logAnalysisOutgoing(w http.ResponseWriter, r *http.Request) error {
	an, ok := a.logAnalyses.Get(r.PathValue("id"), time.Now(), a.memoryKeep())
	if !ok {
		return &notFound{errors.New("no such log analysis; it may have aged out or been cleared")}
	}
	s := a.assistant.Store.Get()
	if refusal := aiReady(s); refusal != nil {
		return refusal
	}
	if refusal := logAnalysisNeeds(s); refusal != nil {
		return refusal
	}
	if err := a.limits.take("preview", a.limiterKey(r)); err != nil {
		return err
	}
	sys, usr, hash, trunc := loganalysis.Prompt(an, s.Mode)
	writeJSON(w, http.StatusOK, logAnalysisOutgoing{
		System:    sys,
		User:      usr,
		Hash:      hash,
		Truncated: trunc,
	})
	return nil
}

func (a *api) logAnalysisAI(w http.ResponseWriter, r *http.Request) error {
	var req logAnalysisAIRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return err
		}
	}
	id := r.PathValue("id")
	an, err := a.logAnalyses.Begin(id, time.Now(), a.memoryKeep())
	switch {
	case errors.Is(err, loganalysis.ErrNotFound):
		return &notFound{errors.New("no such log analysis; it may have aged out or been cleared")}
	case errors.Is(err, loganalysis.ErrBusy):
		return &rateLimited{wait: aiBusyWait, code: "analysis_busy", msg: "AI analysis of this run is already in progress"}
	case errors.Is(err, loganalysis.ErrDone):
		writeJSON(w, http.StatusOK, a.analysisView(r, an))
		return nil
	case err != nil:
		return err
	}
	finished := false
	defer func() {
		if !finished {
			a.logAnalyses.Abort(id)
		}
	}()

	var outgoing logAnalysisOutgoing
	reply, log, err := a.aiCall(r.Context(), aiJob{
		kind:   aiKindLogAnalysis,
		bucket: "log-analysis",
		who:    a.limiterKey(r),
		user:   a.actor(r).Name,
		needs:  logAnalysisNeeds,
		plan: func(mode endpoint.Mode) (string, string, string, error) {
			sys, usr, hash, trunc := loganalysis.Prompt(an, mode)
			outgoing = logAnalysisOutgoing{System: sys, User: usr, Hash: hash, Truncated: trunc}
			return sys, usr, hash, nil
		},
		schema:      loganalysis.Schema(),
		previewHash: req.PreviewHash,
		stale: func() any {
			return logAnalysisStale{
				Error:   "what would be sent has changed since the preview",
				Code:    "stale_preview",
				Preview: outgoing,
			}
		},
		audit: func() { a.record(r, audit.AILogAnalysis, "", "") },
	})
	if stale, ok := errors.AsType[*aiStale](err); ok {
		writeJSON(w, http.StatusConflict, stale.Body)
		return nil
	}
	now := time.Now().UTC()
	if err != nil {
		if refusal, ok := errors.AsType[*aiRefusal](err); ok && refusal.status == http.StatusBadGateway {
			aiRes := &loganalysis.AIResult{
				State:  loganalysis.AIStateFailed,
				Reason: refusal.code,
				Model:  refusal.model,
				At:     now,
			}
			finished = true
			if updated, ok := a.logAnalyses.Finish(id, aiRes); ok {
				an = updated
			} else {
				an.AI = aiRes
			}
			writeJSON(w, http.StatusOK, a.analysisView(r, an))
			return nil
		}
		return err
	}
	defer log.write(r.Context(), a.assistant.Log)

	var aiRes *loganalysis.AIResult
	fail := func(reason string) {
		log.outcome, log.reason = "failed", reason
		aiRes = &loganalysis.AIResult{
			State:  loganalysis.AIStateFailed,
			Reason: reason,
			Model:  log.model,
			At:     now,
		}
	}
	switch {
	case reply.Refused:
		fail(loganalysis.ReasonRefused)
	case reply.Truncated:
		fail(loganalysis.ReasonTruncated)
	default:
		decoded, decErr := loganalysis.Decode([]byte(reply.Text), a.engine.Effective())
		if decErr != nil {
			reason := loganalysis.ReasonBadReply
			if errors.Is(decErr, loganalysis.ErrTruncated) {
				reason = loganalysis.ReasonTruncated
			}
			fail(reason)
			break
		}
		decoded.Model = log.model
		decoded.At = now
		decoded.Truncated = outgoing.Truncated
		if reply.Usage.In > 0 || reply.Usage.Out > 0 {
			decoded.Usage = &loganalysis.AnalysisAIUsage{In: reply.Usage.In, Out: reply.Usage.Out}
		}
		aiRes = decoded
		log.outcome = "ok"
	}

	finished = true
	if updated, ok := a.logAnalyses.Finish(id, aiRes); ok {
		an = updated
	} else {
		an.AI = aiRes
	}
	writeJSON(w, http.StatusOK, a.analysisView(r, an))
	return nil
}
