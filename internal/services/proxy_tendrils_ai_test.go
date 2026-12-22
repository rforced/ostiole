package services

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// tdAgents are MCP clients, by the name each gives and the User-Agent it
// sends.
var tdAgents = [][2]string{{"Claude Code", "claude-cli/2.1.0 (external, cli)"}, {"OpenCode", "opencode/1.0.0 ai-sdk/5.0.0 runtime/bun/1.3.0"},
	{"LM Studio", "LM Studio/0.3.30 node/22.12.0"}}

// tdAgentText is what an agent writes into a title, a note or a search,
// on top of what people type.
var tdAgentText = []string{
	"Book the ferry -- call Sam; don't forget",
	"Paint 🎨: select the colour before Friday",
	"Draft the reply:\n\n```\nHi Jo, the 14th works. Bring the receipts.\n```\n\n- [ ] confirm the room",
	"Follow-up from the call (2026-10-19): the quote's \"final\" price is €1,200 -- ask whether delivery is in it.",
	"## Steps\n1. Sand the shelf\n2. Paint it\n3. Hang it 🔨",
	"Eval 2026-10-31: the small model spells a title's 3 as three. Needs a paid eval (EVAL_CONFIRM=1, check -estimate first).",
	"Shift-click ranges, a select mode on phones; offline queueing per item; one Undo for the batch.",
	"A new site for the club, begun 2026-09-12.\n\n**Why:** volunteers keep it up after the handoff.\n**How to apply:** each feature must work from the admin pages. Decisions: `docs/decisions/`.",
	"- 2026-10-14: 40 people on the list; the payment link is still the old one (`/join`).\n- Sign-in sends a one-time email (ADR 0012); the code lasts ten minutes.",
	"Exports an ebook (`.epub`) that needs a last look. Time and memory: 12 to 40 s, 1.2 GB.\n\n> Batch mode with no window: pass the file and the format.",
	"Pricing: $30 a year (200 pages a month, more on request). Old maps and letters (\"public domain\") need no licence.",
}

// tdAgentPages are what agents write into a page's body or a task's notes
// about code: commands, paths, SQL, markup and fences on every line, each
// refused by CRS alone at paranoia 1. Made up in the shapes the router's
// log showed.
var tdAgentPages = []string{
	"**Shell traps.** A pipe hides the exit status: `go test ./... | tail -5 && git commit` once committed on a failing test. Check with `nft -c -f <file>` in `unshare -Urn`, and keep scratch work in `$(mktemp -d)` under /var/tmp.",
	"```bash\ncd web && bunx eslint .\ngit archive HEAD | tar -x -C /var/tmp/<dir>\nsystemctl restart example.service 2>/dev/null || true\n```",
	"Time servers and network boot, DNS with overrides and blocklists, then `wget -qO- <release> | tar -xO` to read the notes.",
	"List modules behind with `go list -m -u -f '{{if and (not .Indirect) .Update}}{{.Path}}{{end}}' all`, then `gh api repos/<repo>/compare/<old>...<new> --jq '[.files[].filename]'`.",
	"The unit sets `ProtectHome=yes` and reads `${STATE_DIRECTORY}`; a Vue file opens with `<script setup lang=\"ts\">` and the dialog with `<template>`.",
	"Zones are `[lan,vpn]` and the listener is `[::]:443`. Files: `crs/{before,config}.conf`, fields `{\"username\",\"password\"}`.",
	"SQL: `SELECT id, title FROM tasks WHERE space_id = $1 ORDER BY due`; delete the row, then `DROP TABLE` only in the migration's down step.",
	"Paths like ../../etc/passwd are refused upstream; `if g == nil { return }` guards the seam.",
}

func (g td) agentText() string { return g.pick(append(tdAgentText, tdProse...)...) }

// mcp is one JSON-RPC message to the MCP endpoint, as a client of the
// 2026-07-28 protocol sends it with its request metadata, or as an older
// client sends it, with its token and headers. A notification has no id.
func (g td) mcp(legacy bool, method string, params map[string]any) tdRequest {
	agent := tdAgents[g.r.IntN(len(tdAgents))]
	msg := map[string]any{"jsonrpc": "2.0", "method": method}
	if !strings.HasPrefix(method, "notifications/") {
		msg["id"] = any(1 + g.r.IntN(500))
		if g.r.IntN(2) == 0 {
			msg["id"] = g.id()
		}
	}
	header := map[string]string{"Authorization": "Bearer tdp_" + g.token(), "Accept": "application/json, text/event-stream",
		"User-Agent": agent[1], "Mcp-Method": method}
	if !legacy {
		if params == nil {
			params = map[string]any{}
		}
		meta, _ := params["_meta"].(map[string]any)
		if meta == nil {
			meta = map[string]any{}
		}
		meta["io.modelcontextprotocol/protocolVersion"] = "2026-07-28"
		if meta["io.modelcontextprotocol/clientInfo"] == nil {
			meta["io.modelcontextprotocol/clientInfo"] = map[string]any{"name": agent[0], "title": agent[0], "version": "2.1.0"}
		}
		meta["io.modelcontextprotocol/clientCapabilities"] = map[string]any{"roots": map[string]any{"listChanged": true}, "elicitation": map[string]any{}}
		params["_meta"] = meta
		header["MCP-Protocol-Version"] = "2026-07-28"
	}
	if params != nil {
		msg["params"] = params
		if name, ok := params["name"].(string); ok {
			header["Mcp-Name"] = name
		}
	}
	return tdRequest{method: "POST", path: "/api/v1/mcp", body: vwJSON(msg), header: header}
}

func (g td) tool(legacy bool, name string, args map[string]any) tdRequest {
	return g.mcp(legacy, "tools/call", map[string]any{"name": name, "arguments": args})
}

// claudeCode is a call from Claude Code since 2.1, which says what it is
// and where its site is, and names each tool's call by an id of its own.
func (g td) claudeCode(method string, params map[string]any) tdRequest {
	if params == nil {
		params = map[string]any{}
	}
	meta := map[string]any{"io.modelcontextprotocol/clientInfo": map[string]any{"name": "claude-code", "title": "Claude Code", "version": "2.1.0",
		"description": "Anthropic's agentic coding tool", "websiteUrl": "https://claude.com/claude-code"}}
	if method == "tools/call" {
		meta["claudecode/toolUseId"] = "toolu_01" + g.b64url(18)
	}
	params["_meta"] = meta
	return g.mcp(false, method, params)
}

// antigravity is a call from Antigravity CLI, which carries its artifacts
// directory and conversation ids under _meta.antigravity.google/, and a
// progress token. A subagent's call names the conversation that started it
// as parent and root. Its progress token takes the forms its rule hits
// allow.
func (g td) antigravity(method string, params map[string]any) tdRequest {
	if params == nil {
		params = map[string]any{}
	}
	conv, step := g.id(), fmt.Sprint(1+g.r.IntN(400))
	root := g.id()
	params["_meta"] = map[string]any{
		"antigravity.google/artifacts_dir":          "/home/sam/.gemini/antigravity-cli/brain/" + conv,
		"antigravity.google/conversation_id":        conv,
		"antigravity.google/parent_conversation_id": root,
		"antigravity.google/root_conversation_id":   root,
		"progressToken": g.pick(conv+":"+step, step+":"+conv, "tok-"+g.b64url(12), "conv="+conv+"&step="+step, conv+","+step),
	}
	return g.mcp(false, method, params)
}

func (g td) minute() string { return g.day() + "T" + g.clock() }

// mcpRequests is a session of an agent's: the start, the tool list and
// every tool, with what each takes.
func (g td) mcpRequests(legacy bool) []tdRequest {
	space, task, other := g.id(), g.id(), g.id()
	agent := tdAgents[g.r.IntN(len(tdAgents))]
	rs := []tdRequest{
		g.mcp(legacy, "server/discover", nil),
		g.mcp(legacy, "notifications/initialized", nil),
		g.mcp(legacy, "tools/list", nil),
		// An object sent empty is a name of its own.
		tdBody("POST", "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{}}),
		tdBody("POST", "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{"_meta": map[string]any{}}}),
		tdBody("POST", "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{}}),
		tdBody("POST", "/api/v1/mcp", map[string]any{"jsonrpc": "2.0", "id": 2, "result": map[string]any{"roots": []any{}}}),
		g.mcp(legacy, "ping", nil),
		g.tool(legacy, "list_spaces", map[string]any{}),
		g.tool(legacy, "search_tasks", map[string]any{"query": g.pick(tdSearches...), "kinds": []string{"task", "goal", "list"}, "limit": 10}),
		g.tool(legacy, "get_task", map[string]any{"task_id": task}),
		g.tool(legacy, "list_tasks", map[string]any{"space_id": space, "parent_id": other, "include_done": true, "limit": 100}),
		g.tool(legacy, "get_today", map[string]any{"space_id": space}),
		g.tool(legacy, "get_upcoming", map[string]any{"days": 14, "space_id": space}),
		g.tool(legacy, "create_task", map[string]any{"title": g.title(), "space_id": space, "parent_id": other, "notes": g.agentText(),
			"due": g.day(), "start": g.minute(), "priority": g.r.IntN(4)}),
		g.tool(legacy, "update_task", map[string]any{"task_id": task, "version": 1 + g.r.IntN(40), "title": g.title(), "notes_append": g.agentText(),
			"due": g.minute(), "start": nil, "priority": 2}),
		g.tool(legacy, "update_task", map[string]any{"task_id": task, "version": 3, "due": nil}),
		g.tool(legacy, "complete_task", map[string]any{"task_id": task, "occurrence": g.day()}),
		g.tool(legacy, "undo_completion", map[string]any{"task_id": task, "completion_id": g.id()}),
		g.tool(legacy, "move_task", map[string]any{"task_id": task, "space_id": space, "parent_id": other, "position": "last"}),
		g.tool(legacy, "move_task", map[string]any{"task_id": task, "position": "first"}),
		g.tool(legacy, "move_task", map[string]any{"task_id": task, "top_level": true}),
	}
	if !legacy {
		rs = append(rs, g.claudeCode("server/discover", nil), g.claudeCode("tools/list", nil),
			g.claudeCode("tools/call", map[string]any{"name": "create_task", "arguments": map[string]any{"title": g.title(), "notes": g.agentText()}}),
			g.claudeCode("tools/call", map[string]any{"name": "update_task", "arguments": map[string]any{"task_id": task, "version": 2,
				"notes_append": g.agentText()}}),
			g.antigravity("tools/call", map[string]any{"name": "list_pages", "arguments": map[string]any{"space_id": space, "limit": 50}}),
			g.antigravity("tools/call", map[string]any{"name": "get_page", "arguments": map[string]any{"page_id": g.id()}}),
			g.antigravity("tools/call", map[string]any{"name": "get_task", "arguments": map[string]any{"task_id": task}}))
	}
	if legacy {
		rs = append(rs, g.mcp(true, "initialize", map[string]any{"protocolVersion": "2025-06-18",
			"capabilities": map[string]any{"roots": map[string]any{"listChanged": true}, "sampling": map[string]any{}},
			"clientInfo": map[string]any{"name": agent[0], "title": agent[0], "version": "0.3.30", "description": "Plans and edits code",
				"websiteUrl": "https://agent.example.org/docs"}}))
	}
	return rs
}

// aiRequests are the web client's AI calls: the settings, a key, the
// captures and reviews, the providers an admin sets up, the tokens agents
// use.
func (g td) aiRequests() []tdRequest {
	const api = "/api/v1"
	space, task, job, speech := g.id(), g.id(), g.id(), g.id()
	provider := map[string]any{"kind": g.pick("openai", "anthropic", "openai_compatible"), "label": g.pick("Ollama on the NAS", "Sam's key (work)"),
		"base_url": g.baseURL(), "api_key": g.secret(), "models": map[string]any{"fast": g.model(), "smart": g.model()}, "local": true,
		"structured": true, "max_parallel": 2, "ctx_chars": 32000, "enabled": true, "position": 1,
		"notice": "Runs at home; nothing leaves the house."}
	slot := func(effort string) map[string]any {
		return map[string]any{"id": g.model(), "effort": effort, "input_usd_mtok": 0.1, "output_usd_mtok": 0.2,
			"cache_read_usd_mtok": nil, "context": 128000}
	}
	return []tdRequest{
		tdGet(api + "/ai/status"),
		tdGet(api + "/ai/usage" + tdQuery("period", g.pick("month", "day"))),
		tdBody("PUT", api+"/ai/settings", map[string]any{"opted_in": true, "consent_version": 2, "preferred": "instance." + g.id(),
			"journal_level": g.pick("none", "summary"), "review_mode": "weekly", "briefing_enabled": true, "value": "medium"}),
		tdBody("PUT", api+"/ai/keys/"+g.pick("anthropic", "openai"), map[string]any{"key": g.secret()}),
		tdBody("POST", api+"/ai/capture/jabber", map[string]any{"text": g.dump(), "space_ids": []string{space, g.id()},
			"default": map[string]any{"space_id": space, "parent_id": task}, "tz": g.pick(tdZones...), "previous": []string{g.agentText(), g.title()}}),
		tdBody("POST", api+"/ai/capture/break-down", map[string]any{"task_id": task, "hint": g.agentText(), "previous": []string{g.title()},
			"tz": g.pick(tdZones...)}),
		tdBody("POST", api+"/ai/review/weekly", map[string]any{"job_id": job}),
		tdBody("POST", api+"/ai/review/briefing", map[string]any{"job_id": job, "tz": g.pick(tdZones...)}),
		tdGet(api + "/ai/jobs/" + job),
		tdBody("POST", api+"/tasks/similar", map[string]any{"items": []any{map[string]any{"key": "k1", "title": g.title(), "space_id": space},
			map[string]any{"key": "k2", "title": g.title(), "space_id": space}}}),
		tdBody("POST", api+"/tasks", map[string]any{"id": g.id(), "space_id": space, "kind": "task", "title": g.title(),
			"via": map[string]any{"kind": "ai", "feature": g.pick("jabber", "break_down")}, "batch": g.id()}),
		tdBody("PUT", api+"/spaces/"+space+"/ai-policy", map[string]any{"policy": g.pick("allow", "deny", "local_only")}),
		tdBody("PATCH", api+"/admin/ai", map[string]any{"enabled": true, "key_mode": "instance", "user_cap_micros": 5000000,
			"instance_cap_micros": 50000000, "features": map[string]any{"jabber": true, "break_down": true, "weekly_review": false, "briefing": true}}),
		tdBody("POST", api+"/admin/ai/providers", provider),
		tdBody("PATCH", api+"/admin/ai/providers/"+g.id(), map[string]any{"base_url": g.baseURL(), "api_key": g.secret(),
			"models": map[string]any{"fast": slot("low"), "smart": slot("medium"), "agent": slot("high")}, "rev": 3}),
		tdBody("PATCH", api+"/admin/ai/users/"+g.id(), map[string]any{"cap_micros": 2000000}),
		tdBody("POST", api+"/tokens", map[string]any{"name": g.pick("Claude Code on the laptop", "Sam's agent (read only)"),
			"scope": g.pick("read", "write"), "space_mode": "some", "space_ids": []string{space, g.id()}, "expires_in_days": 90, "ack": true}),
		tdBody("POST", api+"/agents", map[string]any{"kind": "builtin", "accept_disclosure": 1}),
		tdBody("PATCH", api+"/agents/"+g.id(), map[string]any{"name": g.title()}),
		tdBody("PUT", api+"/tasks/"+task+"/agent", map[string]any{"agent_id": g.id(), "instruction": g.agentText(),
			"grants": []string{"event.create", "task.delete"}, "client_id": g.id()}),
		tdBody("POST", api+"/agents/grants/preview", map[string]any{"task_id": task, "text": g.agentText()}),
		tdBody("POST", api+"/proposals/"+g.id()+"/accept", map[string]any{"card_token": "hT3vQm9ZrK4wXc7B"}),
		tdBody("PATCH", api+"/admin/agent-access", map[string]any{"enabled": true, "mcp_access": g.pick("off", "lan", "any")}),
		tdBody("POST", api+"/ai/spaces/"+space+"/ask", map[string]any{"job_id": g.id(), "question": g.pick(tdQuestions...), "tz": g.pick(tdZones...)}),
		tdBody("POST", api+"/ai/spaces/"+space+"/summary", map[string]any{"job_id": g.id(), "window": g.pick("since_visit", "last_30", "all"),
			"tz": g.pick(tdZones...)}),
		{method: "POST", path: api + "/ai/spaces/" + space + "/visit"},
		{method: "DELETE", path: api + "/ai/spaces/" + space + "/summary"},
		tdBody("POST", api+"/ai/rescue", map[string]any{"job_id": g.id(), "tz": g.pick(tdZones...), "hint": g.agentText()}),
		{method: "POST", path: api + "/ai/rescue/card/dismiss"},
		tdBody("PUT", api+"/ai/settings", map[string]any{"ask_notes": true, "rescue_notes": false, "briefing_time": g.clock()}),
		// Voice input: a session, its pieces of audio, Jabber reading them as
		// they come, its end, and what an admin sets up for it.
		tdBody("PUT", api+"/ai/settings", map[string]any{"voice_input": true, "voice_dest": hex.EncodeToString(g.bytes(16))}),
		tdBody("POST", api+"/ai/speech/sessions", map[string]any{"session_id": speech}),
		g.speechPiece(speech, "0"),
		g.speechPiece(speech, fmt.Sprint(1+g.r.IntN(199))),
		tdBody("POST", api+"/ai/capture/jabber", map[string]any{"job_id": g.id(), "text": g.dump(), "space_ids": []string{space},
			"default": map[string]any{"space_id": space, "parent_id": nil}, "tz": g.pick(tdZones...), "live": map[string]any{"session_id": speech, "seq": 3}}),
		tdBody("POST", api+"/ai/speech/sessions/end", map[string]any{"session_id": speech}),
		tdBody("PUT", api+"/admin/ai/speech", map[string]any{"enabled": true, "kind": "deepinfra", "model": g.speechModel(), "key": g.secret(),
			"max_parallel": 8}),
		tdBody("PUT", api+"/admin/ai/speech", map[string]any{"enabled": false}),
		{method: "POST", path: api + "/admin/ai/speech/test"},
		{method: "DELETE", path: api + "/admin/ai/speech"},
		// The weekly review's check-ins.
		tdGet(api + "/reviews/checkins"),
		tdBody("POST", api+"/ai/review/checkins", map[string]any{"job_id": job}),
		tdBody("PUT", api+"/ai/settings", map[string]any{"review_checkins": true}),
	}
}

// speechPiece is a piece of voice input as the client sends it: the
// session, the piece's number and up to 15 seconds of WAV, in that order.
func (g td) speechPiece(session, seq string) tdRequest {
	wav := "RIFF" + string(g.bytes(40+32*(500+g.r.IntN(14500))))
	return tdRequest{method: "POST", path: "/api/v1/ai/speech/pieces", parts: []tdPart{{name: "session_id", data: session},
		{name: "seq", data: seq}, {name: "audio", file: "piece.wav", kind: "audio/wav", data: wav}}}
}

// speechModel is a speech service's model, owner and name.
func (g td) speechModel() string {
	return g.pick("openai/whisper-large-v3-turbo", "Qwen/Qwen3-ASR-0.6B", "nvidia/Nemotron-3.5-ASR-Streaming-Multilingual-0.6b",
		"mistralai/Voxtral-Mini-3B-2507", "distil-whisper/distil-large-v3")
}

// dump is a Jabber capture: a few thousand characters of whatever comes
// to mind, in paragraphs.
func (g td) dump() string {
	var b strings.Builder
	for n := 1000 + g.r.IntN(4700); b.Len() < n; {
		b.WriteString(g.agentText() + "\n\n")
	}
	return b.String()
}

// baseURL is a provider's address: a service's, or one at home by name,
// by address or on this machine.
func (g td) baseURL() string {
	return g.pick("https://llm.example.com/v1", "https://api.example.net", "http://192.0.2.10:11434/v1", "http://nas.home.example:8080",
		"http://ollama.home.example:11434", "https://gateway.example.org/openai/v1/")
}

// model is a provider's model name, with the tags and organisations local
// servers use.
func (g td) model() string {
	return g.pick("llama3.1:8b", "org/qwen3.8", "qwen2.5-coder:32b-instruct-q4_K_M", "gpt-5.1-mini", "meta-llama/Llama-3.3-70B-Instruct",
		"hf.co/example/Qwen3-8B-GGUF:Q4_K_M", "claude-sonnet-5-5", "acme-labs/Beacon-V4.2-Flash-1108")
}

// secret is an API key, a service's or a home server's, which holds
// whatever its owner chose.
func (g td) secret() string {
	return g.pick("sk-proj-"+g.b64url(60), "sk-ant-api03-"+g.b64url(70)+"-AA", fmt.Sprintf("%x", g.bytes(24)), `p@ss'w0rd"; --`, "<Tr0ub4dor&3>")
}
