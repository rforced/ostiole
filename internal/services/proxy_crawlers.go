package services

import (
	"fmt"
	"strings"

	"ostiole/internal/model"
)

// aiCrawlerKind is one kind of AI crawler a profile can log or block, with
// the names its crawlers send in their User-Agent. A name matches
// case-insensitively as a whole word. Left out: tokens that live only in
// robots.txt (Google-Extended, Applebot-Extended, anthropic-ai), names
// generic or shared with older search engines (Scrapy, Spider, Code,
// ExaBot, iaskspider), and crawlers a site owner sends to their own site
// (Google-CloudVertexBot). The list to compare against when refreshing it is
// github.com/ai-robots-txt/ai.robots.txt.
type aiCrawlerKind struct {
	name       string
	blockID    int
	logID      int
	msg        string
	action     func(model.AICrawlers) string
	userAgents []string
}

var aiCrawlerKinds = []aiCrawlerKind{
	{
		name: "training", blockID: 19101, logID: 19111, msg: "AI training crawler",
		action: func(c model.AICrawlers) string { return c.Training },
		userAgents: []string{
			"GPTBot", "ClaudeBot", "CCBot", "Bytespider", "TikTokSpider", "meta-externalagent",
			"FacebookBot", "Amazonbot", "bedrockbot", "cohere-training-data-crawler",
			"MistralAI-Training", "DeepSeekBot", "QwenBot", "ERNIEBot", "KimiBot", "MoonshotBot",
			"PanguBot", "AI2Bot", "Diffbot", "omgili", "omgilibot", "Timpibot", "img2dataset",
			"ImagesiftBot", "Kangaroo Bot", "Cotoyogi", "ICC-Crawler", "YandexAdditional", "YandexAdditionalBot", "VelenPublicWebCrawler",
			"FriendlyCrawler", "Factset_spyderbot", "SBIntuitionsBot", "LAIONDownloader",
			"laion-huggingface-processor", "Brightbot", "ChatGLM-Spider", "FirecrawlAgent",
		},
	},
	{
		name: "search", blockID: 19102, logID: 19112, msg: "AI search crawler",
		action: func(c model.AICrawlers) string { return c.Search },
		userAgents: []string{
			"OAI-SearchBot", "Claude-SearchBot", "PerplexityBot", "Amzn-SearchBot",
			"meta-webindexer", "MistralAI-Index", "Kimi-SearchBot",
			"GrokBot", "xAI-Grok", "AzureAI-SearchBot", "DoubaoBot",
			"YouBot", "PhindBot", "Andibot", "TavilyBot",
		},
	},
	{
		name: "assistants", blockID: 19103, logID: 19113, msg: "AI assistant fetching a page",
		action: func(c model.AICrawlers) string { return c.Assistants },
		userAgents: []string{
			"ChatGPT-User", "Claude-User", "Claude-Web", "Perplexity-User", "MistralAI-User",
			"meta-externalfetcher", "Amzn-User", "cohere-ai", "Google-NotebookLM",
			"GoogleAgent-URLContext", "Gemini-Deep-Research", "Kimi-User", "TongyiBot",
			"YiyanBot", "Manus-User", "kagi-fetcher", "DuckAssistBot",
		},
	},
}

// userAgentPattern matches any of names as a whole word. The names hold
// only letters, digits, _, - and spaces, which a test keeps so, so none
// needs escaping inside the rule.
func userAgentPattern(names []string) string {
	return `(?i)\b(?:` + strings.Join(names, "|") + `)\b`
}

// wafCrawlerRules logs or blocks the AI crawlers the profile names, in
// phase 1 before the Core Rule Set reads anything. Each kind has one ID to
// block and another to log, so an event's verdict reads from its ID alone.
func wafCrawlerRules(b *strings.Builder, w model.WAFProfile) {
	for _, k := range aiCrawlerKinds {
		var id int
		var disposition, severity string
		switch k.action(w.AICrawlers) {
		case "block":
			id, disposition, severity = k.blockID, "deny", "4"
		case "log":
			id, disposition, severity = k.logID, "pass", "5"
		default:
			continue
		}
		fmt.Fprintf(b, `SecRule REQUEST_HEADERS:User-Agent "@rx %s" "id:%d,phase:1,t:none,log,%s,msg:'%s',logdata:'%%{MATCHED_VAR}',severity:%s"`+"\n",
			userAgentPattern(k.userAgents), id, disposition, k.msg, severity)
	}
}
