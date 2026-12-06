package model

import "slices"

// AIService is an AI service DNS blocking can refuse: the names it is
// reached at, each covering everything under it.
type AIService struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Domains []string `json:"domains"`
	// Note says what blocking it leaves working, where that is not plain.
	Note string `json:"note,omitempty"`
}

// AI service kinds.
const (
	AIKindAssistant = "assistant"
	AIKindDeveloper = "developer"
)

// aiServices are the vendors' own names only. An assistant's names stop
// short of its API's where the vendor keeps them apart, so a household can
// block the chat and keep an app that calls the API. Names shared with a
// vendor's other products (google.com, bing.com, whatsapp.net) are left
// out: blocking them would break far more than the assistant.
var aiServices = []AIService{
	{ID: "chatgpt", Name: "ChatGPT", Kind: AIKindAssistant,
		Domains: []string{"chatgpt.com", "chat.openai.com", "oaistatic.com", "oaiusercontent.com", "sora.com"}},
	{ID: "claude", Name: "Claude", Kind: AIKindAssistant,
		Domains: []string{"claude.ai", "claude.com", "claudeusercontent.com"},
		Note:    "Anthropic's developer console on claude.com goes with it."},
	{ID: "gemini", Name: "Gemini", Kind: AIKindAssistant,
		Domains: []string{"gemini.google.com", "gemini.google", "bard.google.com"},
		Note:    "Gemini inside Google Search, Gmail and Android stays."},
	{ID: "copilot", Name: "Microsoft Copilot", Kind: AIKindAssistant,
		Domains: []string{"copilot.microsoft.com", "copilot.cloud.microsoft", "copilot.com"},
		Note:    "Copilot inside Bing and Office stays."},
	{ID: "meta_ai", Name: "Meta AI", Kind: AIKindAssistant,
		Domains: []string{"meta.ai"},
		Note:    "Meta AI inside WhatsApp, Instagram and Messenger stays."},
	{ID: "grok", Name: "Grok", Kind: AIKindAssistant,
		Domains: []string{"grok.com"},
		Note:    "Grok inside X stays."},
	{ID: "perplexity", Name: "Perplexity", Kind: AIKindAssistant,
		Domains: []string{"perplexity.ai", "pplx.ai"},
		Note:    "Its API goes with it."},
	{ID: "deepseek", Name: "DeepSeek", Kind: AIKindAssistant,
		Domains: []string{"chat.deepseek.com"}},
	{ID: "le_chat", Name: "Le Chat", Kind: AIKindAssistant,
		Domains: []string{"chat.mistral.ai"}},
	{ID: "qwen", Name: "Qwen Chat", Kind: AIKindAssistant,
		Domains: []string{"chat.qwen.ai"}},
	{ID: "kimi", Name: "Kimi", Kind: AIKindAssistant,
		Domains: []string{"kimi.com", "kimi.ai", "kimi.moonshot.cn"}},
	{ID: "character_ai", Name: "Character.AI", Kind: AIKindAssistant,
		Domains: []string{"character.ai", "c.ai"}},
	{ID: "poe", Name: "Poe", Kind: AIKindAssistant,
		Domains: []string{"poe.com"}},
	{ID: "midjourney", Name: "Midjourney", Kind: AIKindAssistant,
		Domains: []string{"midjourney.com"},
		Note:    "Midjourney inside Discord stays."},

	{ID: "openai_api", Name: "OpenAI API", Kind: AIKindDeveloper,
		Domains: []string{"api.openai.com", "platform.openai.com"}},
	{ID: "anthropic_api", Name: "Anthropic API", Kind: AIKindDeveloper,
		Domains: []string{"api.anthropic.com", "console.anthropic.com"},
		Note:    "Claude Code uses it. Anthropic's console on claude.com stays."},
	{ID: "gemini_api", Name: "Gemini API", Kind: AIKindDeveloper,
		Domains: []string{"generativelanguage.googleapis.com", "aistudio.google.com"},
		Note:    "Vertex AI on Google Cloud stays."},
	{ID: "mistral_api", Name: "Mistral API", Kind: AIKindDeveloper,
		Domains: []string{"api.mistral.ai", "codestral.mistral.ai", "console.mistral.ai"}},
	{ID: "deepseek_api", Name: "DeepSeek API", Kind: AIKindDeveloper,
		Domains: []string{"api.deepseek.com", "platform.deepseek.com"}},
	{ID: "xai_api", Name: "xAI API", Kind: AIKindDeveloper,
		Domains: []string{"api.x.ai", "console.x.ai"}},
	{ID: "openrouter", Name: "OpenRouter", Kind: AIKindDeveloper,
		Domains: []string{"openrouter.ai"}},
	{ID: "github_copilot", Name: "GitHub Copilot", Kind: AIKindDeveloper,
		Domains: []string{"githubcopilot.com", "copilot-proxy.githubusercontent.com"},
		Note:    "GitHub itself stays."},
	{ID: "cursor", Name: "Cursor", Kind: AIKindDeveloper,
		Domains: []string{"cursor.com", "cursor.sh"}},
}

// AIServices returns the AI services blocking can refuse, in the order the
// UI shows them.
func AIServices() []AIService {
	out := make([]AIService, len(aiServices))
	for i, s := range aiServices {
		s.Domains = slices.Clone(s.Domains)
		out[i] = s
	}
	return out
}

// AIServiceByID finds one AI service.
func AIServiceByID(id string) (AIService, bool) {
	i := slices.IndexFunc(aiServices, func(s AIService) bool { return s.ID == id })
	if i < 0 {
		return AIService{}, false
	}
	s := aiServices[i]
	s.Domains = slices.Clone(s.Domains)
	return s, true
}

// AIServiceDomains is every name the services given by ID are reached at.
// An ID the table does not have adds nothing.
func AIServiceDomains(ids []string) []string {
	var out []string
	for _, id := range ids {
		if s, ok := AIServiceByID(id); ok {
			out = append(out, s.Domains...)
		}
	}
	return out
}
