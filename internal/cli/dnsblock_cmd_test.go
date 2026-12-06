package cli

import (
	"bytes"
	"strings"
	"testing"

	"ostiole/internal/dnsblock"
	"ostiole/internal/model"
	"ostiole/internal/store"
)

// A name under a domain override is never blocked, and "why" has to say
// that rather than "no list has it".
func TestWhyNamesTheDomainOverride(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway"})
	cfg.Services.DNS.Enabled = true
	cfg.Services.DNS.Domain = "lan"
	cfg.Services.DNS.Upstreams = []string{"1.1.1.1"}
	cfg.Services.DNS.DomainOverrides = []model.DomainOverride{{Domain: "corp.example", Servers: []string{"10.0.0.53"}}}
	if _, err := store.New(dir).Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}

	cmd := newDNSBlockWhyCmd(&globals{configDir: dir})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"host.corp.example"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	want := "host.corp.example is not blocked: corp.example is a domain override, answered by its own resolvers\n"
	if got := out.String(); got != want {
		t.Errorf("why said %q, want %q", got, want)
	}
}

// "why" answers from what was applied and names an AI list as the list
// it is.
func TestWhyNamesTheAIList(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway"})
	cfg.Services.DNS.Enabled = true
	cfg.Services.DNS.Domain = "lan"
	cfg.Services.DNS.Upstreams = []string{"1.1.1.1"}
	cfg.Blocking.Enabled = true
	cfg.Blocking.Lists = []model.BlockList{{Name: "ai", Enabled: true, AIServices: []string{"chatgpt"}}}
	if _, err := store.New(dir).Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	g := &globals{configDir: dir}
	applied := dnsblock.OptionsFor(cfg)
	applied.AILists = []dnsblock.AIList{{Name: "ai", Domains: []string{"chatgpt.com"}}}
	if err := g.blocklists().SaveApplied(&applied); err != nil {
		t.Fatal(err)
	}

	why := func(name string) string {
		t.Helper()
		cmd := newDNSBlockWhyCmd(g)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{name})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	want := "x.chatgpt.com is blocked (nxdomain), answered because a list has chatgpt.com, which covers it\n  on: ai\n"
	if got := why("x.chatgpt.com"); got != want {
		t.Errorf("why said %q, want %q", got, want)
	}
	// The configuration's table would block this name; what was applied
	// does not.
	if got := why("chat.openai.com"); !strings.Contains(got, "chat.openai.com is not blocked") {
		t.Errorf("why said %q, want not blocked", got)
	}
}

// The status table shows an AI list's services where a fetched list shows
// its fetch.
func TestStatusShowsAnAIList(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway"})
	cfg.Services.DNS.Enabled = true
	cfg.Services.DNS.Domain = "lan"
	cfg.Services.DNS.Upstreams = []string{"1.1.1.1"}
	cfg.Blocking.Enabled = true
	cfg.Blocking.Lists = []model.BlockList{{Name: "ai", Enabled: true, AIServices: []string{"poe", "chatgpt"}}}
	if _, err := store.New(dir).Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	cmd := newDNSBlockCmd(&globals{configDir: dir})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"built in", "AI services: Poe, ChatGPT", "6 names across 1 enabled list(s)"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}

// A list applied but never fetched reads as never fetched.
func TestStatusShowsAListNeverFetched(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := model.Starter(model.StarterOptions{Hostname: "gateway"})
	cfg.Services.DNS.Enabled = true
	cfg.Services.DNS.Domain = "lan"
	cfg.Services.DNS.Upstreams = []string{"1.1.1.1"}
	cfg.Blocking.Enabled = true
	cfg.Blocking.Lists = []model.BlockList{{Name: "ads", Enabled: true, URL: "https://lists.example.com/ads.txt"}}
	if _, err := store.New(dir).Save(cfg, "", store.Author{}); err != nil {
		t.Fatal(err)
	}
	cmd := newDNSBlockCmd(&globals{configDir: dir})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "never") || !strings.Contains(got, "stale") {
		t.Errorf("status said:\n%s", got)
	}
}
