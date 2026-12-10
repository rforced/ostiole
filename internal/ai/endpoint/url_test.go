package endpoint

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

var parseAccepted = []struct{ in, want string }{
	{"https://api.example.com/v1", "https://api.example.com/v1"},
	{"https://api.example.com", "https://api.example.com"},
	{"https://api.example.com/", "https://api.example.com"},
	{"HTTPS://API.Example.COM/v1/", "https://api.example.com/v1"},
	{"https://api.example.com:443/v1", "https://api.example.com/v1"},
	{"http://api.example.com:80/v1", "http://api.example.com/v1"},
	{"https://api.example.com:80/v1", "https://api.example.com:80/v1"},
	{"http://api.example.com:443/v1", "http://api.example.com:443/v1"},
	{"https://api.example.com./v1", "https://api.example.com/v1"},
	{"https://llm/v1", "https://llm/v1"},
	{"https://1.example.com/v1", "https://1.example.com/v1"},
	{"http://192.0.2.10:8080/v1", "http://192.0.2.10:8080/v1"},
	{"http://192.0.2.10:00080", "http://192.0.2.10"},
	{"http://[2001:DB8::1]:11434/v1", "http://[2001:db8::1]:11434/v1"},
	{"http://[2001:db8:0:0:0:0:0:1]/v1", "http://[2001:db8::1]/v1"},
	{"https://[2001:db8::1]:443", "https://[2001:db8::1]"},
	{"http://[::ffff:192.0.2.1]/v1", "http://[::ffff:192.0.2.1]/v1"},
	{"https://api.example.com/v1/chat/completions", "https://api.example.com/v1"},
	{"https://api.example.com/v1/chat/completions/", "https://api.example.com/v1"},
	{"https://api.example.com/v1/chat/completions///", "https://api.example.com/v1"},
	{"https://api.example.com/chat/completions", "https://api.example.com"},
	{"https://api.example.com/v1//", "https://api.example.com/v1"},
	{"https://api.example.com/openai/v1.5/~tenant_1/.well-known", "https://api.example.com/openai/v1.5/~tenant_1/.well-known"},
	{"https://api.example.com/v1/xchat/completions", "https://api.example.com/v1/xchat/completions"},
	{"https://api.example.com/v1/Chat/Completions", "https://api.example.com/v1/Chat/Completions"},
}

var parseRefused = []string{
	"",
	"https://" + strings.Repeat("a", 2048) + ".example.com/v1",
	"ftp://api.example.com/v1",
	"api.example.com/v1",
	"https:/api.example.com",
	"https:api.example.com",
	"//api.example.com/v1",
	"https://",
	"https:///v1",
	"https://user:secret@api.example.com/v1",
	"https://user@api.example.com/v1",
	"https://@api.example.com/v1",
	"https://api.example.com:/v1",
	"https://api.example.com:0/v1",
	"https://api.example.com:65536/v1",
	"https://api.example.com:123456/v1",
	"https://api.example.com:80a/v1",
	"https://api.example.com:-1/v1",
	"https://api.example.com:+80/v1",
	"http://api.example.com:80:90/v1",
	"https://[::1/v1",
	"https://[::1]x/v1",
	"https://[::1]:/v1",
	"https://[::1]:0",
	"https://[fe80::1%25eth0]/v1",
	"https://[fe80::1%eth0]/v1",
	"https://[1.2.3.4]/v1",
	"https://[example]/v1",
	"https://::1/v1",
	"https://2001:db8::1/v1",
	"https://api.example.com/v1?x=1",
	"https://api.example.com/v1?",
	"https://api.example.com?x=1",
	"https://api.example.com/v1#frag",
	"https://api.example.com/v1#",
	"https://api.example.com/v1 ",
	"https:// api.example.com/v1",
	"https://api.example.com/v1 x",
	"https://api.example.com\t/v1",
	"https://api.example.com/v1\n",
	"https://api.example.com/v1\x00",
	"https://api.example.com/é",
	"https://api.exämple.com/v1",
	"https://api.example.com,evil.example/v1",
	"https://api.example.com;x/v1",
	"https://api.example.com=x/v1",
	"https://api.example.com%2Fx/v1",
	"https://api%C3%A9.example.com/v1",
	"https://api.example.com/%2E%2E/v1",
	"https://api.example.com/v1/%2e",
	"https://api.example.com/v1/a%20b",
	"https://api.example.com/v1/a%",
	`https://api.example.com\v1`,
	`https://api.example.com/a\b`,
	"https://api.example.com/./v1",
	"https://api.example.com/v1/.",
	"https://api.example.com/v1/..",
	"https://api.example.com/a/../v1",
	"https://api.example.com//v1",
	"https://api.example.com/v1//x",
	"https://api.example.com/v1;x",
	"https://api.example.com/v1,2",
	"https://api.example.com/v1=2",
	"https://api.example.com/v1:2",
	"https://api.example.com/v1/@x",
	"https://h.example/v1/chat/completions/chat/completions",
	"https://h.example/v1//chat/completions",
	"https://h.example/chat/completions/chat/completions/",
	"https://1.2.3/v1",
	"https://127.1/v1",
	"https://0x7f.1/v1",
	"https://h.0x7f/v1",
	"https://h.0x/v1",
	"https://999.1.1.1/v1",
	"https://01.2.3.4/v1",
	"https://1.2.3.4.5/v1",
	"https://192.0.2.1./v1",
	"https://a..b/v1",
	"https://.a/v1",
	"https://a../v1",
	"https://a_b.example.com/v1",
	"https://" + strings.Repeat("a", 64) + ".example.com/v1",
}

func TestParse(t *testing.T) {
	t.Parallel()
	for _, tc := range parseAccepted {
		got, err := Parse(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("Parse(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, in := range parseRefused {
		got, err := Parse(in)
		if err == nil {
			t.Errorf("Parse(%q) = %q, want a refusal", in, got)
			continue
		}
		var pe *ParseError
		if !errors.As(err, &pe) || !strings.HasPrefix(err.Error(), "ai endpoint: ") || got != "" {
			t.Errorf("Parse(%q): err = %v, got %q", in, err, got)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("Parse(%q): the refusal repeats the input: %v", in, err)
		}
	}
}

func TestParseOfALabelOfTheLimit(t *testing.T) {
	t.Parallel()
	in := "https://" + strings.Repeat("a", 63) + ".example.com/v1"
	if got, err := Parse(in); err != nil || got != in {
		t.Errorf("Parse(%q) = %q, %v", in, got, err)
	}
}

func TestParseIsAFixedPoint(t *testing.T) {
	t.Parallel()
	for _, tc := range parseAccepted {
		once, err := Parse(tc.in)
		if err != nil {
			t.Fatal(err)
		}
		twice, err := Parse(once)
		if err != nil || twice != once {
			t.Errorf("Parse(Parse(%q)) = %q, %v; want %q", tc.in, twice, err, once)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, tc := range parseAccepted {
		f.Add(tc.in)
	}
	for _, in := range parseRefused {
		f.Add(in)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := Parse(in)
		if err != nil {
			if out != "" {
				t.Fatalf("Parse(%q) refused but returned %q", in, out)
			}
			return
		}
		again, err := Parse(out)
		if err != nil || again != out {
			t.Fatalf("Parse(%q) = %q, which parses to %q, %v", in, out, again, err)
		}
		if len(out) > maxURLLen || strings.ContainsAny(out, ",;=%@?# \\") {
			t.Fatalf("Parse(%q) = %q holds a character a normal form never has", in, out)
		}
		for i := range len(out) {
			if out[i] <= ' ' || out[i] > '~' {
				t.Fatalf("Parse(%q) = %q is not printable ASCII", in, out)
			}
		}
		u, err := url.Parse(out)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
			u.Path != u.EscapedPath() || u.Host != Host(out) || out != u.Scheme+"://"+u.Host+u.Path {
			t.Fatalf("Parse(%q) = %q reads differently as a URL: %+v, %v", in, out, u, err)
		}
		if strings.HasSuffix(u.Path, "/") || strings.HasSuffix(u.Path, chatSuffix) {
			t.Fatalf("Parse(%q) = %q keeps a path the rules remove", in, out)
		}
	})
}

func TestHost(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"https://api.example.com/v1":         "api.example.com",
		"https://api.example.com":            "api.example.com",
		"http://192.0.2.10:8080/v1/tenant-1": "192.0.2.10:8080",
		"http://[2001:db8::1]:11434/v1":      "[2001:db8::1]:11434",
		"https://[2001:db8::1]":              "[2001:db8::1]",
		"":                                   "",
		"api.example.com":                    "",
	} {
		if got := Host(in); got != want {
			t.Errorf("Host(%q) = %q, want %q", in, got, want)
		}
	}
}

var modelAccepted = []string{
	"llama3.1:8b-instruct-q4_K_M",
	"Qwen2.5-7B-Instruct-Q4_K_M.gguf",
	"/models/example-7b.Q4_K_M.gguf",
	"example-org/model-1",
	"model@2026-01",
	"m",
	"a+b",
	strings.Repeat("a", 200),
}

var modelRefused = []string{
	"",
	strings.Repeat("a", 201),
	"has space",
	"tab\t",
	"new\nline",
	"quote\"",
	"semi;colon",
	"comma,x",
	"a=b",
	"a%20b",
	"é",
	"<script>",
	"a\\b",
	"a b",
	"\x00",
}

func TestCheckModel(t *testing.T) {
	t.Parallel()
	for _, id := range modelAccepted {
		if err := CheckModel(id); err != nil {
			t.Errorf("CheckModel(%q) = %v", id, err)
		}
	}
	for _, id := range modelRefused {
		if err := CheckModel(id); !errors.Is(err, ErrModelShape) {
			t.Errorf("CheckModel(%q) = %v, want ErrModelShape", id, err)
		}
	}
}

func FuzzCheckModel(f *testing.F) {
	for _, id := range modelAccepted {
		f.Add(id)
	}
	for _, id := range modelRefused {
		f.Add(id)
	}
	f.Fuzz(func(t *testing.T, id string) {
		if CheckModel(id) != nil {
			return
		}
		if id == "" || len(id) > 200 {
			t.Fatalf("CheckModel accepted a name of %d bytes", len(id))
		}
		for _, r := range id {
			if !strings.ContainsRune("._/:+-@", r) && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
				t.Fatalf("CheckModel(%q) accepted %q", id, r)
			}
		}
	})
}
