package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sni-gate/pkg/testutil"
)

func writeList(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadOne(t *testing.T, content string) *DefaultDirectList {
	t.Helper()
	path := writeList(t, testutil.TempDir(t), "list.conf", content)
	list, err := LoadDefaultDirectFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestDefaultDirectParsesDnsmasqServerWithPortHash(t *testing.T) {
	list := loadOne(t, "# comment line\nserver=/a.cn/127.0.0.1#6053\n")
	// The '#6053' upstream port must not be treated as a comment, and the
	// domain must survive intact.
	if list.Count() != 1 {
		t.Fatalf("count = %d", list.Count())
	}
	for _, host := range []string{"a.cn", "www.a.cn", "A.CN", "deep.sub.a.cn"} {
		if !list.Matches(host) {
			t.Fatalf("%q did not match", host)
		}
	}
	for _, host := range []string{"xa.cn", "cn", "a.cn.evil.com", ""} {
		if list.Matches(host) {
			t.Fatalf("%q matched", host)
		}
	}
}

func TestDefaultDirectParsesIPSetAndMultiDomainServer(t *testing.T) {
	list := loadOne(t, strings.Join([]string{
		"ipset=/apple.com/domain_direct4",
		"server=/a.com/b.com/127.0.0.1#6053",
		"local=/lan.example.org/127.0.0.1#6053",
		"bogus-nxdomain=1.2.3.4",
		"address=/ads.example.net/0.0.0.0",
		"cache-size=4096",
		"",
	}, "\n"))
	for _, want := range []string{"apple.com", "a.com", "b.com", "lan.example.org"} {
		if !list.Matches(want) {
			t.Fatalf("%q missing from list %v", want, list.Files())
		}
	}
	if list.Count() != 4 {
		t.Fatalf("count = %d", list.Count())
	}
	// Unsupported dnsmasq directives must be ignored, not collected.
	for _, unwanted := range []string{"ads.example.net", "domain_direct4", "127.0.0.1"} {
		if list.Matches(unwanted) {
			t.Fatalf("%q should not be a direct domain", unwanted)
		}
	}
}

func TestDefaultDirectParsesPlainAndMihomoLines(t *testing.T) {
	list := loadOne(t, strings.Join([]string{
		"example.com",
		"+.plus.example.com",
		"*.wild.example.com",
		".dot.example.com",
		"DOMAIN,mihomo.example.com",
		"domain-suffix,Mihomo-Suffix.Example.COM",
		"DOMAIN-KEYWORD,tracker",
		"IP-CIDR,198.51.100.0/24,no-resolve",
		"192.0.2.1",
		"localhost",
		"bad host name",
		"", // trailing newline
	}, "\n"))
	for _, want := range []string{
		"example.com",
		"plus.example.com",
		"wild.example.com",
		"dot.example.com",
		"mihomo.example.com",
		"mihomo-suffix.example.com",
	} {
		if !list.Matches(want) {
			t.Fatalf("%q missing", want)
		}
	}
	if list.Count() != 6 {
		t.Fatalf("count = %d", list.Count())
	}
	// Single-label, IP literal and malformed lines are dropped.
	for _, unwanted := range []string{"localhost", "192.0.2.1", "tracker"} {
		if list.Matches(unwanted) {
			t.Fatalf("%q should not be a direct domain", unwanted)
		}
	}
}

func TestDefaultDirectSuffixWalkAndIPLiteral(t *testing.T) {
	list := loadOne(t, "DOMAIN-SUFFIX,gov.cn\n")
	cases := map[string]bool{
		"gov.cn":             true,
		"www.gov.cn":         true,
		"a.b.c.d.gov.cn":     true,
		"WWW.GOV.CN.":        true, // trailing root dot + uppercase
		"notgov.cn":          false,
		"gov.cn.example.com": false,
		"203.0.113.7":        false,
		"2001:db8::1":        false,
		"":                   false,
	}
	for host, want := range cases {
		if got := list.Matches(host); got != want {
			t.Fatalf("Matches(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestDefaultDirectNilAndEmpty(t *testing.T) {
	var nilList *DefaultDirectList
	if nilList.Matches("apple.com") || nilList.Count() != 0 || len(nilList.Files()) != 0 {
		t.Fatal("nil receiver is not inert")
	}
	empty := &DefaultDirectList{}
	if empty.Matches("apple.com") || empty.Count() != 0 {
		t.Fatal("empty list matched")
	}
	list, err := LoadDefaultDirectFiles(nil)
	if err != nil {
		t.Fatal(err)
	}
	if list.Count() != 0 {
		t.Fatalf("count = %d", list.Count())
	}
}

func TestDefaultDirectFilesAndMissingError(t *testing.T) {
	dir := testutil.TempDir(t)
	a := writeList(t, dir, "a.conf", "ipset=/apple.com/direct4\r\n# windows line\r\n")
	b := writeList(t, dir, "b.conf", "server=/a.cn/127.0.0.1#6053\n")
	list, err := LoadDefaultDirectFiles([]string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if list.Count() != 2 || !list.Matches("apple.com") || !list.Matches("a.cn") {
		t.Fatalf("count = %d", list.Count())
	}
	files := list.Files()
	if len(files) != 2 || files[0] != a || files[1] != b {
		t.Fatalf("files = %v", files)
	}
	files[0] = "mutated"
	if list.Files()[0] != a {
		t.Fatal("Files() exposed the internal slice")
	}

	missing := filepath.Join(dir, "nope.conf")
	_, err = LoadDefaultDirectFiles([]string{a, missing})
	if err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("missing file error = %v", err)
	}
}
