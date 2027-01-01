package main

import "testing"

func TestOlder(t *testing.T) {
	cases := []struct {
		a, b     string
		less, ok bool
	}{
		{"1.2.0", "1.10.0", true, true},
		{"v2.0", "2.0.0", false, true},
		{"release-3.1", "3.0", false, true},
		{"abc", "1.0", false, false},
	}
	for _, c := range cases {
		less, ok := older(c.a, c.b)
		if less != c.less || ok != c.ok {
			t.Errorf("older(%q, %q) = %v, %v", c.a, c.b, less, ok)
		}
	}
}

func TestRepoLink(t *testing.T) {
	links := []string{"a/b", "github.com/a/b.git", "https://github.com/a/b/tree/main"}
	for _, link := range links {
		m := repoRe.FindStringSubmatch(link)
		if m == nil || m[1] != "a" || m[2] != "b" {
			t.Errorf("%s: %v", link, m)
		}
	}
}

func TestTags(t *testing.T) {
	tags := []string{"weekly.2012-03-27", "release.r60.3", "go1.9", "go1.27.5", "go1.28rc1"}
	for _, current := range []string{"go1.27.5", "1.27.5", ""} {
		if got := newestTag(tags, current, "go"); got != "go1.27.5" {
			t.Errorf("newestTag(%q) = %s", current, got)
		}
	}
	if hasUpdate("v7", "v7.0.1") || !hasUpdate("v4", "v7.0.1") || hasUpdate("1.27.5", "go1.27.5") {
		t.Error("hasUpdate")
	}
}
