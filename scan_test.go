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
