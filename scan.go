package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var client = &http.Client{Timeout: 30 * time.Second}

var (
	versionRe = regexp.MustCompile(`\d+(\.\d+)*`)
	repoRe    = regexp.MustCompile(`^(?:https?://)?(?:www\.)?(?:github\.com/)?([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$`)
)

type release struct {
	Tag  string `json:"tag_name"`
	Body string `json:"body"`
	Date string `json:"published_at"`
	Pre  bool   `json:"prerelease"`
}

type comparison struct {
	URL     string `json:"html_url"`
	Total   int    `json:"total_commits"`
	Commits []struct {
		Commit struct {
			Message string `json:"message"`
		} `json:"commit"`
	} `json:"commits"`
	Files []struct {
		Name      string `json:"filename"`
		Additions int    `json:"additions"`
		Deletions int    `json:"deletions"`
		Patch     string `json:"patch"`
	} `json:"files"`
}

type advisory struct {
	ID       string `json:"ghsa_id"`
	Summary  string `json:"summary"`
	Severity string `json:"severity"`
	URL      string `json:"html_url"`
	Affected []struct {
		Range   string `json:"vulnerable_version_range"`
		Patched string `json:"patched_versions"`
	} `json:"vulnerabilities"`
}

// request fetches JSON from url into out.
// The token is only ever sent to the GitHub API.
func request(method, url, token string, body []byte, out any) error {
	req, _ := http.NewRequest(method, url, bytes.NewReader(body))
	req.Header.Set("User-Agent", "open-source-checker")
	if token != "" && strings.HasPrefix(url, "https://api.github.com/") {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	if res.StatusCode == 403 || res.StatusCode == 429 {
		return fmt.Errorf("GitHub rate limit reached or access denied (%d). Add a token or try again later", res.StatusCode)
	}
	if res.StatusCode != 200 {
		return fmt.Errorf("error %d from %s", res.StatusCode, url)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 20<<20)).Decode(out)
}

// older reports whether a is a lower version than b.
// ok is false if the two cannot be compared.
func older(a, b string) (less, ok bool) {
	x, y := versionRe.FindString(a), versionRe.FindString(b)
	if x == "" || y == "" {
		return false, false
	}
	p, q := strings.Split(x, "."), strings.Split(y, ".")
	for i := 0; i < len(p) || i < len(q); i++ {
		var m, n int
		if i < len(p) {
			m, _ = strconv.Atoi(p[i])
		}
		if i < len(q) {
			n, _ = strconv.Atoi(q[i])
		}
		if m != n {
			return m < n, true
		}
	}
	return false, true
}

func trimV(version string) string {
	return strings.TrimPrefix(version, "v")
}

func scan(repo, current, eco, pkg, token string) map[string]any {
	result := map[string]any{"time": time.Now().Format("2006-01-02 15:04")}
	errs := []string{}
	defer func() { result["errors"] = errs }()

	get := func(url string, out any) bool {
		err := request("GET", url, token, nil, out)
		if err != nil {
			errs = append(errs, err.Error())
		}
		return err == nil
	}

	match := repoRe.FindStringSubmatch(strings.TrimSpace(repo))
	if match == nil {
		errs = append(errs, "Not a valid GitHub link")
		return result
	}
	base := "https://api.github.com/repos/" + match[1] + "/" + match[2]

	var info struct {
		Archived bool `json:"archived"`
	}
	if !get(base, &info) {
		return result
	}
	result["archived"] = info.Archived

	// latest version: releases first, then tags, then the last commit
	var releases, stable []release
	get(base+"/releases?per_page=50", &releases)
	for _, r := range releases {
		if !r.Pre {
			stable = append(stable, r)
		}
	}

	latest, kind := "", "Release"
	if len(stable) > 0 {
		latest = stable[0].Tag
	} else {
		var tags []struct{ Name string }
		get(base+"/tags?per_page=100", &tags)
		kind = "Tag"
		for _, t := range tags {
			if less, ok := older(latest, t.Name); latest == "" || (ok && less) {
				latest = t.Name
			}
		}
	}
	if latest == "" {
		var commits []struct{ Sha string }
		get(base+"/commits?per_page=1", &commits)
		if len(commits) > 0 {
			latest, kind = commits[0].Sha[:10], "Commit"
		}
	}
	if latest == "" {
		return result
	}

	// without a version, the current state becomes the baseline
	if current == "" {
		current = latest
		result["baseline"] = true
	}
	update := trimV(current) != trimV(latest)
	result["current"] = current
	result["latest"] = latest
	result["kind"] = kind
	result["update"] = update

	if update {
		ref := current
		notes := []release{}
		for _, r := range stable {
			if trimV(r.Tag) == trimV(current) {
				ref = r.Tag
				break
			}
			if less, ok := older(current, r.Tag); !ok || less {
				notes = append(notes, r)
			}
		}
		result["notes"] = notes

		if strings.HasPrefix(latest, "v") && !strings.HasPrefix(ref, "v") && strings.Contains(ref, ".") {
			ref = "v" + ref
		}
		var diff comparison
		err := request("GET", base+"/compare/"+url.PathEscape(ref)+"..."+url.PathEscape(latest), token, nil, &diff)
		if err != nil {
			errs = append(errs, fmt.Sprintf("Could not compare the code (is version %q correct?): %v", current, err))
		} else {
			// trim so the data file does not get huge
			if len(diff.Files) > 60 {
				diff.Files = diff.Files[:60]
			}
			for i, f := range diff.Files {
				if len(f.Patch) > 3000 {
					diff.Files[i].Patch = f.Patch[:3000] + "\n… truncated"
				}
			}
			result["compare"] = diff
		}
	}

	vulns := []map[string]any{}

	var advisories []advisory
	get(base+"/security-advisories?per_page=100&state=published", &advisories)
	for _, a := range advisories {
		// if no version is given, better to report it than miss it
		affected := len(a.Affected) == 0
		ranges := []string{}
		for _, v := range a.Affected {
			less, ok := older(current, v.Patched)
			affected = affected || !ok || less
			ranges = append(ranges, "affected: "+v.Range+", fixed: "+v.Patched)
		}
		if affected {
			vulns = append(vulns, map[string]any{
				"id":       a.ID,
				"summary":  a.Summary,
				"severity": a.Severity,
				"url":      a.URL,
				"info":     strings.Join(ranges, "; "),
				"source":   "GitHub advisory",
			})
		}
	}

	// OSV is more precise about package versions but needs the package name
	if eco != "" && pkg != "" {
		query, _ := json.Marshal(map[string]any{
			"version": trimV(current),
			"package": map[string]string{"name": pkg, "ecosystem": eco},
		})
		var osv struct {
			Vulns []struct{ ID, Summary, Details string }
		}
		if err := request("POST", "https://api.osv.dev/v1/query", "", query, &osv); err != nil {
			errs = append(errs, err.Error())
		}
		for _, v := range osv.Vulns {
			vulns = append(vulns, map[string]any{
				"id":      v.ID,
				"summary": v.Summary,
				"url":     "https://osv.dev/vulnerability/" + v.ID,
				"info":    v.Details,
				"source":  "OSV, for your version",
			})
		}
	}

	result["vulns"] = vulns
	return result
}
