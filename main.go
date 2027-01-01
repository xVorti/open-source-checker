// Open Source Checker looks for new versions and security issues in GitHub projects.
// The UI is served locally and shown in an Edge window.
package main

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"
)

//go:embed index.html
var page []byte

func main() {
	configDir, _ := os.UserConfigDir()
	dir := filepath.Join(configDir, "OpenSourceChecker")
	// keep the data from versions before the rename
	os.Rename(filepath.Join(configDir, "OSSWaechter"), dir)
	os.MkdirAll(dir, 0700)
	dataFile := filepath.Join(dir, "data.json")

	// random key so that no other website can use the local API
	random := make([]byte, 24)
	rand.Read(random)
	key := hex.EncodeToString(random)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	host := listener.Addr().String()

	var lastSeen atomic.Int64
	lastSeen.Store(time.Now().Unix())

	handle := func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host {
			http.Error(w, "forbidden", 403)
			return
		}
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(page)
			return
		}
		if r.Header.Get("X-Key") != key {
			http.Error(w, "forbidden", 403)
			return
		}
		lastSeen.Store(time.Now().Unix())
		body, _ := io.ReadAll(io.LimitReader(r.Body, 20<<20))

		switch r.URL.Path {
		case "/api/load":
			data, err := os.ReadFile(dataFile)
			if os.IsNotExist(err) {
				data = []byte(`{"token":"","projects":[]}`)
			} else if err != nil || !json.Valid(data) {
				http.Error(w, "Data file is broken: "+dataFile, 500)
				return
			}
			w.Write(data)
		case "/api/save":
			if !json.Valid(body) || writeFile(dataFile, body) != nil {
				http.Error(w, "Saving failed", 500)
			}
		case "/api/scan":
			var req struct{ Repo, Version, Eco, Pkg, Token string }
			json.Unmarshal(body, &req)
			json.NewEncoder(w).Encode(scan(req.Repo, req.Version, req.Eco, req.Pkg, req.Token))
		}
	}

	link := "http://" + host + "/#" + key
	if os.Getenv("OSC_DEBUG") != "" {
		fmt.Println(link)
	} else {
		openWindow(link)
		// quit once the window has been silent for 5 minutes
		go func() {
			for range time.Tick(time.Minute) {
				if time.Now().Unix()-lastSeen.Load() > 300 {
					os.Exit(0)
				}
			}
		}()
	}
	http.Serve(listener, http.HandlerFunc(handle))
}

// writeFile goes through a temp file so a crash cannot corrupt the data.
func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func openWindow(link string) {
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		edge := filepath.Join(os.Getenv(env), `Microsoft\Edge\Application\msedge.exe`)
		if exec.Command(edge, "--app="+link).Start() == nil {
			return
		}
	}
	// no Edge: use the default browser
	exec.Command("rundll32", "url.dll,FileProtocolHandler", link).Start()
}
