package hub

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/watcher"
)

// Run against the embedded console, with a temporary Chromium profile and no installed plugins.
func TestBrowserDOM(t *testing.T) {
	browser := os.Getenv("PLUGIN_GUARD_BROWSER")
	if browser == "" {
		t.Skip("set PLUGIN_GUARD_BROWSER to a Chromium executable")
	}
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	h, err := New(watcher.New(t.TempDir(), t.TempDir(), config.Policy{Muted: true}), server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Replace only bootstrap, exercising the real rendering functions under the production CSP.
	const fixture = `
 const x = '"><img data-pg-test src=x onerror="void 0">';
 const a = {name:x,id:x,version:x,publisher:x,install_path:'root/'+x,grade:'F',pin_state:'drifted',
   capabilities:{domains:[x]},findings:[{title:x,rule_id:x,evidence:{file:x,context_lines:[x],decoded_payload:x,raw_codepoints:x}}],
   drift:{pinned_version:x,added_domains:[x],modified_files:[{path:x,unified_diff:'+'+x}]}};
 state.artifacts=[a];
 renderArtifacts();renderDrawerContent(a);renderDrift();renderModalResult([a],false);
 const fields=['.code-src','.xray-decoded','.xray-codepoints','.diff-line','.domain-chip','.drawer-path','.finding-loc','.diff-file-name'];
 if (fields.every(s=>document.querySelector(s)?.textContent.includes(x)) &&
     !document.querySelector('[data-pg-test],[onerror]') && dom.drawerTitle.textContent===x &&
     dom.artifactsBody.textContent.includes(x) && dom.scannerResult.textContent.includes(x)) {
   apiFetch('/api/health').then(async r=>{
     const toggle = await apiFetch('/api/watch/toggle',{method:'POST'});
     if (toggle.watching===false) document.body.dataset.pgResult=r.status;
   });
 }
 return;
 `
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/app.js" {
			h.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		w.Header().Set("Content-Type", "application/javascript")
		w.Write(bytes.Replace(rec.Body.Bytes(), []byte("bindEvents();"), []byte(fixture), 1))
	})
	server.Start()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, browser, "--headless", "--disable-background-networking", "--disable-extensions", "--no-first-run", "--user-data-dir="+t.TempDir(), "--dump-dom", "--virtual-time-budget=3000", server.URL)
	b, err := cmd.Output()
	if err != nil || !strings.Contains(string(b), `data-pg-result="ok"`) {
		t.Fatalf("DOM checks or session failed: %v (%d bytes, escaped markers %d)", err, len(b), bytes.Count(b, []byte("&lt;img")))
	}
}
