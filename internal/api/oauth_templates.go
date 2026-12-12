package api

import (
	"html/template"

	"github.com/gin-gonic/gin"
)

type oauthConsentPageData struct {
	ClientName      string
	ClientDesc      string
	AllowEntries    []string
	ResolvedServers []string
	RedirectHost    string
	RedirectURI     string
	Scope           string
	AdminUsername   string
	IsAdminSignedIn bool
	ErrorMessage    string
	CSRFToken       string
	Params          oauthAuthorizeParams
}

var oauthErrorTmpl = template.Must(template.New("oauth_error").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MCPJungle OAuth Error</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f8fa;color:#1f2328;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px}
.card{width:100%;max-width:460px;background:#fff;border:1px solid #d0d7de;border-radius:14px;padding:24px;box-shadow:0 8px 24px rgba(31,35,40,.08)}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;background:#ffebe9;color:#cf222e;font-size:12px;font-weight:600;margin-bottom:10px}
h1{margin:0 0 8px;font-size:20px}p{margin:0;color:#57606a;line-height:1.5;font-size:14px}
</style></head><body><main class="card">
<span class="badge">Authorization Error</span>
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
</main></body></html>`))

var oauthConsentTmpl = template.Must(template.New("oauth_consent").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize MCP Client · MCPJungle</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f8fa;color:#1f2328;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:20px}
.card{width:100%;max-width:500px;background:#fff;border:1px solid #d0d7de;border-radius:16px;padding:24px;box-shadow:0 10px 30px rgba(31,35,40,.08)}
.eyebrow{margin:0 0 4px;font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:#0969da}
h1{margin:0 0 6px;font-size:21px;line-height:1.3}
.sub{margin:0 0 18px;font-size:13.5px;color:#57606a;line-height:1.45}
.box{background:#f6f8fa;border:1px solid #d8dee4;border-radius:12px;padding:14px;margin-bottom:16px}
.row{display:flex;justify-content:space-between;gap:12px;margin-bottom:8px;font-size:13px}.row:last-child{margin-bottom:0}
.lbl{color:#57606a;flex-shrink:0}.val{font-weight:600;text-align:right;word-break:break-all}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}
.chip{display:inline-block;padding:2px 8px;border-radius:6px;border:1px solid #d0d7de;background:#fff;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.redirect-warn{background:#fff8c5;border:1px solid #d4a72c;border-radius:10px;padding:10px 12px;margin-bottom:16px;font-size:12.5px;line-height:1.45;color:#4d2d00}
.redirect-warn code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:700}
.err{background:#ffebe9;border:1px solid #ff8182;color:#cf222e;border-radius:10px;padding:10px 12px;margin-bottom:14px;font-size:13px}
.field{display:flex;flex-direction:column;gap:6px;margin-bottom:16px}
.field label{font-size:13px;font-weight:600}
.field input{width:100%;padding:10px 12px;border:1px solid #d0d7de;border-radius:8px;font-size:14px}
.signed-in{display:flex;align-items:center;justify-content:space-between;background:#dafbe1;border:1px solid #4ac26b;color:#116329;border-radius:10px;padding:10px 12px;margin-bottom:16px;font-size:13px}
.actions{display:flex;gap:10px;justify-content:flex-end;margin-top:8px}
button{padding:9px 16px;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer;border:1px solid transparent}
.btn-deny{background:#fff;border-color:#d0d7de;color:#24292f}
.btn-deny:hover{background:#f3f4f6}
.btn-approve{background:#1f883d;color:#fff}
.btn-approve:hover{background:#1a7f37}
</style></head><body><main class="card">
<p class="eyebrow">MCPJungle · OAuth 2.1</p>
<h1>Authorize {{.ClientName}}</h1>
<p class="sub">{{if .ClientDesc}}{{.ClientDesc}}{{else}}Grant this MCP client scoped access to MCPJungle using OAuth 2.1 + PKCE.{{end}}</p>

<div class="box">
  <div class="row"><span class="lbl">Client</span><span class="val">{{.ClientName}}</span></div>
  <div class="row"><span class="lbl">Scope</span><span class="val">{{.Scope}}</span></div>
  <div style="margin-top:10px;font-size:12.5px;color:#57606a">Allowed MCP access:</div>
  <div class="chips">
    {{if .AllowEntries}}{{range .AllowEntries}}<code class="chip">{{.}}</code>{{end}}{{else}}<span style="font-size:12.5px;color:#cf222e">No servers allowed (fail-closed)</span>{{end}}
  </div>
  {{if .ResolvedServers}}
  <div style="margin-top:10px;font-size:12px;color:#57606a">Effective servers: {{range $i, $s := .ResolvedServers}}{{if $i}}, {{end}}<code>{{$s}}</code>{{end}}</div>
  {{end}}
</div>

<div class="redirect-warn">
  After approval, you will be redirected to <code>{{.RedirectHost}}</code><br>
  <span style="opacity:.85;word-break:break-all">{{.RedirectURI}}</span>
</div>

{{if .ErrorMessage}}<div class="err">{{.ErrorMessage}}</div>{{end}}

<form method="post" action="/oauth/authorize">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="client_id" value="{{.Params.ClientID}}">
  <input type="hidden" name="redirect_uri" value="{{.Params.RedirectURI}}">
  <input type="hidden" name="response_type" value="{{.Params.ResponseType}}">
  <input type="hidden" name="scope" value="{{.Params.Scope}}">
  <input type="hidden" name="state" value="{{.Params.State}}">
  <input type="hidden" name="code_challenge" value="{{.Params.CodeChallenge}}">
  <input type="hidden" name="code_challenge_method" value="{{.Params.CodeChallengeMethod}}">
  <input type="hidden" name="resource" value="{{.Params.Resource}}">

  {{if .IsAdminSignedIn}}
  <div class="signed-in">
    <span>Signed in as admin <strong>{{.AdminUsername}}</strong></span>
    <span>Session verified</span>
  </div>
  {{else}}
  <div class="field">
    <label for="admin_token">MCPJungle Admin Access Token</label>
    <input id="admin_token" name="admin_token" type="password" autocomplete="current-password" placeholder="Paste your Enterprise Admin Access Token">
  </div>
  {{end}}

  <div class="actions">
    <button class="btn-deny" type="submit" name="decision" value="deny">Deny</button>
    <button class="btn-approve" type="submit" name="decision" value="approve">Approve &amp; Authorize</button>
  </div>
</form>
</main></body></html>`))

func setOAuthHTMLHeaders(c *gin.Context) {
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	c.Header("X-Frame-Options", "DENY")
	// Omit `form-action 'self'` so Chromium allows post-submission 302 redirects
	// back to cross-origin OAuth client redirect_uri callbacks.
	c.Header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
}

func renderOAuthErrorPage(c *gin.Context, status int, title, message string) {
	setOAuthHTMLHeaders(c)
	c.Status(status)
	_ = oauthErrorTmpl.Execute(c.Writer, map[string]string{
		"Title":   title,
		"Message": message,
	})
}
