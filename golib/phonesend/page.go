package phonesend

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
)

// The phone page's style and scripts are fixed files, embedded at build
// time and allowed by the Content-Security-Policy through their SHA-256
// hashes only: no other script or style can run on the page.
//
// phonecrypto.min.js is built from crypto/entry.js and the pinned noble
// packages by scripts/build-phone-crypto.sh, byte for byte reproducibly. The
// page needs it because WebCrypto (crypto.subtle) only exists on https
// pages; crypto.getRandomValues, which it uses, works on http too.

//go:embed page.css
var pageCSS string

//go:embed page.js
var pageJS string

//go:embed phonecrypto.min.js
var cryptoJS string

func cspHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

var csp = "default-src 'none'; style-src " + cspHash(pageCSS) + "; script-src " + cspHash(cryptoJS) + " " + cspHash(pageJS) +
	"; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// referrerPolicy: "same-origin", not "no-referrer". With no-referrer,
// browsers send "Origin: null" on POSTs (Fetch standard, "append a request
// Origin header"), which the Origin check refuses. same-origin still sends
// nothing to other sites, so the code in the address never leaves this page.
const referrerPolicy = "same-origin"

// logo is the app's icon (branding/tv-router-icon.svg, made by branding/logo.swift),
// cropped to the mark. Inline SVG with presentation attributes only, so the
// Content-Security-Policy needs nothing new.
const logo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="16 16 78 78" aria-hidden="true"><rect x="16" y="16" width="78" height="78" fill="#0E3B43"/><path fill="#17535C" d="M76,42L76,50.636C74.995,50.123 73.987,49.538 73,48.88C67.96,52.24 62.36,53.696 59.56,53.696L59.56,63.44C59.56,64.334 59.63,65.188 59.774,66L36,66C33.791,66 32,64.209 32,62L32,42C32,39.791 33.791,38 36,38L72,38C74.209,38 76,39.791 76,42Z"/><path fill="#5E9A98" d="M48.424,52.576L50.424,54.576C50.573,54.725 50.633,54.941 50.582,55.146L49.582,59.146L49.537,59.268L46.537,65.268C46.288,65.767 45.553,65.686 45.418,65.146L44.418,61.146L43.418,57.146L43.4,57L43.4,53C43.4,52.669 43.669,52.4 44,52.4L48,52.4C48.159,52.4 48.312,52.463 48.424,52.576ZM58.333,46.501L61.333,48.501C61.5,48.612 61.6,48.799 61.6,49L61.6,52C61.6,52.093 61.578,52.185 61.537,52.268L60.866,53.61C60.381,53.669 59.944,53.696 59.56,53.696L59.56,56.222L57.537,60.268C57.298,60.746 56.6,60.697 56.431,60.19L55.463,57.268L53.431,53.19L52.431,50.19L52.4,50L52.4,48C52.4,47.714 52.602,47.468 52.882,47.412L55.077,46.973C55.217,47.188 55.341,47.39 55.458,47.595C55.919,48.402 57.081,48.402 57.542,47.595C57.747,47.236 57.973,46.885 58.266,46.463C58.289,46.474 58.311,46.487 58.333,46.501ZM51.9,40.54C51.9,40.918 51.937,41.282 52.015,41.641L50.549,41.758C50.629,41.939 50.617,42.156 50.499,42.333L48.499,45.333C48.455,45.399 48.399,45.455 48.333,45.499L45.504,47.385L44.569,50.19C44.54,50.278 44.49,50.358 44.424,50.424L42.424,52.424C42.135,52.714 41.646,52.635 41.463,52.268L40.535,50.411L37.667,48.499L34.667,46.499C34.543,46.416 34.454,46.29 34.418,46.146L33.418,42.146C33.342,41.841 33.513,41.53 33.81,41.431L36.935,40.389C36.593,41.03 36.4,41.763 36.4,42.54C36.4,43.884 36.865,45.045 37.792,46.436C37.954,46.679 38.128,46.927 38.353,47.24C38.434,47.352 38.816,47.877 38.921,48.022C39.377,48.655 39.685,49.118 39.958,49.595C40.419,50.402 41.581,50.402 42.042,49.595C42.315,49.118 42.623,48.655 43.079,48.022C43.184,47.877 43.566,47.352 43.647,47.24C43.872,46.927 44.046,46.679 44.208,46.436C45.135,45.045 45.6,43.884 45.6,42.54C45.6,41.325 45.129,40.219 44.355,39.4L47,39.4C47.118,39.4 47.234,39.435 47.333,39.501L49.106,40.683L48.454,39.248C48.279,38.863 48.547,38.422 48.97,38.401L52.531,38.223C52.128,38.901 51.9,39.694 51.9,40.54ZM73.085,40.406C73.254,40.43 73.405,40.525 73.499,40.667L75.499,43.667C75.658,43.905 75.627,44.222 75.424,44.424L72.424,47.424L72.333,47.499L69.333,49.499L66.333,51.499C66.131,51.634 65.869,51.634 65.667,51.499L62.667,49.499L62.576,49.424L60.576,47.424L60.486,47.309L59.2,45.166C59.4,44.887 59.559,44.659 59.708,44.436C60.635,43.045 61.1,41.884 61.1,40.54C61.1,40.429 61.096,40.319 61.083,40.211L65.901,39.408L66.085,39.406ZM53.292,44.436C53.454,44.679 53.628,44.927 53.853,45.24C53.934,45.352 54.316,45.877 54.421,46.022C54.563,46.219 54.69,46.399 54.805,46.567C54.78,46.559 54.755,46.549 54.732,46.537L52.732,45.537C52.528,45.435 52.4,45.227 52.4,45L52.4,42.84C52.619,43.352 52.918,43.875 53.292,44.436Z"/><path fill="#E6F2EE" d="M81,42L81,52.685C79.431,52.199 77.721,51.521 76,50.636L76,42C76,39.791 74.209,38 72,38L36,38C33.791,38 32,39.791 32,42L32,62C32,64.209 33.791,66 36,66L59.774,66C60.073,67.856 60.719,69.514 61.658,71L36,71C31.029,71 27,66.971 27,62L27,42C27,37.029 31.029,33 36,33L72,33C76.971,33 81,37.029 81,42Z"/><path fill="#E6F2EE" d="M63,76C63,77.105 62.105,78 61,78L47,78C45.964,78 45.113,77.213 45.01,76.204L45,76C45,74.895 45.895,74 47,74L61,74C62.036,74 62.887,74.787 62.99,75.796Z"/><path fill="#FFC24B" d="M44.4,42.54C44.4,44.92 42.36,46.62 41,49C39.725,46.769 37.852,45.135 37.623,42.979L37.6,42.54C37.6,40.662 39.122,39.14 41,39.14C42.878,39.14 44.4,40.662 44.4,42.54ZM59.9,40.54C59.9,42.92 57.86,44.62 56.5,47C55.225,44.769 53.352,43.135 53.123,40.979L53.1,40.54C53.1,38.662 54.622,37.14 56.5,37.14C58.378,37.14 59.9,38.662 59.9,40.54ZM39.725,42.54C39.725,43.244 40.296,43.815 41,43.815C41.704,43.815 42.275,43.244 42.275,42.54C42.275,41.836 41.704,41.265 41,41.265C40.296,41.265 39.725,41.836 39.725,42.54ZM55.225,40.54C55.225,41.244 55.796,41.815 56.5,41.815C57.204,41.815 57.775,41.244 57.775,40.54C57.775,39.836 57.204,39.265 56.5,39.265C55.796,39.265 55.225,39.836 55.225,40.54Z"/><path fill="#E6F2EE" d="M83.8,55.72L83.8,63.55C83.8,66.794 82.655,69.394 80.652,71.48C80.75,71.166 80.68,70.811 80.439,70.554L66.939,56.154C66.582,55.773 65.984,55.754 65.604,56.111C65.223,56.468 65.204,57.066 65.561,57.446L79.061,71.846C79.314,72.117 79.69,72.205 80.022,72.104C78.204,73.777 75.804,75.098 73,76.15C66.52,73.72 62.2,69.85 62.2,63.55L62.2,55.72C64.45,55.72 68.95,54.55 73,51.85C77.05,54.55 81.55,55.72 83.8,55.72ZM63.666,63.472C63.451,63.791 63.451,64.209 63.666,64.528C65.629,67.443 70.101,68.736 74.287,68.399L72.549,66.546C69.807,66.471 67.13,65.62 65.672,64C66.37,63.225 67.347,62.625 68.486,62.211L67.11,60.744C65.666,61.378 64.46,62.292 63.666,63.472ZM71.713,59.601L73.451,61.454C76.193,61.529 78.87,62.38 80.328,64C79.63,64.775 78.653,65.375 77.514,65.789L78.89,67.256C80.334,66.622 81.54,65.708 82.334,64.528C82.549,64.209 82.549,63.791 82.334,63.472C80.371,60.557 75.899,59.264 71.713,59.601ZM72.233,66.209L70.746,64.623C70.949,65.366 71.51,65.961 72.233,66.209ZM75.254,63.377C75.051,62.634 74.49,62.039 73.767,61.791Z"/></svg>`

const fileIcon = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M12 18v-6M9 15l3-3 3 3"/></svg>`

var page = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="` + referrerPolicy + `"><meta name="color-scheme" content="light dark">
<title>{{if .Backup}}Back up TV Router{{else}}Send to TV Router{{end}}</title><style>{{.CSS}}</style></head><body>
<main id="app" data-known="{{.Known}}" data-key="{{.Key}}"{{if .Backup}} data-mode="backup"{{end}}>
{{if .Backup}}<header class="top"><div class="logo">` + logo + `</div>
<div><h1>Back up TV Router</h1><p class="sub">Keep your countries and settings safe on this phone</p></div></header>
{{if .Msg}}<p class="banner {{.Class}}" role="status">{{.Msg}}</p>{{end}}
{{if .Form}}<noscript><p class="banner err">This page needs JavaScript: it encrypts your passphrase on this phone before sending it to the TV.</p></noscript>
<div id="form-view">
<form id="backup-form" method="post" enctype="multipart/form-data">
<section class="card"><h2><span class="num">1</span>Make a backup</h2>
<p class="hint">The TV encrypts your VPN configs, apps and settings with a passphrase you choose here. Only that passphrase opens the file: write it down somewhere safe. Nobody can recover it.</p>
<label for="pass1">Passphrase (at least 15 characters)</label>
<input type="password" id="pass1" autocomplete="new-password" autocapitalize="off" spellcheck="false" minlength="15" maxlength="1024">
<label class="gap" for="pass2">Type it again</label>
<input type="password" id="pass2" autocomplete="new-password" autocapitalize="off" spellcheck="false" minlength="15" maxlength="1024">
<div class="row"><button class="btn ghost" id="suggest" type="button">Suggest one</button><button class="btn ghost" id="show" type="button">Show</button></div>
<p class="hint" id="pass-hint" aria-live="polite"></p>
<p class="banner err" id="backup-err" role="alert" hidden></p>
<button class="btn" id="make" type="submit">Make backup</button>
</section>
</form>
<form id="restore-form" method="post" enctype="multipart/form-data">
<section class="card"><h2><span class="num">2</span>Or restore a backup</h2>
<label class="drop" id="rdrop">` + fileIcon + `<div><b id="rfile-title">Choose the backup file</b><span id="rfile-sub">A .age file from TV Router</span></div>
<input id="rfile" type="file" accept=".age,application/octet-stream" aria-describedby="rfile-sub"></label>
<label class="gap" for="rpass">Its passphrase</label>
<input type="password" id="rpass" autocomplete="current-password" autocapitalize="off" spellcheck="false" maxlength="1024">
<p class="banner err" id="restore-err" role="alert" hidden></p>
<button class="btn gap" id="restore" type="submit">Send to TV</button>
<p class="hint">Restoring replaces the countries, apps and settings on the TV. Nothing changes until you choose <b>Restore</b> on the TV.</p>
</section>
</form>
</div>
<section class="card result" id="result" hidden aria-live="polite">
<div class="icon" id="res-icon"></div>
<h2 id="res-title" tabindex="-1"></h2>
<p class="code" id="res-code" hidden></p>
<p id="res-text"></p><p id="res-more"></p>
<a class="btn" id="download" hidden>Save the backup file</a>
<button class="btn ghost" id="again" type="button">Back</button>
</section>
<script>{{.Crypto}}</script><script>{{.JS}}</script>{{end}}
{{else}}<header class="top"><div class="logo">` + logo + `</div>
<div><h1>Send to TV Router</h1><p class="sub">Add a country from this phone</p></div></header>
{{if .Msg}}<p class="banner {{.Class}}" role="status">{{.Msg}}</p>{{end}}
{{if .Form}}<noscript><p class="banner err">This page needs JavaScript: it encrypts the file on this phone before sending it to the TV.</p></noscript>
<div id="form-view">
<form id="form" method="post" enctype="multipart/form-data">
<section class="card"><h2><span class="num">1</span>Config file or proxy link</h2>
<p class="hint">A WireGuard or AmneziaWG .conf file, or a Shadowsocks (ss://), SOCKS5 (socks5://) or Hysteria 2 (hysteria2://) link.</p>
<label class="drop" id="drop">` + fileIcon + `<div><b id="file-title">Choose the .conf file</b><span id="file-sub">From Files or Downloads</span></div>
<input id="file" type="file" accept=".conf,text/plain,application/octet-stream" aria-describedby="file-sub"></label>
<details><summary>Paste the text or link instead</summary>
<label class="vh" for="text">Config text or proxy link</label>
<textarea id="text" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" placeholder="[Interface]&#10;PrivateKey = …&#10;&#10;or ss://…, socks5://… or hysteria2://…"></textarea></details>
<p class="banner warn" id="socks-warn" role="status" hidden>SOCKS5 isn’t encrypted. Your internet provider, and anyone else between the TV and the proxy, can see which sites you use and anything an app doesn’t encrypt itself. The proxy’s username and password are sent readable too.</p>
</section>
<section class="card"><h2><span class="num">2</span>Country</h2>
<label for="cc">Which country is this for?</label>
<input type="text" id="cc" required maxlength="2" pattern="[A-Za-z]{2}" autocapitalize="characters" autocomplete="off" placeholder="Two letters, e.g. IN">
<p class="hint" id="cc-hint" aria-live="polite"></p>
</section>
<p class="banner err" id="form-err" role="alert" hidden></p>
<button class="btn" id="send" type="submit">Send to TV</button>
</form>
<p class="note">Nothing is saved until you choose <b>Import</b> on the TV. Afterwards, delete the .conf file or link from this phone.</p>
</div>
<section class="card result" id="result" hidden aria-live="polite">
<div class="icon" id="res-icon"></div>
<h2 id="res-title" tabindex="-1"></h2>
<p id="res-text"></p><p id="res-more"></p>
<button class="btn ghost" id="again" type="button">Send another country</button>
</section>
<script>{{.Crypto}}</script><script>{{.JS}}</script>{{end}}{{end}}
</main></body></html>`))

type pageData struct {
	CSS        template.CSS
	JS, Crypto template.JS
	Known, Key string
	Msg, Class string
	Form       bool
	Backup     bool // a backup session (backup.go)
}
