import express from 'express'
import { trustgate } from '@trustgate/server/express'

const app = express()
app.use(express.json())

// ── In-memory ring buffer of last 60 real pipeline decisions ──────────────────
// Each entry: { ts, path, decision, trustScore, sessionId }
const recentRequests = []
function pushRecent(entry) {
  recentRequests.unshift(entry)
  if (recentRequests.length > 60) recentRequests.pop()
}

app.use(trustgate({
  siteKey:         process.env.TG_SITE_KEY ?? 'tg_demo_site_key',
  redisUrl:        process.env.REDIS_URL   ?? 'redis://localhost:6379',
  highValuePaths:  ['/api/protected'],
  dashboard:       { enabled: true, path: '/trustgate', auth: { user: 'admin', pass: 'changeme' } },
  debug:           true,
  onDecision(result, req) {
    if (req.path.startsWith('/trustgate') || req.path === '/api/recent') return
    pushRecent({
      ts:         Date.now(),
      path:       req.path,
      decision:   result.decision,
      trustScore: result.trustScore,
      sessionId:  result.sessionId?.slice(0, 8) ?? '—',
    })
  },
}))

// ── API ───────────────────────────────────────────────────────────────────────
// NOTE: these are placed AFTER trustgate middleware so req.trustgate is populated
// for page requests, but the /api/* endpoints themselves bypass signing.

app.get('/api/protected', (req, res) => {
  const t = req.trustgate
  if (!t || t.decision === 'DENY')   return res.status(403).json({ error: 'Access denied.' })
  if (t.decision === 'RATE_LIMITED') return res.status(429).json({ error: 'Rate limited.' })
  if (t.decision === 'REQUIRE_POW')  return res.status(402).json({ error: 'PoW required.' })
  res.json({ ok: true, score: t.trustScore, decision: t.decision })
})

app.get('/tg.min.js', (_req, res) => {
  res.sendFile('node_modules/@trustgate/client/dist/tg.min.js', { root: '.' })
})

app.get('/', (_req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8')
  res.send(buildSite())
})

app.listen(3000, () => {
  console.log('\n  Landing: http://localhost:3000')
  console.log('  Showcase (with live dashboard): http://localhost:3001\n')
})

// ─────────────────────────────────────────────────────────────────────────────

function buildSite() {
  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TrustGate — The trust layer for the AI-native web</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
/* ─── DESIGN TOKENS ─────────────────────────────────────────── */
:root {
  --font:      'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, monospace;
  --s4:4px;--s8:8px;--s12:12px;--s16:16px;--s20:20px;
  --s24:24px;--s32:32px;--s40:40px;--s48:48px;--s64:64px;--s96:96px;
  --r6:6px;--r8:8px;--r12:12px;--r16:16px;
  --or:#F97316;--or-dk:#EA580C;--amber:#F59E0B;
  --green:#22C55E;--yellow:#EAB308;--red:#EF4444;--blue:#60A5FA;

  /* Dark theme defaults */
  --bg:      #09090B;
  --bg2:     #18181B;
  --bg3:     #27272A;
  --text:    #ffffff;
  --text2:   #A1A1AA;
  --text3:   #52525B;
  --border:  rgba(255,255,255,.08);
  --border2: rgba(255,255,255,.04);
  --card:    rgba(255,255,255,.03);
  --nav-bg:  rgba(9,9,11,.88);
  --hero-glow: rgba(249,115,22,.10);
  --how-bg:  #111113;
  --step-bg: rgba(255,255,255,.03);
  --step-bd: rgba(255,255,255,.07);
  --pip-bg:  #18181B;
  --pip-num: rgba(249,115,22,.12);
  --pip-num-c: var(--or);
  --shadow:  none;
  --feat-icon-bg: rgba(249,115,22,.10);
}
[data-theme="light"] {
  --bg:      #F8FAFC;
  --bg2:     #ffffff;
  --bg3:     #F1F5F9;
  --text:    #0F172A;
  --text2:   #64748B;
  --text3:   #94A3B8;
  --border:  #E2E8F0;
  --border2: #F1F5F9;
  --card:    #ffffff;
  --nav-bg:  rgba(248,250,252,.92);
  --hero-glow: rgba(249,115,22,.06);
  --how-bg:  #F1F5F9;
  --step-bg: #ffffff;
  --step-bd: #E2E8F0;
  --pip-bg:  #ffffff;
  --pip-num: rgba(249,115,22,.08);
  --pip-num-c: var(--or);
  --shadow:  0 1px 4px rgba(0,0,0,.07);
  --feat-icon-bg: rgba(249,115,22,.08);
}

/* ─── RESET ─────────────────────────────────────────────────── */
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{-webkit-font-smoothing:antialiased;scroll-behavior:smooth}
body{font-family:var(--font);background:var(--bg);color:var(--text);transition:background .25s,color .25s}
a{text-decoration:none;color:inherit}

/* ─── NAV ───────────────────────────────────────────────────── */
nav{
  position:fixed;top:0;left:0;right:0;z-index:100;
  height:56px;display:flex;align-items:center;padding:0 var(--s32);gap:var(--s16);
  border-bottom:1px solid var(--border);background:var(--nav-bg);
  backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);transition:background .25s,border-color .25s;
}
.nav-logo{display:flex;align-items:center;gap:var(--s8);font-size:15px;font-weight:700;letter-spacing:-.02em;color:var(--text)}
.nav-mark{
  width:28px;height:28px;background:var(--or);border-radius:var(--r6);
  display:flex;align-items:center;justify-content:center;flex-shrink:0;
}
.nav-links{margin-left:auto;display:flex;align-items:center;gap:var(--s20)}
.nav-links a{font-size:13px;font-weight:500;color:var(--text2);transition:color .15s}
.nav-links a:hover{color:var(--text)}
.nav-cta{
  display:inline-flex;align-items:center;gap:6px;
  padding:7px 14px;background:var(--or);color:#fff!important;
  border-radius:var(--r6);font-size:13px;font-weight:600;transition:background .15s;
}
.nav-cta:hover{background:var(--or-dk)!important}

/* Theme toggle */
.theme-toggle{
  display:flex;align-items:center;justify-content:center;
  width:34px;height:34px;border-radius:var(--r8);border:1px solid var(--border);
  background:var(--card);cursor:pointer;color:var(--text2);transition:all .15s;
  flex-shrink:0;
}
.theme-toggle:hover{color:var(--text);border-color:var(--text3)}
.theme-toggle svg{width:16px;height:16px}
.icon-moon{display:none}
[data-theme="light"] .icon-sun{display:none}
[data-theme="light"] .icon-moon{display:block}

/* ─── HERO ──────────────────────────────────────────────────── */
.hero{
  min-height:100vh;display:flex;flex-direction:column;
  justify-content:center;align-items:center;text-align:center;
  padding:100px var(--s32) var(--s64);position:relative;overflow:hidden;
}
.hero::before{
  content:'';position:absolute;top:-120px;left:50%;transform:translateX(-50%);
  width:1000px;height:700px;
  background:radial-gradient(ellipse,var(--hero-glow) 0%,transparent 65%);
  pointer-events:none;transition:background .25s;
}
.eyebrow{
  display:inline-flex;align-items:center;gap:var(--s8);
  font-size:12px;font-weight:500;color:var(--text2);
  margin-bottom:var(--s24);letter-spacing:.03em;
}
.live-dot{width:5px;height:5px;border-radius:50%;background:currentColor;animation:blink 2s ease infinite}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
.h1{
  font-size:clamp(38px,6.5vw,76px);font-weight:900;
  line-height:1.02;letter-spacing:-.04em;color:var(--text);
  max-width:820px;margin-bottom:var(--s20);
}
.h1 em{
  font-style:normal;
  background:linear-gradient(130deg,var(--or) 0%,var(--amber) 100%);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;
}
.hero-sub{
  font-size:clamp(15px,1.8vw,18px);font-weight:400;line-height:1.65;
  color:var(--text2);max-width:540px;margin-bottom:var(--s32);
}
.hero-btns{display:flex;align-items:center;gap:var(--s12);flex-wrap:wrap;justify-content:center;margin-bottom:var(--s48)}
.btn-p{
  display:inline-flex;align-items:center;gap:var(--s8);
  padding:11px 22px;background:var(--or);color:#fff;border-radius:var(--r8);
  font-size:14px;font-weight:600;transition:background .15s,transform .1s;
}
.btn-p:hover{background:var(--or-dk);transform:translateY(-1px)}
.btn-g{
  display:inline-flex;align-items:center;gap:var(--s8);
  padding:11px 22px;color:var(--text2);border:1px solid var(--border);border-radius:var(--r8);
  font-size:14px;font-weight:500;transition:border-color .15s,color .15s,transform .1s;
  background:var(--card);
}
.btn-g:hover{border-color:var(--text3);color:var(--text);transform:translateY(-1px)}

/* ─── DEMO CARD ─────────────────────────────────────────────── */
.demo-card{
  width:100%;max-width:480px;
  background:var(--card);border:1px solid var(--border);
  border-radius:var(--r16);overflow:hidden;text-align:left;
  box-shadow:var(--shadow);
}
.demo-card-hdr{
  display:flex;align-items:center;justify-content:space-between;
  padding:var(--s12) var(--s20);border-bottom:1px solid var(--border);
}
.demo-card-title{font-size:11px;font-weight:600;color:var(--text3);text-transform:uppercase;letter-spacing:.08em}
.demo-live{display:flex;align-items:center;gap:5px;font-size:11px;font-weight:600;color:var(--green)}
.demo-body{padding:var(--s20)}
.score-row{display:flex;align-items:baseline;justify-content:space-between;margin-bottom:var(--s12)}
.score-big{font-size:56px;font-weight:800;letter-spacing:-.05em;line-height:1;color:var(--text);font-variant-numeric:tabular-nums;transition:color .5s}
.score-denom{font-size:13px;color:var(--text3);font-weight:500}
.bar-track{width:100%;height:5px;background:var(--bg3);border-radius:3px;overflow:hidden;margin-bottom:var(--s20)}
.bar-fill{height:100%;border-radius:3px;width:0%;transition:width .9s cubic-bezier(.4,0,.2,1),background .5s}
.demo-grid{display:grid;grid-template-columns:1fr 1fr;gap:var(--s8)}
.demo-cell{background:var(--bg3);border:1px solid var(--border);border-radius:var(--r8);padding:var(--s12)}
.demo-cell-label{font-size:10px;font-weight:600;color:var(--text3);text-transform:uppercase;letter-spacing:.07em;margin-bottom:4px}
.demo-cell-val{font-size:13px;font-weight:600;color:var(--text);transition:color .4s}

/* ─── STATS STRIP ───────────────────────────────────────────── */
.stats-strip{
  background:var(--bg2);border-top:1px solid var(--border);border-bottom:1px solid var(--border);
  padding:var(--s32) var(--s32);transition:background .25s;
}
.stats-inner{max-width:1100px;margin:0 auto;display:grid;grid-template-columns:repeat(4,1fr);gap:var(--s16)}
@media(max-width:700px){.stats-inner{grid-template-columns:1fr 1fr}}
.stat-cell{text-align:center;padding:var(--s16) var(--s8)}
.stat-num{font-size:clamp(28px,3vw,40px);font-weight:900;letter-spacing:-.04em;color:var(--text);line-height:1}
.stat-num span{color:var(--or)}
.stat-label{font-size:12px;font-weight:500;color:var(--text2);margin-top:6px}

/* ─── SECTION COMMON ────────────────────────────────────────── */
section{padding:var(--s96) var(--s32)}
.container{max-width:1100px;margin:0 auto}
.sec-eyebrow{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:var(--or);margin-bottom:var(--s16)}
.sec-title{font-size:clamp(26px,3.5vw,42px);font-weight:800;letter-spacing:-.03em;line-height:1.1;margin-bottom:var(--s16);color:var(--text)}
.sec-sub{font-size:16px;line-height:1.7;color:var(--text2);max-width:560px;margin-bottom:var(--s48)}

/* ─── INSTALL STRIP ─────────────────────────────────────────── */
.install-sec{background:var(--bg);padding:var(--s64) var(--s32)}
.install-grid{display:grid;grid-template-columns:1fr 1fr;gap:var(--s16);margin-top:var(--s48)}
@media(max-width:720px){.install-grid{grid-template-columns:1fr}}
.install-card{
  background:var(--bg2);border:1px solid var(--border);border-radius:var(--r12);overflow:hidden;
  box-shadow:var(--shadow);
}
.install-hdr{
  display:flex;align-items:center;justify-content:space-between;
  padding:var(--s12) var(--s16);border-bottom:1px solid var(--border);
}
.install-type{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--text3)}
.install-body{padding:var(--s20) var(--s24);font-family:var(--font-mono);font-size:14px;color:var(--text);background:var(--bg3);line-height:1.8;overflow-x:auto;white-space:pre}
.install-note{padding:var(--s12) var(--s16);font-size:12px;color:var(--text2);line-height:1.6;border-top:1px solid var(--border)}

/* ─── COPY BUTTON ───────────────────────────────────────────── */
.copy-btn{
  display:inline-flex;align-items:center;gap:5px;
  font-size:11px;font-weight:600;padding:4px 10px;border-radius:var(--r6);
  border:1px solid var(--border);background:var(--card);color:var(--text2);
  cursor:pointer;transition:all .15s;font-family:var(--font);
  white-space:nowrap;
}
.copy-btn:hover{color:var(--text);border-color:var(--text3)}
.copy-btn.copied{color:var(--green);border-color:rgba(34,197,94,.3);background:rgba(34,197,94,.05)}
.copy-btn svg{width:11px;height:11px;flex-shrink:0}

/* ─── FEATURES ──────────────────────────────────────────────── */
.feat-sec{background:var(--bg2);transition:background .25s}
.feat-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:var(--s16)}
@media(max-width:900px){.feat-grid{grid-template-columns:1fr 1fr}}
@media(max-width:600px){.feat-grid{grid-template-columns:1fr}}
.feat-card{
  background:var(--bg);border:1px solid var(--border);border-radius:var(--r12);
  padding:var(--s24);transition:border-color .2s,box-shadow .2s,background .25s;
  box-shadow:var(--shadow);
}
.feat-card:hover{border-color:rgba(249,115,22,.3);box-shadow:0 0 0 1px rgba(249,115,22,.1)}
.feat-icon{
  width:42px;height:42px;border-radius:var(--r8);background:var(--feat-icon-bg);
  display:flex;align-items:center;justify-content:center;margin-bottom:var(--s16);color:var(--or);
}
.feat-icon svg{width:20px;height:20px}
.feat-title{font-size:15px;font-weight:700;letter-spacing:-.02em;color:var(--text);margin-bottom:var(--s8)}
.feat-body{font-size:13px;line-height:1.75;color:var(--text2)}
.feat-tag{
  display:inline-flex;margin-top:var(--s16);
  font-size:11px;font-weight:600;color:var(--text3);font-family:var(--font-mono);
  background:var(--bg2);padding:3px 9px;border-radius:99px;border:1px solid var(--border);
}

/* ─── PIPELINE ──────────────────────────────────────────────── */
.pipe-sec{background:var(--bg);transition:background .25s}
.pipe-steps{display:flex;flex-direction:column;gap:var(--s8);margin-top:var(--s48)}
.pipe-step{
  display:grid;grid-template-columns:56px 1fr auto;align-items:center;gap:var(--s16);
  background:var(--pip-bg);border:1px solid var(--border);border-radius:var(--r12);
  padding:var(--s16) var(--s20);transition:border-color .15s,box-shadow .15s,background .25s;
  box-shadow:var(--shadow);
}
.pipe-step:hover{border-color:rgba(249,115,22,.25);box-shadow:0 2px 12px rgba(249,115,22,.05)}
.pipe-num{
  width:44px;height:44px;border-radius:var(--r8);background:var(--pip-num);
  display:flex;align-items:center;justify-content:center;
  font-size:12px;font-weight:700;color:var(--pip-num-c);font-family:var(--font-mono);flex-shrink:0;
}
.pipe-content{}
.pipe-title{font-size:14px;font-weight:700;letter-spacing:-.01em;color:var(--text);margin-bottom:3px}
.pipe-desc{font-size:12px;color:var(--text2);line-height:1.5}
.pipe-badge{
  font-size:10px;font-weight:700;padding:3px 8px;border-radius:4px;
  text-transform:uppercase;letter-spacing:.07em;white-space:nowrap;flex-shrink:0;
}
.badge-sec{background:rgba(239,68,68,.1);color:#F87171}
.badge-fast{background:rgba(34,197,94,.1);color:#4ADE80}
.badge-math{background:rgba(96,165,250,.1);color:#93C5FD}
.badge-async{background:rgba(161,161,170,.08);color:#A1A1AA}

/* ─── LIVE FEED ─────────────────────────────────────────────── */
.feed-sec{background:var(--bg2);padding:var(--s64) var(--s32);transition:background .25s}
.feed-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:var(--s24)}
.feed-title{font-size:16px;font-weight:700;letter-spacing:-.02em;color:var(--text)}
.feed-sub{font-size:12px;color:var(--text3);margin-top:2px}
.feed-live{display:flex;align-items:center;gap:6px;font-size:11px;font-weight:600;color:var(--green)}
.feed-table{width:100%;border-collapse:collapse;font-size:13px}
.feed-table th{
  text-align:left;font-size:10px;font-weight:600;text-transform:uppercase;
  letter-spacing:.08em;color:var(--text3);padding:0 var(--s16) var(--s12);
  border-bottom:1px solid var(--border);
}
.feed-table td{
  padding:var(--s12) var(--s16);border-bottom:1px solid var(--border2);
  font-variant-numeric:tabular-nums;vertical-align:middle;
}
.feed-table tr:last-child td{border-bottom:none}
.feed-table tr{transition:background .15s}
.feed-table tr:hover td{background:var(--card)}
.feed-new td{animation:rowIn .4s ease}
@keyframes rowIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
.dec-pill{
  display:inline-flex;align-items:center;gap:4px;
  font-size:11px;font-weight:700;padding:2px 8px;border-radius:4px;white-space:nowrap;
}
.score-cell{font-weight:700;font-family:var(--font-mono);font-size:12px}
.path-cell{font-family:var(--font-mono);font-size:12px;color:var(--text2)}
.ts-cell{font-size:11px;color:var(--text3)}
.sid-cell{font-family:var(--font-mono);font-size:11px;color:var(--text3)}
.empty-feed{text-align:center;padding:var(--s48) var(--s32);color:var(--text3);font-size:13px}

/* ─── HOW IT WORKS ──────────────────────────────────────────── */
.how-sec{background:var(--how-bg);transition:background .25s}
.steps{display:grid;grid-template-columns:repeat(3,1fr);gap:var(--s20);margin-top:var(--s48)}
@media(max-width:720px){.steps{grid-template-columns:1fr}}
.step{padding:var(--s32);background:var(--step-bg);border:1px solid var(--step-bd);border-radius:var(--r12);box-shadow:var(--shadow)}
.step-num{font-size:11px;font-weight:700;letter-spacing:.1em;color:var(--or);margin-bottom:var(--s16)}
.step-title{font-size:17px;font-weight:700;letter-spacing:-.02em;color:var(--text);margin-bottom:var(--s12)}
.step-body{font-size:13px;line-height:1.75;color:var(--text2)}
.step-tag{
  display:inline-flex;align-items:center;margin-top:var(--s16);
  font-size:11px;font-weight:600;color:var(--text3);
  background:var(--bg3);padding:3px 9px;border-radius:99px;font-family:var(--font-mono);
  border:1px solid var(--border);
}

/* ─── CODE / INTEGRATION ────────────────────────────────────── */
.code-sec{background:var(--bg)}
.code-grid{display:grid;grid-template-columns:1fr 1fr;gap:var(--s16);margin-top:var(--s48)}
@media(max-width:720px){.code-grid{grid-template-columns:1fr}}
/* Code cards always dark regardless of theme */
.code-card{background:#18181B;border:1px solid rgba(255,255,255,.08);border-radius:var(--r12);overflow:hidden}
.code-hdr{display:flex;align-items:center;gap:var(--s8);padding:var(--s12) var(--s16);border-bottom:1px solid rgba(255,255,255,.08)}
.dots{display:flex;gap:5px}
.dot{width:10px;height:10px;border-radius:50%}
.code-lbl{font-size:12px;font-weight:500;color:#71717A;font-family:var(--font-mono);margin-left:4px;flex:1}
.code-body{padding:var(--s24);font-family:var(--font-mono);font-size:13px;line-height:1.9;overflow-x:auto;color:#D4D4D8}
.code-body .k{color:#C792EA}.code-body .f{color:#82AAFF}.code-body .s{color:#C3E88D}
.code-body .v{color:#F78C6C}.code-body .p{color:#D4D4D8}.code-body .c{color:#52525B}
/* Copy btn in dark code card */
.code-copy-btn{
  display:inline-flex;align-items:center;gap:5px;
  font-size:11px;font-weight:600;padding:4px 10px;border-radius:var(--r6);
  border:1px solid rgba(255,255,255,.1);background:rgba(255,255,255,.04);color:#71717A;
  cursor:pointer;transition:all .15s;font-family:var(--font);white-space:nowrap;
}
.code-copy-btn:hover{color:#D4D4D8;border-color:rgba(255,255,255,.2)}
.code-copy-btn.copied{color:#4ADE80;border-color:rgba(34,197,94,.3)}
.code-copy-btn svg{width:11px;height:11px;flex-shrink:0}
.copy-source{position:absolute;opacity:0;pointer-events:none;width:0;height:0;overflow:hidden}

/* ─── DASHBOARD PREVIEW ─────────────────────────────────────── */
.dash-sec{background:var(--bg2);transition:background .25s}
.browser-frame{
  border-radius:var(--r12);overflow:hidden;
  border:1px solid var(--border);box-shadow:0 24px 80px rgba(0,0,0,.25);
  margin-top:var(--s48);max-width:960px;margin-left:auto;margin-right:auto;
}
.browser-chrome{
  background:#1e1e1e;padding:10px 14px;
  display:flex;align-items:center;gap:10px;border-bottom:1px solid rgba(255,255,255,.08);
}
.b-dots{display:flex;gap:5px}
.b-dot{width:10px;height:10px;border-radius:50%}
.b-urlbar{
  flex:1;margin:0 12px;height:22px;border-radius:4px;
  background:rgba(255,255,255,.07);display:flex;align-items:center;padding:0 10px;
  font-size:11px;color:#71717a;font-family:var(--font-mono);
}
.dash-inner{background:#09090b;padding:0}
.dash-topbar{
  display:flex;align-items:center;justify-content:space-between;
  padding:12px 20px;border-bottom:1px solid rgba(255,255,255,.06);
}
.dash-site-key{font-size:11px;font-weight:700;color:#71717a;font-family:var(--font-mono);letter-spacing:.04em}
.dash-tabs-row{display:flex;gap:2px;padding:12px 20px 0;border-bottom:1px solid rgba(255,255,255,.06)}
.dash-tab{
  font-size:12px;font-weight:600;padding:8px 16px;border-radius:6px 6px 0 0;
  color:#71717a;border:1px solid transparent;border-bottom:none;cursor:default;
}
.dash-tab.active{background:#18181b;color:#fff;border-color:rgba(255,255,255,.08)}
.dash-body{background:#09090b;padding:20px}
.dash-stats-row{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:20px}
.dash-stat-card{background:#18181b;border:1px solid rgba(255,255,255,.07);border-radius:8px;padding:14px}
.dash-stat-label{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.07em;color:#52525b;margin-bottom:6px}
.dash-stat-val{font-size:22px;font-weight:800;letter-spacing:-.03em;color:#fff;line-height:1}
.dash-stat-sub{font-size:10px;color:#3f3f46;margin-top:4px}
.dash-charts-row{display:grid;grid-template-columns:2fr 1fr;gap:10px;margin-bottom:10px}
.dash-chart-card{background:#18181b;border:1px solid rgba(255,255,255,.07);border-radius:8px;padding:14px}
.dash-chart-title{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.07em;color:#52525b;margin-bottom:12px}
.dash-chart-area{height:80px;position:relative;overflow:hidden}
.dash-gauge-wrap{display:flex;align-items:center;justify-content:center;height:80px}
.redis-badge{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 10px;border-radius:4px;
  background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.2);
  font-size:10px;font-weight:700;color:#f87171;font-family:var(--font-mono);
}

/* ─── FOOTER ────────────────────────────────────────────────── */
footer{background:var(--bg2);border-top:1px solid var(--border);padding:var(--s32);transition:background .25s,border-color .25s}
.foot-inner{max-width:1100px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:var(--s16)}
.foot-logo{display:flex;align-items:center;gap:var(--s8);font-size:14px;font-weight:700;color:var(--text2)}
.foot-links{display:flex;gap:var(--s24)}
.foot-links a{font-size:13px;color:var(--text3);transition:color .15s}
.foot-links a:hover{color:var(--text2)}
.foot-copy{font-size:12px;color:var(--text3)}
</style>
</head>
<body>

<!-- NAV -->
<nav>
  <div class="nav-logo">
    <div class="nav-mark">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="white"><path d="M12 2 3 6.5V11c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V6.5L12 2z"/></svg>
    </div>
    TrustGate
  </div>
  <div class="nav-links">
    <a href="#features">Features</a>
    <a href="#pipeline">Pipeline</a>
    <a href="#install">Install</a>
    <a href="#how">How it works</a>
    <a href="https://github.com/visitmynet/trustgate" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:5px">
      <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.477 2 2 6.477 2 12c0 4.418 2.865 8.166 6.839 9.489.5.092.682-.217.682-.482 0-.237-.009-.868-.013-1.703-2.782.604-3.369-1.342-3.369-1.342-.454-1.155-1.11-1.462-1.11-1.462-.908-.62.069-.608.069-.608 1.003.07 1.531 1.03 1.531 1.03.892 1.529 2.341 1.087 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.11-4.555-4.943 0-1.091.39-1.984 1.029-2.683-.103-.253-.446-1.27.098-2.647 0 0 .84-.269 2.75 1.025A9.578 9.578 0 0 1 12 6.836a9.59 9.59 0 0 1 2.504.337c1.909-1.294 2.747-1.025 2.747-1.025.546 1.377.203 2.394.1 2.647.64.699 1.028 1.592 1.028 2.683 0 3.842-2.339 4.687-4.566 4.935.359.309.678.919.678 1.852 0 1.336-.012 2.415-.012 2.741 0 .267.18.578.688.48C19.138 20.163 22 16.418 22 12c0-5.523-4.477-10-10-10z"/></svg>
      GitHub
    </a>
    <button class="theme-toggle" id="theme-toggle" title="Toggle theme" aria-label="Toggle theme">
      <svg class="icon-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>
      <svg class="icon-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
    </button>
    <a href="http://localhost:3001" class="nav-cta">
      Live Demo
      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="m9 18 6-6-6-6"/></svg>
    </a>
  </div>
</nav>

<!-- HERO -->
<section class="hero">
  <div class="eyebrow">
    Open source &middot; MIT &middot; Self-hosted &middot; Zero egress
  </div>
  <h1 class="h1">
    The trust layer<br>for the <em>AI-native web.</em>
  </h1>
  <p class="hero-sub">
    Distinguish legitimate AI agents from malicious bots using cryptographic identity and behavioral biometrics. One npm install. No CAPTCHAs. No third-party calls.
  </p>
  <div class="hero-btns">
    <a href="#install" class="btn-p">
      Get started
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="m9 18 6-6-6-6"/></svg>
    </a>
    <a href="#dashboard" class="btn-g">
      See the dashboard
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="m9 18 6-6-6-6"/></svg>
    </a>
  </div>

  <!-- Live trust card -->
  <div class="demo-card">
    <div class="demo-card-hdr">
      <span class="demo-card-title">Your Session — Real Pipeline Output</span>
      <div class="demo-live"><span class="live-dot"></span> Live</div>
    </div>
    <div class="demo-body">
      <div class="score-row">
        <span class="score-big" id="score-num">—</span>
        <span class="score-denom">/ 1.000 trust score</span>
      </div>
      <div class="bar-track"><div class="bar-fill" id="score-bar"></div></div>
      <div class="demo-grid">
        <div class="demo-cell">
          <div class="demo-cell-label">Decision</div>
          <div class="demo-cell-val" id="dec-val">Connecting…</div>
        </div>
        <div class="demo-cell">
          <div class="demo-cell-label">Pipeline calls</div>
          <div class="demo-cell-val" id="req-count">0</div>
        </div>
        <div class="demo-cell">
          <div class="demo-cell-label">SDK signals</div>
          <div class="demo-cell-val" id="sig-status">Initializing</div>
        </div>
        <div class="demo-cell">
          <div class="demo-cell-label">Score trend</div>
          <div class="demo-cell-val" id="trend-val">—</div>
        </div>
      </div>
    </div>
  </div>
</section>

<!-- STATS STRIP -->
<div class="stats-strip">
  <div class="stats-inner">
    <div class="stat-cell">
      <div class="stat-num"><span>9</span></div>
      <div class="stat-label">Behavioral signals</div>
    </div>
    <div class="stat-cell">
      <div class="stat-num"><span>11</span></div>
      <div class="stat-label">Pipeline layers</div>
    </div>
    <div class="stat-cell">
      <div class="stat-num">&lt;<span>3</span>ms</div>
      <div class="stat-label">Median latency</div>
    </div>
    <div class="stat-cell">
      <div class="stat-num"><span>0</span></div>
      <div class="stat-label">External API calls</div>
    </div>
  </div>
</div>

<!-- INSTALL -->
<section class="install-sec" id="install">
  <div class="container">
    <div class="sec-eyebrow">Install</div>
    <h2 class="sec-title">Two lines. Done.</h2>
    <p class="sec-sub">Add the server middleware and the client script tag. The entire pipeline — crypto, behavioral scoring, rate limiting — configures itself automatically.</p>
    <div class="install-grid">
      <div class="install-card">
        <div class="install-hdr">
          <span class="install-type">Server</span>
          <button class="copy-btn" data-copy="npm install @trustgate/server @trustgate/core">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            Copy
          </button>
        </div>
        <div class="install-body">npm install @trustgate/server @trustgate/core</div>
        <div class="install-note">Node 18+ &middot; Redis required &middot; Express, Fastify, or Next.js</div>
      </div>
      <div class="install-card">
        <div class="install-hdr">
          <span class="install-type">Client</span>
          <button class="copy-btn" data-copy='&lt;script src="/tg.min.js" data-site-key="YOUR_KEY"&gt;&lt;/script&gt;'>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            Copy
          </button>
        </div>
        <div class="install-body">&lt;script src="/tg.min.js"
  data-site-key="YOUR_KEY"&gt;
&lt;/script&gt;</div>
        <div class="install-note">9.6 KB &middot; Zero dependencies &middot; Drop before &lt;/body&gt;</div>
      </div>
    </div>
  </div>
</section>

<!-- FEATURES -->
<section class="feat-sec" id="features">
  <div class="container">
    <div class="sec-eyebrow">Features</div>
    <h2 class="sec-title">Everything bots can't fake.</h2>
    <p class="sec-sub">Six interlocking layers that raise the cost of abuse to the point of economic impossibility — proved formally in the accompanying research paper.</p>
    <div class="feat-grid">

      <div class="feat-card">
        <div class="feat-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 2 3 6.5V11c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V6.5L12 2z"/></svg>
        </div>
        <div class="feat-title">Cryptographic Identity</div>
        <p class="feat-body">Every browser session generates an Ed25519 keypair stored in IndexedDB. Every fetch request carries a timestamp, nonce, and signature — impossible to spoof without the private key.</p>
        <span class="feat-tag">Ed25519 · WebCrypto</span>
      </div>

      <div class="feat-card">
        <div class="feat-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
        </div>
        <div class="feat-title">Behavioral Biometrics</div>
        <p class="feat-body">Nine passive signals — scroll entropy, mouse jerk, acceleration variance, keystroke cadence, request timing, endpoint diversity, session age, PoW history, TLS consistency — form a weighted trust score.</p>
        <span class="feat-tag">9 signals · logistic model</span>
      </div>

      <div class="feat-card">
        <div class="feat-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>
        </div>
        <div class="feat-title">Adaptive Proof-of-Work</div>
        <p class="feat-body">SHA-256 PoW challenges with difficulty <code style="font-family:var(--font-mono);font-size:12px">D = 10 + ⌊12(1-T)⌋</code> bits. Solved in a Web Worker — invisible to honest users, expensive for bots running at scale. Scales perfectly with distrust.</p>
        <span class="feat-tag">SHA-256 · Web Worker</span>
      </div>

      <div class="feat-card">
        <div class="feat-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="4"/><line x1="4.93" y1="4.93" x2="9.17" y2="9.17"/><line x1="14.83" y1="14.83" x2="19.07" y2="19.07"/><line x1="14.83" y1="9.17" x2="19.07" y2="4.93"/><line x1="4.93" y1="19.07" x2="9.17" y2="14.83"/></svg>
        </div>
        <div class="feat-title">LSH Cluster Detection</div>
        <p class="feat-body">Locally-sensitive hashing across 4 bands — TLS+UA, display, locale, GPU — groups similar fingerprints into clusters. Shared clusters incur a penalty up to C=3.0 on the trust score, defeating IP rotation at scale.</p>
        <span class="feat-tag">4-band LSH · Redis</span>
      </div>

      <div class="feat-card">
        <div class="feat-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M18 8h1a4 4 0 0 1 0 8h-1"/><path d="M2 8h16v9a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V8z"/><line x1="6" y1="1" x2="6" y2="4"/><line x1="10" y1="1" x2="10" y2="4"/><line x1="14" y1="1" x2="14" y2="4"/></svg>
        </div>
        <div class="feat-title">Cross-Site Federation</div>
        <p class="feat-body">Ed25519-signed trust vouchers let high-trust sessions carry their reputation across partner sites. Verified against partner public keys. 24-hour TTL. Zero central authority required.</p>
        <span class="feat-tag">Ed25519 vouchers · 24h TTL</span>
      </div>

      <div class="feat-card">
        <div class="feat-icon">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>
        </div>
        <div class="feat-title">100% Self-Hosted</div>
        <p class="feat-body">Redis + Node.js only. No external API calls in the critical path. No vendor lock-in. Your users' behavioral data never leaves your servers. GDPR-friendly by architecture.</p>
        <span class="feat-tag">Redis · Node 18+ · MIT</span>
      </div>

    </div>
  </div>
</section>

<!-- PIPELINE -->
<section class="pipe-sec" id="pipeline">
  <div class="container">
    <div class="sec-eyebrow">Pipeline</div>
    <h2 class="sec-title">11 layers. &lt;3 ms.</h2>
    <p class="sec-sub">Every request passes through a deterministic pipeline. Two Redis round-trips on the critical path — everything else runs in memory.</p>
    <div class="pipe-steps">

      <div class="pipe-step">
        <div class="pipe-num">00</div>
        <div class="pipe-content">
          <div class="pipe-title">Verified Bot Allow</div>
          <div class="pipe-desc">Googlebot, Bingbot, GPTBot and other known crawlers pass immediately via reverse-DNS verification — no friction for legitimate indexers.</div>
        </div>
        <span class="pipe-badge badge-sec">Security</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">01</div>
        <div class="pipe-content">
          <div class="pipe-title">Ed25519 Signature</div>
          <div class="pipe-desc">Verify the request signature against the client's public key. Message: siteKey + publicKey + path + nonce + timestampMs. Rejects all unsigned or tampered requests.</div>
        </div>
        <span class="pipe-badge badge-sec">Security</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">02</div>
        <div class="pipe-content">
          <div class="pipe-title">Timestamp Window</div>
          <div class="pipe-desc">Reject requests outside a ±30-second clock-drift window. Prevents replay of valid signed requests captured from the network.</div>
        </div>
        <span class="pipe-badge badge-sec">Security</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">03</div>
        <div class="pipe-content">
          <div class="pipe-title">Nonce Replay Detection</div>
          <div class="pipe-desc">Atomic Redis SET NX with a 30-second TTL ensures each nonce is consumed exactly once. Requests reusing a nonce are rejected with 403.</div>
        </div>
        <span class="pipe-badge badge-sec">Security</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">04</div>
        <div class="pipe-content">
          <div class="pipe-title">Session Hydration</div>
          <div class="pipe-desc">Load session state from an in-process LRU cache (2000 entries, 5s TTL) — serves ~80% of reads with zero Redis latency. Cache miss falls through to Redis.</div>
        </div>
        <span class="pipe-badge badge-fast">Fast</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">05</div>
        <div class="pipe-content">
          <div class="pipe-title">Cold-Start Scoring</div>
          <div class="pipe-desc">Brand-new sessions start with trust₀ = 0.40 — low enough to require behavioral signals before full access, high enough not to block legitimate first-time users.</div>
        </div>
        <span class="pipe-badge badge-math">Math</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">06</div>
        <div class="pipe-content">
          <div class="pipe-title">LSH Fingerprint &amp; Cluster</div>
          <div class="pipe-desc">FNV-1a hash across 4 bands (TLS+UA, display, locale, GPU) maps the request to a cluster. Cluster size and age determine the penalty C_cluster ∈ [0, 3.0].</div>
        </div>
        <span class="pipe-badge badge-math">Math</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">07</div>
        <div class="pipe-content">
          <div class="pipe-title">Trust Score</div>
          <div class="pipe-desc">T = σ(6 · Σ wᵢ(fᵢ − 0.5) − C_cluster). Logistic function maps a weighted sum of mean-centred behavioral features to T ∈ [0, 1]. Neutral session → T ≈ 0.5.</div>
        </div>
        <span class="pipe-badge badge-math">Math</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">08</div>
        <div class="pipe-content">
          <div class="pipe-title">Token Bucket <span class="redis-badge">Redis Lua</span></div>
          <div class="pipe-desc">Atomic Lua script in Redis: refill rate = trust-weighted smoothstep. High-trust sessions refill faster. Consume tokens atomically — races impossible across any number of server instances.</div>
        </div>
        <span class="pipe-badge badge-fast">Fast</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">09</div>
        <div class="pipe-content">
          <div class="pipe-title">Decision</div>
          <div class="pipe-desc">T &lt; 0.20 → DENY · no tokens → RATE_LIMITED · T &lt; 0.45 → REQUIRE_POW · T &lt; 0.65 → ALLOW_PARTIAL · T ≥ 0.80 → ALLOW_FULL. Thresholds are configurable.</div>
        </div>
        <span class="pipe-badge badge-sec">Security</span>
      </div>

      <div class="pipe-step">
        <div class="pipe-num">10</div>
        <div class="pipe-content">
          <div class="pipe-title">Persist &amp; Reputation</div>
          <div class="pipe-desc">Session state, reputation EMA (R_t = 0.85·R_{t-1} + 0.15·compliance), and decision metrics written back to Redis fire-and-forget — never on the critical path.</div>
        </div>
        <span class="pipe-badge badge-async">Async</span>
      </div>

    </div>
  </div>
</section>

<!-- DASHBOARD PREVIEW -->
<section class="dash-sec" id="dashboard">
  <div class="container">
    <div class="sec-eyebrow">Embedded Dashboard</div>
    <h2 class="sec-title">Your dashboard. Your server.</h2>
    <p class="sec-sub" style="color:var(--text2)">The moment you add the middleware, a full analytics dashboard is served at <code style="font-family:var(--font-mono);font-size:13px;color:var(--or)">/trustgate</code> on your own app — no separate service, no data leaves your infrastructure.</p>

    <div class="browser-frame">
      <div class="browser-chrome">
        <div class="b-dots">
          <span class="b-dot" style="background:#FF5F57"></span>
          <span class="b-dot" style="background:#FEBC2E"></span>
          <span class="b-dot" style="background:#28C840"></span>
        </div>
        <div class="b-urlbar">yourapp.com/trustgate</div>
      </div>
      <div class="dash-inner">
        <div class="dash-topbar">
          <div style="display:flex;align-items:center;gap:8px">
            <div style="width:22px;height:22px;background:#f97316;border-radius:5px;display:flex;align-items:center;justify-content:center">
              <svg width="11" height="11" viewBox="0 0 24 24" fill="white"><path d="M12 2 3 6.5V11c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V6.5L12 2z"/></svg>
            </div>
            <span style="font-size:13px;font-weight:700;color:#fff">TrustGate</span>
            <span style="font-size:11px;color:#52525b;font-family:var(--font-mono)">tg_prod_site_key</span>
          </div>
          <div style="display:flex;align-items:center;gap:8px">
            <div style="display:flex;gap:4px">
              <span style="font-size:11px;font-weight:600;padding:3px 9px;border-radius:99px;background:rgba(249,115,22,.1);color:#f97316;border:1px solid rgba(249,115,22,.2)">1h</span>
              <span style="font-size:11px;font-weight:600;padding:3px 9px;border-radius:99px;color:#52525b">6h</span>
              <span style="font-size:11px;font-weight:600;padding:3px 9px;border-radius:99px;color:#52525b">24h</span>
            </div>
            <div style="display:flex;align-items:center;gap:5px;font-size:10px;font-weight:600;color:#22c55e">
              <span style="width:5px;height:5px;border-radius:50%;background:#22c55e;animation:blink 2s infinite"></span> Live
            </div>
          </div>
        </div>
        <div class="dash-tabs-row">
          <div class="dash-tab active">Overview</div>
          <div class="dash-tab">Traffic</div>
          <div class="dash-tab">Configuration</div>
        </div>
        <div class="dash-body">
          <div class="dash-stats-row">
            <div class="dash-stat-card">
              <div class="dash-stat-label">Total Requests</div>
              <div class="dash-stat-val">14,293</div>
              <div class="dash-stat-sub">+8.3% from last hour</div>
            </div>
            <div class="dash-stat-card">
              <div class="dash-stat-label">Avg Trust Score</div>
              <div class="dash-stat-val" style="color:#22c55e">0.724</div>
              <div class="dash-stat-sub">↑ 0.031 trend</div>
            </div>
            <div class="dash-stat-card">
              <div class="dash-stat-label">Allow Rate</div>
              <div class="dash-stat-val">98.2%</div>
              <div class="dash-stat-sub">Allow Full + Partial</div>
            </div>
            <div class="dash-stat-card">
              <div class="dash-stat-label">PoW Issued</div>
              <div class="dash-stat-val" style="color:#eab308">127</div>
              <div class="dash-stat-sub">avg 14.2 bits diff</div>
            </div>
          </div>

          <div class="dash-charts-row">
            <div class="dash-chart-card">
              <div class="dash-chart-title">Request Volume &amp; Trust Score</div>
              <div class="dash-chart-area">
                <svg width="100%" height="80" viewBox="0 0 600 80" preserveAspectRatio="none">
                  <!-- Stacked area: ALLOW_FULL -->
                  <path d="M0,30 C30,28 60,25 100,22 C140,19 180,20 220,18 C260,16 300,14 340,12 C380,10 420,11 460,9 C500,7 540,8 600,6 L600,80 L0,80 Z" fill="rgba(34,197,94,.18)"/>
                  <!-- ALLOW_PARTIAL -->
                  <path d="M0,40 C30,38 60,36 100,34 C140,32 180,33 220,31 C260,29 300,28 340,26 C380,24 420,25 460,22 C500,20 540,21 600,18 L600,80 L0,80 Z" fill="rgba(34,197,94,.08)"/>
                  <!-- REQUIRE_POW -->
                  <path d="M0,52 C30,51 60,50 100,49 C140,48 180,48 220,47 C260,46 300,46 340,45 C380,44 420,44 460,43 C500,42 540,43 600,42 L600,80 L0,80 Z" fill="rgba(234,179,8,.08)"/>
                  <!-- Trust score line -->
                  <polyline points="0,48 50,44 100,40 150,36 200,38 250,34 300,30 350,28 400,26 450,28 500,24 550,22 600,20" fill="none" stroke="#f97316" stroke-width="1.5" stroke-dasharray="none" opacity="0.9"/>
                  <!-- Dots on line -->
                  <circle cx="300" cy="30" r="3" fill="#f97316"/>
                  <circle cx="600" cy="20" r="3" fill="#f97316"/>
                </svg>
              </div>
            </div>
            <div class="dash-chart-card">
              <div class="dash-chart-title">Trust Gauge</div>
              <div class="dash-gauge-wrap">
                <svg width="120" height="70" viewBox="0 0 120 70">
                  <!-- Background arc -->
                  <path d="M10,60 A50,50,0,0,1,110,60" fill="none" stroke="rgba(255,255,255,.06)" stroke-width="8" stroke-linecap="round"/>
                  <!-- Green zone -->
                  <path d="M10,60 A50,50,0,0,1,110,60" fill="none" stroke="rgba(34,197,94,.15)" stroke-width="8" stroke-linecap="round" stroke-dasharray="157" stroke-dashoffset="0"/>
                  <!-- Score fill (0.724 = ~72% of arc = ~113 of 157) -->
                  <path d="M10,60 A50,50,0,0,1,110,60" fill="none" stroke="#22c55e" stroke-width="8" stroke-linecap="round" stroke-dasharray="157" stroke-dashoffset="44" opacity=".9"/>
                  <text x="60" y="56" text-anchor="middle" font-size="18" font-weight="800" fill="#fff" font-family="Inter,sans-serif">0.724</text>
                  <text x="60" y="68" text-anchor="middle" font-size="8" fill="#52525b" font-family="Inter,sans-serif" font-weight="600">AVG TRUST</text>
                </svg>
              </div>
            </div>
          </div>

          <!-- Decision breakdown mini bars -->
          <div style="background:#18181b;border:1px solid rgba(255,255,255,.07);border-radius:8px;padding:14px">
            <div style="font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.07em;color:#52525b;margin-bottom:12px">Decision Breakdown</div>
            <div style="display:flex;flex-direction:column;gap:8px">
              <div style="display:flex;align-items:center;gap:10px">
                <span style="font-size:11px;font-weight:600;color:#22c55e;width:90px">Allow Full</span>
                <div style="flex:1;height:5px;background:rgba(255,255,255,.06);border-radius:3px;overflow:hidden"><div style="width:72%;height:100%;background:#22c55e;border-radius:3px"></div></div>
                <span style="font-size:11px;color:#52525b;width:32px;text-align:right">72%</span>
              </div>
              <div style="display:flex;align-items:center;gap:10px">
                <span style="font-size:11px;font-weight:600;color:#86efac;width:90px">Allow Partial</span>
                <div style="flex:1;height:5px;background:rgba(255,255,255,.06);border-radius:3px;overflow:hidden"><div style="width:26%;height:100%;background:#86efac;border-radius:3px"></div></div>
                <span style="font-size:11px;color:#52525b;width:32px;text-align:right">26%</span>
              </div>
              <div style="display:flex;align-items:center;gap:10px">
                <span style="font-size:11px;font-weight:600;color:#eab308;width:90px">Require PoW</span>
                <div style="flex:1;height:5px;background:rgba(255,255,255,.06);border-radius:3px;overflow:hidden"><div style="width:1.5%;height:100%;background:#eab308;border-radius:3px"></div></div>
                <span style="font-size:11px;color:#52525b;width:32px;text-align:right">1.5%</span>
              </div>
              <div style="display:flex;align-items:center;gap:10px">
                <span style="font-size:11px;font-weight:600;color:#ef4444;width:90px">Deny</span>
                <div style="flex:1;height:5px;background:rgba(255,255,255,.06);border-radius:3px;overflow:hidden"><div style="width:0.5%;height:100%;background:#ef4444;border-radius:3px"></div></div>
                <span style="font-size:11px;color:#52525b;width:32px;text-align:right">0.5%</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <div style="text-align:center;margin-top:var(--s32)">
      <a href="http://localhost:3001/trustgate" class="btn-p" style="display:inline-flex">
        See it live on the showcase site
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="m9 18 6-6-6-6"/></svg>
      </a>
    </div>
  </div>
</section>

<!-- LIVE PIPELINE FEED -->
<section class="feed-sec" id="feed">
  <div class="container">
    <div class="feed-header">
      <div>
        <div class="feed-title">Live Request Feed</div>
        <div class="feed-sub">Every request processed by the TrustGate pipeline — scored in real time</div>
      </div>
      <div class="feed-live"><span class="live-dot"></span> Streaming</div>
    </div>
    <div id="feed-wrap">
      <div class="empty-feed" id="feed-empty">
        Waiting for requests… Browse the site to generate pipeline traffic.
      </div>
      <table class="feed-table" id="feed-table" style="display:none">
        <thead>
          <tr>
            <th>Time</th><th>Path</th><th>Trust Score</th><th>Decision</th><th>Session</th>
          </tr>
        </thead>
        <tbody id="feed-body"></tbody>
      </table>
    </div>
  </div>
</section>

<!-- HOW IT WORKS -->
<section class="how-sec" id="how">
  <div class="container">
    <div class="sec-eyebrow">How it works</div>
    <h2 class="sec-title">Three layers. Zero friction.</h2>
    <p class="sec-sub">TrustGate runs entirely on your infrastructure. No data leaves your servers. No third-party dependency on the critical path.</p>
    <div class="steps">
      <div class="step">
        <div class="step-num">01 — COLLECT</div>
        <div class="step-title">Behavioral signals</div>
        <p class="step-body">A 9.6 KB browser SDK passively collects mouse jerk, scroll entropy, keystroke cadence, and six other signals. It signs every fetch request with Ed25519 keys stored in IndexedDB. Zero UI impact on your users.</p>
        <span class="step-tag">tg.min.js</span>
      </div>
      <div class="step">
        <div class="step-num">02 — SCORE</div>
        <div class="step-title">Trust pipeline</div>
        <p class="step-body">The server middleware verifies the cryptographic signature, runs nonce replay detection, LSH cluster analysis, and a calibrated logistic trust model across 9 behavioral features. Every request gets a score.</p>
        <span class="step-tag">@trustgate/server</span>
      </div>
      <div class="step">
        <div class="step-num">03 — DECIDE</div>
        <div class="step-title">Gate every request</div>
        <p class="step-body">Based on trust score and rate-limit state: allow, allow with reduced permissions, issue a Proof-of-Work challenge, rate-limit, or deny. Your application reads <code style="font-family:var(--font-mono);font-size:12px">req.trustgate</code> and acts accordingly.</p>
        <span class="step-tag">req.trustgate</span>
      </div>
    </div>
  </div>
</section>

<!-- INTEGRATION -->
<section class="code-sec" id="integrate">
  <div class="container">
    <div class="sec-eyebrow" style="color:var(--or)">Integration</div>
    <h2 class="sec-title">Two files. Done.</h2>
    <p class="sec-sub" style="color:var(--text2)">Drop the middleware on your server. Add the script tag to your client. The pipeline handles everything else automatically.</p>
    <div class="code-grid">
      <div class="code-card">
        <textarea class="copy-source" id="src-server" aria-hidden="true">import { trustgate } from '@trustgate/server'

app.use(trustgate({
  siteKey: process.env.TG_SITE_KEY,
  redisUrl: process.env.REDIS_URL,
}))

// Available on every request:
req.trustgate.trustScore  // 0.0 - 1.0
req.trustgate.decision    // ALLOW_FULL | ALLOW_PARTIAL | ...
req.trustgate.sessionId   // persistent session identifier</textarea>
        <div class="code-hdr">
          <div class="dots"><span class="dot" style="background:#FF5F57"></span><span class="dot" style="background:#FEBC2E"></span><span class="dot" style="background:#28C840"></span></div>
          <span class="code-lbl">server.js</span>
          <button class="code-copy-btn" data-copy-src="src-server">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            Copy
          </button>
        </div>
        <div class="code-body">
<span class="k">import</span> <span class="p">{</span> <span class="f">trustgate</span> <span class="p">}</span> <span class="k">from</span> <span class="s">'@trustgate/server'</span><br><br>
<span class="p">app.</span><span class="f">use</span><span class="p">(</span><span class="f">trustgate</span><span class="p">({</span><br>
&nbsp;&nbsp;<span class="p">siteKey:</span> <span class="p">process.env.</span><span class="v">TG_SITE_KEY</span><span class="p">,</span><br>
&nbsp;&nbsp;<span class="p">redisUrl:</span> <span class="p">process.env.</span><span class="v">REDIS_URL</span><span class="p">,</span><br>
<span class="p">}))</span><br><br>
<span class="c">// Available on every request:</span><br>
<span class="p">req.trustgate.trustScore</span>&nbsp;&nbsp;<span class="c">// 0.0 – 1.0</span><br>
<span class="p">req.trustgate.decision</span>&nbsp;&nbsp;&nbsp;&nbsp;<span class="c">// ALLOW_FULL | …</span><br>
<span class="p">req.trustgate.sessionId</span>&nbsp;&nbsp;&nbsp;<span class="c">// persistent session id</span>
        </div>
      </div>
      <div class="code-card">
        <textarea class="copy-source" id="src-client" aria-hidden="true">&lt;!-- Drop before &lt;/body&gt; --&gt;

&lt;script
  src="/tg.min.js"
  data-site-key="YOUR_KEY"
&gt;&lt;/script&gt;

// SDK auto-initializes:
// · Ed25519 identity (IndexedDB)
// · Behavioral signal collection
// · Signs every fetch() request
// · Solves PoW challenges silently</textarea>
        <div class="code-hdr">
          <div class="dots"><span class="dot" style="background:#FF5F57"></span><span class="dot" style="background:#FEBC2E"></span><span class="dot" style="background:#28C840"></span></div>
          <span class="code-lbl">index.html</span>
          <button class="code-copy-btn" data-copy-src="src-client">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
            Copy
          </button>
        </div>
        <div class="code-body">
<span class="c">&lt;!-- Drop before &lt;/body&gt; --&gt;</span><br><br>
<span class="p">&lt;</span><span class="k">script</span><br>
&nbsp;&nbsp;<span class="p">src=</span><span class="s">"/tg.min.js"</span><br>
&nbsp;&nbsp;<span class="p">data-site-key=</span><span class="s">"YOUR_KEY"</span><br>
<span class="p">&gt;&lt;/</span><span class="k">script</span><span class="p">&gt;</span><br><br>
<span class="c">// SDK auto-initializes:</span><br>
<span class="c">// · Ed25519 identity (IndexedDB)</span><br>
<span class="c">// · Behavioral signal collection</span><br>
<span class="c">// · Signs every fetch() request</span><br>
<span class="c">// · Solves PoW challenges silently</span>
        </div>
      </div>
    </div>
  </div>
</section>

<!-- FOOTER -->
<footer>
  <div class="foot-inner">
    <div class="foot-logo">
      <div class="nav-mark" style="width:22px;height:22px">
        <svg width="11" height="11" viewBox="0 0 24 24" fill="white"><path d="M12 2 3 6.5V11c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V6.5L12 2z"/></svg>
      </div>
      TrustGate
    </div>
    <div class="foot-links">
      <a href="http://localhost:3001">Live Demo</a>
      <a href="#features">Features</a>
      <a href="#pipeline">Pipeline</a>
      <a href="#install">Install</a>
      <a href="https://github.com/visitmynet/trustgate" target="_blank" rel="noopener">GitHub</a>
    </div>
    <span class="foot-copy">MIT License — self-hosted, zero egress</span>
  </div>
</footer>

<!-- SDK (signs every fetch — makes the pipeline real) -->
<script src="/tg.min.js" data-site-key="tg_demo_site_key" data-api="/api/trustgate" data-debug="true"></script>

<script>
(function () {
  'use strict';

  /* ── Theme ── */
  var html = document.documentElement;
  var toggleBtn = document.getElementById('theme-toggle');
  var savedTheme = localStorage.getItem('tg-theme') || 'dark';
  html.setAttribute('data-theme', savedTheme);

  if (toggleBtn) {
    toggleBtn.addEventListener('click', function () {
      var next = html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      html.setAttribute('data-theme', next);
      localStorage.setItem('tg-theme', next);
    });
  }

  /* ── Copy buttons (install strip) ── */
  document.querySelectorAll('.copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var text = btn.getAttribute('data-copy') || '';
      navigator.clipboard.writeText(text).then(function () {
        var orig = btn.innerHTML;
        btn.textContent = 'Copied!';
        btn.classList.add('copied');
        setTimeout(function () { btn.innerHTML = orig; btn.classList.remove('copied'); }, 2000);
      }).catch(function () {});
    });
  });

  /* ── Copy buttons (code cards) ── */
  document.querySelectorAll('.code-copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var srcId = btn.getAttribute('data-copy-src');
      var srcEl = srcId ? document.getElementById(srcId) : null;
      var text = srcEl ? srcEl.value : '';
      navigator.clipboard.writeText(text).then(function () {
        var orig = btn.innerHTML;
        btn.textContent = 'Copied!';
        btn.classList.add('copied');
        setTimeout(function () { btn.innerHTML = orig; btn.classList.remove('copied'); }, 2000);
      }).catch(function () {});
    });
  });

  /* ── Colors ── */
  var C = {
    ALLOW_FULL:    { bg:'rgba(34,197,94,.15)',  text:'#22C55E', label:'Allow Full'    },
    ALLOW_PARTIAL: { bg:'rgba(34,197,94,.08)',  text:'#86EFAC', label:'Allow Partial' },
    REQUIRE_POW:   { bg:'rgba(234,179,8,.12)',  text:'#EAB308', label:'Require PoW'   },
    RATE_LIMITED:  { bg:'rgba(249,115,22,.12)', text:'#F97316', label:'Rate Limited'  },
    DENY:          { bg:'rgba(239,68,68,.12)',  text:'#EF4444', label:'Deny'          },
    UNKNOWN:       { bg:'rgba(161,161,170,.08)',text:'#71717A', label:'—'             },
  };

  /* ── State ── */
  var prevScore     = null;
  var pipelineCalls = 0;
  var seenIds       = new Set();

  function el(id) { return document.getElementById(id); }

  /* ── Animate number ── */
  function animNum(from, to, elem) {
    var start = Date.now(), dur = 700;
    function tick() {
      var p = Math.min((Date.now() - start) / dur, 1);
      var e = 1 - Math.pow(1 - p, 3);
      elem.textContent = (from + (to - from) * e).toFixed(3);
      if (p < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  /* ── Update hero trust card ── */
  function updateTrust() {
    fetch('/api/trust')
      .then(function (r) { return r.json(); })
      .then(function (d) {
        pipelineCalls++;
        var score    = d.score    || 0;
        var decision = d.decision || 'UNKNOWN';
        var pct      = score * 100;
        var col      = score > .7 ? '#22C55E' : score > .4 ? '#EAB308' : score > 0 ? '#EF4444' : '#F97316';

        var numEl = el('score-num');
        if (numEl) { animNum(prevScore !== null ? prevScore : score, score, numEl); numEl.style.color = col; }

        var bar = el('score-bar');
        if (bar) { bar.style.width = pct.toFixed(1) + '%'; bar.style.background = col; }

        var decEl = el('dec-val');
        if (decEl) {
          var ci = C[decision] || C.UNKNOWN;
          decEl.textContent = ci.label;
          decEl.style.color = ci.text;
        }

        var rcEl = el('req-count');
        if (rcEl) rcEl.textContent = pipelineCalls;

        var sigEl = el('sig-status');
        if (sigEl) {
          sigEl.textContent = pipelineCalls === 1 ? 'SDK ready' : 'Collecting (' + pipelineCalls + ')';
          sigEl.style.color = '#22C55E';
        }

        var trendEl = el('trend-val');
        if (trendEl && prevScore !== null) {
          var diff = score - prevScore;
          if (Math.abs(diff) < 0.001) { trendEl.textContent = 'Stable'; trendEl.style.color = '#71717A'; }
          else if (diff > 0) { trendEl.textContent = '+' + diff.toFixed(3); trendEl.style.color = '#22C55E'; }
          else { trendEl.textContent = diff.toFixed(3); trendEl.style.color = '#EF4444'; }
        }
        prevScore = score;
      })
      .catch(function () {});
  }

  /* ── Decision pill HTML ── */
  function pill(decision) {
    var ci = C[decision] || C.UNKNOWN;
    return '<span class="dec-pill" style="background:' + ci.bg + ';color:' + ci.text + '">' + ci.label + '</span>';
  }

  function scoreColor(s) {
    return s > .7 ? '#22C55E' : s > .4 ? '#EAB308' : s > 0 ? '#EF4444' : '#A1A1AA';
  }

  function timeAgo(ts) {
    var sec = Math.floor((Date.now() - ts) / 1000);
    if (sec < 5)  return 'just now';
    if (sec < 60) return sec + 's ago';
    return Math.floor(sec / 60) + 'm ago';
  }

  /* ── Update live feed ── */
  function updateFeed() {
    fetch('/api/recent')
      .then(function (r) { return r.json(); })
      .then(function (d) {
        var reqs  = d.requests || [];
        var empty = el('feed-empty');
        var table = el('feed-table');
        var tbody = el('feed-body');
        if (!tbody) return;

        if (reqs.length === 0) {
          if (empty) empty.style.display = '';
          if (table) table.style.display = 'none';
          return;
        }

        if (empty) empty.style.display = 'none';
        if (table) table.style.display = '';

        var newRows = '';
        var hasNew  = false;

        reqs.forEach(function (r) {
          var id    = r.ts + r.sessionId;
          var isNew = !seenIds.has(id);
          seenIds.add(id);
          newRows +=
            '<tr' + (isNew ? ' class="feed-new"' : '') + '>' +
              '<td class="ts-cell">'   + timeAgo(r.ts)                                          + '</td>' +
              '<td class="path-cell">' + (r.path || '/')                                         + '</td>' +
              '<td class="score-cell" style="color:' + scoreColor(r.trustScore) + '">' +
                (r.trustScore != null ? r.trustScore.toFixed(3) : '—')                           +
              '</td>' +
              '<td>'                   + pill(r.decision)                                         + '</td>' +
              '<td class="sid-cell">'  + (r.sessionId || '—')                                    + '</td>' +
            '</tr>';
          if (isNew) hasNew = true;
        });

        if (hasNew || tbody.innerHTML === '') tbody.innerHTML = newRows;
      })
      .catch(function () {});
  }

  /* ── Init ── */
  setTimeout(updateTrust, 600);
  setInterval(updateTrust, 5000);
  updateFeed();
  setInterval(updateFeed, 3000);

})();
</script>

</body>
</html>`
}
