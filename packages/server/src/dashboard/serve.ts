/**
 * Embedded dashboard — self-contained, zero external dependencies at runtime.
 *
 * Three tabs: Overview · Traffic · Configuration
 * Charts: stacked area (traffic) + trust score line, semicircle gauge
 * Live data: 15s auto-refresh with animated progress bar, time-range selector
 */

import type { Request, Response } from 'express'
import type { TrustGateExpressOptions } from '../middleware/express.js'
import type { RedisStore } from '../storage/redis.js'
import { DEFAULT_TRUST_THRESHOLDS, DEFAULT_RATE_LIMIT_CONFIG } from '@trustgate/core'

export async function serveDashboard(
  req: Request,
  res: Response,
  store: RedisStore,
  options: TrustGateExpressOptions,
): Promise<void> {
  const dashPath = options.dashboard?.path ?? '/trustgate'
  const auth     = options.dashboard?.auth

  // ── HTTP Basic Auth ──────────────────────────────────────────────────────────
  if (auth) {
    const hdr = req.headers.authorization
    if (!hdr?.startsWith('Basic ')) {
      res.setHeader('WWW-Authenticate', 'Basic realm="TrustGate Dashboard"')
      res.status(401).send('Authentication required')
      return
    }
    const decoded  = Buffer.from(hdr.slice(6), 'base64').toString('utf-8')
    const [user, ...pp] = decoded.split(':')
    if (user !== auth.user || pp.join(':') !== auth.pass) {
      res.status(401).send('Invalid credentials')
      return
    }
  }

  // ── Metrics API ──────────────────────────────────────────────────────────────
  if (req.path === `${dashPath}/api/metrics`) {
    const hoursBack = Math.min(168, Math.max(1, parseInt((req.query['hours'] as string | undefined) ?? '24', 10) || 24))
    const metrics   = await store.getMetrics(options.siteKey, hoursBack)
    res.json({ siteKey: options.siteKey, metrics })
    return
  }

  // ── Dashboard HTML ───────────────────────────────────────────────────────────
  res.setHeader('Content-Type', 'text/html; charset=utf-8')
  res.setHeader('X-Frame-Options', 'DENY')
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('Cache-Control', 'no-store')
  res.send(buildDashboardHtml(options.siteKey, dashPath, options))
}

// ─── Safe JSON serialiser (prevents </script> injection) ─────────────────────

function safeJson(obj: unknown): string {
  return JSON.stringify(obj)
    .replace(/<\/script>/gi, '<\\/script>')
    .replace(/<!--/g,        '<\\!--')
}

function escHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] ?? c))
}

// ─── Dashboard HTML Builder ───────────────────────────────────────────────────

function buildDashboardHtml(
  siteKey: string,
  dashPath: string,
  options: TrustGateExpressOptions,
): string {
  const T  = { ...DEFAULT_TRUST_THRESHOLDS,  ...options.thresholds   }
  const RL = { ...DEFAULT_RATE_LIMIT_CONFIG, ...options.rateLimiting }

  const cfg = {
    thresholds: T,
    rateLimits: {
      trustedCapacity:    RL.trustedCapacity,
      untrustedCapacity:  RL.untrustedCapacity,
      trustedRefillRate:  RL.trustedRefillRate,
      untrustedRefillRate: RL.untrustedRefillRate,
      standardCost:       RL.standardCost,
      highValueCost:      RL.highValueCost,
    },
    features: {
      ml:               !!options.mlServiceUrl,
      mlUrl:            options.mlServiceUrl ?? null,
      mlBlendWeight:    options.mlBlendWeight ?? 0.6,
      federation:       !!options.federation?.trustedSites?.length,
      federationPartners: (options.federation?.trustedSites ?? []).map((s) => s.name),
      verifiedBots:     options.verifiedBots?.enabled !== false,
      debug:            !!options.debug,
      highValuePaths:   [...(options.highValuePaths ?? [])],
    },
  }

  const CFG_JSON   = safeJson(cfg)
  const DASH_JS    = JSON.stringify(dashPath)
  const SITEKEY_H  = escHtml(siteKey)

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TrustGate — ${SITEKEY_H}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{
  --font:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
  --mono:'JetBrains Mono',ui-monospace,monospace;
  --t11:11px;--t12:12px;--t13:13px;--t14:14px;--t16:16px;--t24:24px;--t32:32px;--t40:40px;
  --s2:2px;--s4:4px;--s6:6px;--s8:8px;--s12:12px;--s16:16px;--s20:20px;
  --s24:24px;--s32:32px;--s40:40px;--s48:48px;--s64:64px;
  --sl50:#F8FAFC;--sl100:#F1F5F9;--sl200:#E2E8F0;--sl300:#CBD5E1;
  --sl400:#94A3B8;--sl500:#64748B;--sl600:#475569;--sl700:#334155;
  --sl800:#1E293B;--sl900:#0F172A;
  --bg:var(--sl50);--surface:#fff;--border:var(--sl200);--border-s:var(--sl100);
  --tx1:var(--sl900);--tx2:var(--sl600);--tx3:var(--sl400);--tx4:var(--sl300);
  --accent:#F97316;--accent-dk:#C2410C;--accent-bg:#FFF7ED;
  --green:#16A34A;--green-bg:#F0FDF4;--green-lt:#22C55E;
  --blue:#2563EB;--blue-bg:#EFF6FF;
  --amber:#D97706;--amber-bg:#FFFBEB;
  --orange:#EA580C;
  --red:#DC2626;--red-bg:#FEF2F2;
  --r4:4px;--r6:6px;--r8:8px;--r12:12px;
  --shadow-sm:0 1px 2px rgba(0,0,0,.06),0 0 0 1px rgba(0,0,0,.04);
  --shadow:0 4px 6px -1px rgba(0,0,0,.07),0 2px 4px -2px rgba(0,0,0,.05);
  --ease:cubic-bezier(.4,0,.2,1);
  --hdr:56px;--tabs:44px;
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
body{font-family:var(--font);font-size:var(--t14);line-height:1.5;background:var(--bg);color:var(--tx1);min-height:100vh;padding-bottom:3px}

/* ── HEADER ── */
.hdr{position:sticky;top:0;z-index:100;height:var(--hdr);background:var(--surface);border-bottom:1px solid var(--border);display:flex;align-items:center;padding:0 var(--s32);gap:var(--s16)}
.hdr-logo{display:flex;align-items:center;gap:var(--s8);text-decoration:none;flex-shrink:0}
.logo-mark{width:30px;height:30px;background:var(--accent);border-radius:var(--r6);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.logo-word{font-size:var(--t14);font-weight:700;color:var(--tx1);letter-spacing:-.02em}
.hdr-sep{width:1px;height:18px;background:var(--border);flex-shrink:0}
.hdr-key{font-family:var(--mono);font-size:var(--t12);color:var(--tx3)}
.hdr-right{margin-left:auto;display:flex;align-items:center;gap:var(--s12)}
.range-pills{display:flex;align-items:center;background:var(--sl100);border-radius:var(--r6);padding:3px;gap:2px}
.pill{padding:4px 12px;border-radius:4px;font-size:var(--t12);font-weight:500;color:var(--tx3);cursor:pointer;transition:all .15s var(--ease);border:none;background:none}
.pill:hover{color:var(--tx2)}
.pill.active{background:var(--surface);color:var(--tx1);box-shadow:var(--shadow-sm)}
.live-badge{display:flex;align-items:center;gap:var(--s6);font-size:var(--t12);color:var(--tx3);padding:4px 10px;border-radius:var(--r6);border:1px solid var(--border)}
.live-dot{width:6px;height:6px;border-radius:50%;background:var(--green);animation:pulse 2s var(--ease) infinite}
.live-dot.err{background:var(--red);animation:none}
@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.45;transform:scale(.8)}}
.hdr-clock{font-size:var(--t12);color:var(--tx3);font-variant-numeric:tabular-nums}

/* ── TABS ── */
.tabs{position:sticky;top:var(--hdr);z-index:50;background:var(--surface);border-bottom:1px solid var(--border);display:flex;align-items:flex-end;padding:0 var(--s32);height:var(--tabs)}
.tab-btn{height:100%;display:flex;align-items:center;padding:0 var(--s16);font-size:var(--t13);font-weight:500;color:var(--tx3);cursor:pointer;border:none;background:none;border-bottom:2px solid transparent;margin-bottom:-1px;transition:color .15s var(--ease),border-color .15s var(--ease)}
.tab-btn:hover{color:var(--tx2)}
.tab-btn.active{color:var(--tx1);border-bottom-color:var(--accent)}
.tab-panel{display:none}
.tab-panel.active{display:block}

/* ── PAGE ── */
.page{max-width:1400px;margin:0 auto;padding:var(--s32)}

/* ── STAT CARDS ── */
.stats{display:grid;grid-template-columns:repeat(5,1fr);background:var(--border);border:1px solid var(--border);border-radius:var(--r8);overflow:hidden;margin-bottom:var(--s24);gap:1px}
@media(max-width:1100px){.stats{grid-template-columns:repeat(3,1fr)}}
@media(max-width:640px){.stats{grid-template-columns:repeat(2,1fr)}}
.stat{background:var(--surface);padding:var(--s24);transition:background .15s var(--ease)}
.stat:hover{background:var(--sl50)}
.stat-label{font-size:var(--t11);font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:var(--tx3)}
.stat-value{font-size:var(--t32);font-weight:800;line-height:1.1;color:var(--tx1);letter-spacing:-.03em;font-variant-numeric:tabular-nums;margin-top:var(--s8);transition:color .3s var(--ease)}
.stat-value.green{color:var(--green)}.stat-value.amber{color:var(--amber)}.stat-value.red{color:var(--red)}
.stat-sub{font-size:var(--t12);color:var(--tx3);margin-top:var(--s4)}

/* ── PANEL ── */
.panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--r8);overflow:hidden;margin-bottom:var(--s24)}
.panel:last-child{margin-bottom:0}
.panel-head{display:flex;align-items:center;justify-content:space-between;padding:var(--s16) var(--s24);border-bottom:1px solid var(--border)}
.panel-title{font-size:var(--t13);font-weight:600;color:var(--tx1);letter-spacing:-.005em}
.panel-meta{font-size:var(--t12);color:var(--tx3);display:flex;align-items:center;gap:var(--s12)}
.panel-body{padding:var(--s24)}

/* ── LEGEND ── */
.legend{display:flex;flex-wrap:wrap;gap:var(--s12);font-size:var(--t12);color:var(--tx2)}
.legend-item{display:flex;align-items:center;gap:var(--s6)}
.legend-swatch{width:10px;height:10px;border-radius:2px;flex-shrink:0}

/* ── CHART ── */
.chart-wrap{position:relative;height:260px;padding:var(--s16) var(--s24) 0}
#chart-main{display:block;width:100%;height:100%}
.chart-foot{display:flex;align-items:center;justify-content:space-between;padding:var(--s12) var(--s24);border-top:1px solid var(--border-s)}
.chart-foot-txt{font-size:var(--t12);color:var(--tx3);font-variant-numeric:tabular-nums}

/* ── BOTTOM GRID ── */
.bottom-grid{display:grid;grid-template-columns:360px 1fr;gap:var(--s16);align-items:start}
@media(max-width:960px){.bottom-grid{grid-template-columns:1fr}}

/* ── DECISION ROWS ── */
.dec-list{display:flex;flex-direction:column}
.dec-row{display:grid;grid-template-columns:130px 1fr 50px 64px;align-items:center;gap:var(--s12);padding:var(--s12) var(--s24);border-bottom:1px solid var(--border-s);transition:background .1s var(--ease)}
.dec-row:last-child{border-bottom:none}
.dec-row:hover{background:var(--sl50)}
.dec-badge{display:flex;align-items:center;gap:var(--s6);font-size:var(--t12);font-weight:500;color:var(--tx2)}
.dec-dot{width:7px;height:7px;border-radius:50%;flex-shrink:0}
.dec-track{height:5px;background:var(--sl100);border-radius:99px;overflow:hidden}
.dec-fill{height:100%;border-radius:99px;transition:width .7s var(--ease)}
.dec-pct{font-size:var(--t12);font-weight:600;color:var(--tx2);text-align:right;font-variant-numeric:tabular-nums}
.dec-count{font-size:var(--t12);color:var(--tx3);text-align:right;font-variant-numeric:tabular-nums}

/* ── GAUGE ── */
.gauge-wrap{display:flex;flex-direction:column;align-items:center;padding:var(--s32) var(--s24) var(--s24)}
.gauge-canvas{display:block;width:240px;height:130px}
.gauge-value{font-size:var(--t40);font-weight:800;letter-spacing:-.04em;font-variant-numeric:tabular-nums;color:var(--tx1);margin-top:var(--s12);line-height:1;transition:color .4s var(--ease)}
.gauge-label{font-size:var(--t12);color:var(--tx3);margin-top:var(--s4)}
.gauge-tier{margin-top:var(--s12);padding:var(--s4) var(--s12);border-radius:99px;font-size:var(--t12);font-weight:600}
.tier-ok{background:var(--green-bg);color:var(--green)}
.tier-mid{background:var(--amber-bg);color:var(--amber)}
.tier-bad{background:var(--red-bg);color:var(--red)}

/* ── TRAFFIC TABLE ── */
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:var(--t13)}
thead th{padding:var(--s12) var(--s16);text-align:left;font-size:var(--t11);font-weight:600;text-transform:uppercase;letter-spacing:.07em;color:var(--tx3);border-bottom:1px solid var(--border);background:var(--sl50);white-space:nowrap}
tbody td{padding:var(--s12) var(--s16);border-bottom:1px solid var(--border-s);font-variant-numeric:tabular-nums}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover td{background:var(--sl50)}
.td-mono{font-family:var(--mono);font-size:var(--t12);color:var(--tx2)}
.td-r{text-align:right}
.mini-bar{height:4px;background:var(--sl100);border-radius:2px;overflow:hidden;width:80px}
.mini-fill{height:100%;border-radius:2px;background:var(--accent);opacity:.7}

/* ── CONFIG TAB ── */
.cfg-grid{display:grid;grid-template-columns:1fr 1fr;gap:var(--s16)}
@media(max-width:860px){.cfg-grid{grid-template-columns:1fr}}
.cfg-row{display:flex;align-items:flex-start;justify-content:space-between;gap:var(--s16);padding:var(--s12) var(--s24);border-bottom:1px solid var(--border-s)}
.cfg-row:last-child{border-bottom:none}
.cfg-key{font-size:var(--t13);color:var(--tx2)}
.cfg-key-sub{font-size:var(--t11);color:var(--tx3);margin-top:var(--s2)}
.cfg-val{font-family:var(--mono);font-size:var(--t13);font-weight:500;color:var(--tx1);text-align:right;flex-shrink:0}
.badge{padding:2px 9px;border-radius:99px;font-size:var(--t11);font-weight:600;flex-shrink:0}
.badge-on{background:var(--green-bg);color:var(--green)}
.badge-off{background:var(--sl100);color:var(--tx3)}

/* Ruler */
.ruler-wrap{padding:var(--s24)}
#ruler-canvas{display:block;width:100%;height:72px}
.ruler-zone-labels{display:flex;justify-content:space-between;margin-top:var(--s8)}
.rzl{font-size:var(--t11);color:var(--tx3);text-align:center}

/* ── PROGRESS BAR ── */
.prog{position:fixed;bottom:0;left:0;right:0;height:2px;background:var(--sl100);z-index:999}
.prog-fill{height:100%;background:var(--accent);transition:width .15s linear}

/* ── EMPTY ── */
.empty{padding:var(--s48) var(--s24);text-align:center;color:var(--tx3);font-size:var(--t13)}

/* ── SCROLLBAR ── */
::-webkit-scrollbar{width:6px;height:6px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--sl300);border-radius:3px}
::-webkit-scrollbar-thumb:hover{background:var(--sl400)}
</style>
</head>
<body>

<!-- HEADER -->
<header class="hdr">
  <div class="hdr-logo">
    <div class="logo-mark">
      <svg width="15" height="15" viewBox="0 0 24 24" fill="white"><path d="M12 2 3 6.5V11c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V6.5L12 2z"/></svg>
    </div>
    <span class="logo-word">TrustGate</span>
  </div>
  <div class="hdr-sep"></div>
  <span class="hdr-key">${SITEKEY_H}</span>
  <div class="hdr-right">
    <div class="range-pills">
      <button class="pill" onclick="setRange(1)">1h</button>
      <button class="pill" onclick="setRange(6)">6h</button>
      <button class="pill active" onclick="setRange(24)">24h</button>
    </div>
    <div class="live-badge" id="live-badge">
      <div class="live-dot" id="live-dot"></div>
      <span id="live-label">Connecting</span>
    </div>
    <span class="hdr-clock" id="hdr-clock"></span>
  </div>
</header>

<!-- TABS -->
<nav class="tabs">
  <button class="tab-btn active" onclick="setTab('overview')">Overview</button>
  <button class="tab-btn" onclick="setTab('traffic')">Traffic</button>
  <button class="tab-btn" onclick="setTab('config')">Configuration</button>
</nav>

<!-- PAGE -->
<div class="page">

  <!-- ── OVERVIEW ── -->
  <div class="tab-panel active" id="tab-overview">
    <div class="stats">
      <div class="stat">
        <div class="stat-label">Total Requests</div>
        <div class="stat-value" id="s-total">—</div>
        <div class="stat-sub" id="s-total-sub">—</div>
      </div>
      <div class="stat">
        <div class="stat-label">Allowed</div>
        <div class="stat-value green" id="s-allow">—</div>
        <div class="stat-sub" id="s-allow-sub">—</div>
      </div>
      <div class="stat">
        <div class="stat-label">PoW Challenged</div>
        <div class="stat-value amber" id="s-pow">—</div>
        <div class="stat-sub" id="s-pow-sub">—</div>
      </div>
      <div class="stat">
        <div class="stat-label">Denied / Limited</div>
        <div class="stat-value red" id="s-deny">—</div>
        <div class="stat-sub" id="s-deny-sub">—</div>
      </div>
      <div class="stat">
        <div class="stat-label">Avg Trust Score</div>
        <div class="stat-value" id="s-trust">—</div>
        <div class="stat-sub" id="s-trust-sub">—</div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <span class="panel-title">Traffic Timeline</span>
        <div class="panel-meta">
          <div class="legend">
            <span class="legend-item"><span class="legend-swatch" style="background:#16A34A"></span>Allow Full</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#22C55E"></span>Allow Partial</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#D97706"></span>Require PoW</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#EA580C"></span>Rate Limited</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#DC2626"></span>Deny</span>
            <span class="legend-item"><span class="legend-swatch" style="background:#F97316;border-radius:50%"></span>Trust Score</span>
          </div>
        </div>
      </div>
      <div class="chart-wrap"><canvas id="chart-main"></canvas></div>
      <div class="chart-foot">
        <span class="chart-foot-txt" id="chart-summary">—</span>
        <span class="chart-foot-txt" id="chart-countdown">—</span>
      </div>
    </div>

    <div class="bottom-grid">
      <div class="panel">
        <div class="panel-head">
          <span class="panel-title">Decision Breakdown</span>
          <span class="panel-meta" id="dec-range-lbl">24 h</span>
        </div>
        <div class="dec-list" id="dec-list"><div class="empty">Loading&hellip;</div></div>
      </div>
      <div class="panel">
        <div class="panel-head">
          <span class="panel-title">Trust Health</span>
          <span class="panel-meta">Session average</span>
        </div>
        <div class="gauge-wrap">
          <canvas class="gauge-canvas" id="gauge-canvas"></canvas>
          <div class="gauge-value" id="gauge-val">—</div>
          <div class="gauge-label">avg trust score</div>
          <div class="gauge-tier" id="gauge-tier">No data</div>
        </div>
      </div>
    </div>
  </div>

  <!-- ── TRAFFIC ── -->
  <div class="tab-panel" id="tab-traffic">
    <div class="panel">
      <div class="panel-head">
        <span class="panel-title">Hourly Traffic Detail</span>
        <span class="panel-meta" id="traffic-range-lbl">Last 24 h</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Hour (UTC)</th>
              <th class="td-r">Total</th>
              <th class="td-r" style="color:#16A34A">Allow Full</th>
              <th class="td-r" style="color:#22C55E">Allow Partial</th>
              <th class="td-r" style="color:#D97706">Req. PoW</th>
              <th class="td-r" style="color:#EA580C">Rate Ltd.</th>
              <th class="td-r" style="color:#DC2626">Deny</th>
              <th class="td-r">Avg Trust</th>
              <th>Volume</th>
            </tr>
          </thead>
          <tbody id="traffic-tbody"><tr><td colspan="9" class="empty">Loading&hellip;</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- ── CONFIG ── -->
  <div class="tab-panel" id="tab-config">

    <div class="panel">
      <div class="panel-head">
        <span class="panel-title">Trust Decision Zones</span>
        <span class="panel-meta">How trust scores map to decisions</span>
      </div>
      <div class="ruler-wrap">
        <canvas id="ruler-canvas" height="72"></canvas>
        <div class="ruler-zone-labels" id="ruler-zone-labels"></div>
      </div>
    </div>

    <div class="cfg-grid">
      <div class="panel">
        <div class="panel-head"><span class="panel-title">Thresholds</span></div>
        <div id="cfg-thresholds"></div>
      </div>
      <div class="panel">
        <div class="panel-head"><span class="panel-title">Rate Limiting</span></div>
        <div id="cfg-ratelimits"></div>
      </div>
      <div class="panel">
        <div class="panel-head"><span class="panel-title">Features</span></div>
        <div id="cfg-features"></div>
      </div>
      <div class="panel">
        <div class="panel-head"><span class="panel-title">High-Value Paths</span></div>
        <div id="cfg-paths"></div>
      </div>
    </div>

  </div>
</div>

<!-- PROGRESS BAR -->
<div class="prog"><div class="prog-fill" id="prog-fill" style="width:100%"></div></div>

<script>
(function(){
'use strict';

/* ── constants ── */
var API  = ${DASH_JS} + '/api/metrics';
var CFG  = ${CFG_JSON};
var DECISIONS = ['ALLOW_FULL','ALLOW_PARTIAL','REQUIRE_POW','RATE_LIMITED','DENY'];
var DEC_LABEL = {ALLOW_FULL:'Allow Full',ALLOW_PARTIAL:'Allow Partial',REQUIRE_POW:'Require PoW',RATE_LIMITED:'Rate Limited',DENY:'Deny'};
var DEC_COLOR = {ALLOW_FULL:'#16A34A',ALLOW_PARTIAL:'#22C55E',REQUIRE_POW:'#D97706',RATE_LIMITED:'#EA580C',DENY:'#DC2626'};
var INTERVAL   = 15000;

/* ── state ── */
var _hours = 24;
var _tab   = 'overview';
var _data  = null;
var _lastRefresh = Date.now();

/* ── helpers ── */
function $(id){ return document.getElementById(id); }
function tx(id,v){ var e=$(id); if(e) e.textContent=v; }
function html(id,v){ var e=$(id); if(e) e.innerHTML=v; }
function fmt(n){
  if(n==null||isNaN(n)) return '—';
  if(n>=1e6) return (n/1e6).toFixed(1)+'M';
  if(n>=1e3) return (n/1e3).toFixed(1)+'k';
  return n.toLocaleString();
}
function pct(n,t){ return (!t||!n) ? '0%' : ((n/t)*100).toFixed(1)+'%'; }
function fmtHour(hb){
  var d=new Date(hb*3600000);
  return d.toLocaleDateString([],{month:'short',day:'numeric'})+' '+d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',hour12:false});
}
function fmtClock(ms){ return new Date(ms).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit'}); }

/* ── aggregate ── */
function agg(metrics,dec){ return metrics.reduce(function(s,m){ return s+(m.decisions[dec]||0); },0); }
function aggTotal(metrics){ return metrics.reduce(function(s,m){ return s+m.total; },0); }
function aggTrust(metrics){
  var sum=0,n=0;
  metrics.forEach(function(m){ if(m.total>0){ sum+=m.trustScoreAvg*m.total; n+=m.total; } });
  return n>0 ? sum/n : null;
}

/* ── tab switch ── */
window.setTab = function(name){
  _tab = name;
  ['overview','traffic','config'].forEach(function(t,i){
    document.querySelectorAll('.tab-btn')[i].classList.toggle('active',t===name);
    var p=$('tab-'+t); if(p) p.classList.toggle('active',t===name);
  });
  if(name==='config') renderConfig();
  if(name==='traffic' && _data) renderTraffic(_data);
};

/* ── range switch ── */
window.setRange = function(h){
  _hours=h;
  document.querySelectorAll('.pill').forEach(function(p,i){ p.classList.toggle('active',[1,6,24][i]===h); });
  refresh();
};

/* ── clock + progress ── */
setInterval(function(){ tx('hdr-clock', fmtClock(Date.now())); }, 1000);
tx('hdr-clock', fmtClock(Date.now()));

function animateProg(){
  var elapsed = Date.now() - _lastRefresh;
  var w = Math.max(0, 100 - (elapsed/INTERVAL)*100);
  var pf=$('prog-fill'); if(pf) pf.style.width=w+'%';
  var secsLeft = Math.ceil((INTERVAL - elapsed)/1000);
  tx('chart-countdown', secsLeft>0 ? 'Refreshes in '+secsLeft+'s' : 'Refreshing\u2026');
  requestAnimationFrame(animateProg);
}
animateProg();

/* ── main refresh ── */
async function refresh(){
  try{
    var r = await fetch(API+'?hours='+_hours);
    if(!r.ok) throw new Error('HTTP '+r.status);
    var metrics = (await r.json()).metrics;
    _data = metrics;
    _lastRefresh = Date.now();

    renderStats(metrics);
    renderDecisions(metrics);
    drawChart(metrics);
    drawGauge(metrics);
    if(_tab==='traffic') renderTraffic(metrics);

    var dot=$('live-dot'); if(dot) dot.className='live-dot';
    tx('live-label','Live');
    tx('chart-summary', fmt(aggTotal(metrics))+' requests \u00b7 '+metrics.length+' data point'+(metrics.length!==1?'s':''));
  } catch(err){
    var dot2=$('live-dot'); if(dot2) dot2.className='live-dot err';
    tx('live-label','Error');
    tx('chart-summary', String(err.message||err));
  }
}

/* ── stats ── */
function renderStats(m){
  var total = aggTotal(m);
  var allow = agg(m,'ALLOW_FULL')+agg(m,'ALLOW_PARTIAL');
  var pow   = agg(m,'REQUIRE_POW');
  var deny  = agg(m,'DENY')+agg(m,'RATE_LIMITED');
  var avgT  = aggTrust(m);
  tx('s-total', fmt(total));
  tx('s-total-sub', _hours+'h window');
  tx('s-allow', fmt(allow));
  tx('s-allow-sub', pct(allow,total)+' of requests');
  tx('s-pow', fmt(pow));
  tx('s-pow-sub', pct(pow,total)+' of requests');
  tx('s-deny', fmt(deny));
  tx('s-deny-sub', pct(deny,total)+' denied or rate-limited');
  tx('dec-range-lbl', _hours+' h');
  tx('traffic-range-lbl','Last '+_hours+' h');
  var tEl=$('s-trust'), tSub=$('s-trust-sub');
  if(tEl && avgT!==null){
    tEl.textContent = avgT.toFixed(3);
    tEl.className   = 'stat-value '+(avgT>.7?'green':avgT>.4?'amber':'red');
    tSub.textContent = avgT>.7?'Healthy traffic':avgT>.4?'Moderate risk':'High risk';
  } else if(tEl){
    tEl.textContent='—'; tEl.className='stat-value'; tSub.textContent='No data yet';
  }
}

/* ── decisions ── */
function renderDecisions(metrics){
  var total = aggTotal(metrics);
  var el=$('dec-list'); if(!el) return;
  if(!total){ el.innerHTML='<div class="empty">No traffic in this window.</div>'; return; }
  el.innerHTML = DECISIONS.map(function(d){
    var count=agg(metrics,d);
    var p=total>0?((count/total)*100).toFixed(1):0;
    var c=DEC_COLOR[d];
    return '<div class="dec-row">'+
      '<div class="dec-badge"><span class="dec-dot" style="background:'+c+'"></span>'+DEC_LABEL[d]+'</div>'+
      '<div class="dec-track"><div class="dec-fill" style="width:'+p+'%;background:'+c+'"></div></div>'+
      '<div class="dec-pct">'+p+'%</div>'+
      '<div class="dec-count">'+fmt(count)+'</div>'+
    '</div>';
  }).join('');
}

/* ── stacked area chart ── */
function drawChart(metrics){
  var canvas=$('chart-main'); if(!canvas) return;
  var ctx=canvas.getContext('2d');
  var dpr=window.devicePixelRatio||1;
  var rect=canvas.getBoundingClientRect();
  var W=rect.width, H=rect.height;
  if(!W||!H) return;
  canvas.width=Math.round(W*dpr); canvas.height=Math.round(H*dpr);
  ctx.scale(dpr,dpr); ctx.clearRect(0,0,W,H);

  /* build full-range slot array */
  var nowH=Math.floor(Date.now()/3600000);
  var map={};
  metrics.forEach(function(m){ map[m.hourBucket]=m; });
  var slots=[];
  for(var i=0;i<_hours;i++){
    var h=nowH-(_hours-1)+i;
    slots.push(map[h]||{hourBucket:h,total:0,trustScoreAvg:0,decisions:{ALLOW_FULL:0,ALLOW_PARTIAL:0,REQUIRE_POW:0,RATE_LIMITED:0,DENY:0}});
  }
  var N=slots.length;
  var PL=44,PR=48,PT=16,PB=24;
  var CW=W-PL-PR, CH=H-PT-PB;

  /* max */
  var maxV=1;
  slots.forEach(function(s){ if(s.total>maxV) maxV=s.total; });
  maxV*=1.12;

  /* grid */
  ctx.strokeStyle='#E2E8F0'; ctx.lineWidth=1; ctx.setLineDash([3,5]);
  [0.25,0.5,0.75,1].forEach(function(f){
    var y=PT+CH*(1-f);
    ctx.beginPath(); ctx.moveTo(PL,y); ctx.lineTo(W-PR,y); ctx.stroke();
    ctx.fillStyle='#94A3B8'; ctx.font='400 9px Inter'; ctx.textAlign='right';
    var lbl=Math.round(maxV*f); ctx.fillText(lbl>=1000?(lbl/1000).toFixed(1)+'k':lbl, PL-5, y+4);
  });
  ctx.setLineDash([]);

  /* x-position helper */
  function xOf(i){ return PL+(N>1?i/(N-1):0.5)*CW; }
  function yOf(v){ return PT+CH*(1-v/maxV); }

  /* cumulative stacks */
  var DRAW_ORDER=['ALLOW_FULL','ALLOW_PARTIAL','REQUIRE_POW','RATE_LIMITED','DENY'];
  var stacks=slots.map(function(s){
    var cum=0, r={};
    DRAW_ORDER.forEach(function(d){
      var v=s.decisions[d]||0;
      r[d+'_b']=cum; r[d+'_t']=cum+v; cum+=v;
    });
    return r;
  });

  /* draw each area layer */
  DRAW_ORDER.forEach(function(d){
    var color=DEC_COLOR[d];
    ctx.beginPath();
    /* top edge L→R */
    for(var i=0;i<N;i++){
      var x=xOf(i), y=yOf(stacks[i][d+'_t']);
      i===0 ? ctx.moveTo(x,y) : ctx.lineTo(x,y);
    }
    /* bottom edge R→L */
    for(var i=N-1;i>=0;i--) ctx.lineTo(xOf(i), yOf(stacks[i][d+'_b']));
    ctx.closePath();
    ctx.fillStyle=color+'99';
    ctx.fill();
    /* edge stroke */
    ctx.beginPath();
    for(var i=0;i<N;i++){
      var x=xOf(i), y=yOf(stacks[i][d+'_t']);
      i===0 ? ctx.moveTo(x,y) : ctx.lineTo(x,y);
    }
    ctx.strokeStyle=color; ctx.lineWidth=1.5; ctx.stroke();
  });

  /* trust score line (right axis, 0–1 mapped to full CH) */
  var TC='#F97316';
  var hasAny=false;
  ctx.beginPath();
  for(var i=0;i<N;i++){
    if(!slots[i].total) continue;
    var x=xOf(i), y=PT+CH*(1-slots[i].trustScoreAvg);
    if(!hasAny){ ctx.moveTo(x,y); hasAny=true; } else ctx.lineTo(x,y);
  }
  if(hasAny){
    ctx.strokeStyle=TC; ctx.lineWidth=2.5; ctx.lineJoin='round'; ctx.stroke();
    ctx.fillStyle=TC;
    for(var i=0;i<N;i++){
      if(!slots[i].total) continue;
      ctx.beginPath();
      ctx.arc(xOf(i), PT+CH*(1-slots[i].trustScoreAvg), 3.5, 0, Math.PI*2);
      ctx.fill();
    }
  }
  /* right axis labels */
  ctx.fillStyle=TC; ctx.font='500 9px Inter'; ctx.textAlign='left';
  ['1.0','0.5','0.0'].forEach(function(lbl,i){ ctx.fillText(lbl, W-PR+6, PT+CH*(i*0.5)+4); });

  /* x-axis labels */
  ctx.fillStyle='#94A3B8'; ctx.font='400 9px Inter'; ctx.textAlign='center';
  var ticks=Math.min(6,N);
  for(var i=0;i<ticks;i++){
    var idx=Math.round(i*(N-1)/(ticks-1));
    var lbl=idx===N-1?'Now':new Date(slots[idx].hourBucket*3600000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',hour12:false});
    ctx.fillText(lbl, xOf(idx), H-4);
  }
}

/* ── gauge ── */
function drawGauge(metrics){
  var avgT=aggTrust(metrics);
  var canvas=$('gauge-canvas'); if(!canvas) return;
  var ctx=canvas.getContext('2d');
  var dpr=window.devicePixelRatio||1;
  var rect=canvas.getBoundingClientRect();
  var W=rect.width||240, H=rect.height||130;
  canvas.width=Math.round(W*dpr); canvas.height=Math.round(H*dpr);
  ctx.scale(dpr,dpr); ctx.clearRect(0,0,W,H);
  var cx=W/2, cy=H*0.88, r=Math.min(W*0.40,cy*0.94), LW=14;
  /* background arc — clockwise from π to 2π (=0) = top semicircle */
  ctx.beginPath(); ctx.arc(cx,cy,r,Math.PI,0,false);
  ctx.strokeStyle='#E2E8F0'; ctx.lineWidth=LW; ctx.lineCap='round'; ctx.stroke();
  if(avgT!==null){
    var endAngle=Math.PI+avgT*Math.PI;
    var grad=ctx.createLinearGradient(cx-r,cy,cx+r,cy);
    grad.addColorStop(0,'#DC2626'); grad.addColorStop(0.45,'#D97706'); grad.addColorStop(1,'#16A34A');
    ctx.beginPath(); ctx.arc(cx,cy,r,Math.PI,endAngle,false);
    ctx.strokeStyle=grad; ctx.lineWidth=LW; ctx.lineCap='round'; ctx.stroke();
    /* needle dot */
    ctx.beginPath(); ctx.arc(cx,cy,5,0,Math.PI*2);
    ctx.fillStyle=avgT>.7?'#16A34A':avgT>.4?'#D97706':'#DC2626'; ctx.fill();
    /* tick marks */
    [0,0.20,0.45,0.65,0.80,1].forEach(function(v){
      var a=Math.PI+v*Math.PI;
      ctx.beginPath();
      ctx.moveTo(cx+Math.cos(a)*(r-LW*0.9), cy+Math.sin(a)*(r-LW*0.9));
      ctx.lineTo(cx+Math.cos(a)*(r+5),       cy+Math.sin(a)*(r+5));
      ctx.strokeStyle='rgba(0,0,0,.2)'; ctx.lineWidth=1.5; ctx.stroke();
    });
    /* threshold labels */
    ctx.fillStyle='#94A3B8'; ctx.font='500 9px Inter'; ctx.textAlign='center';
    [[0.20,'0.20'],[0.45,'0.45'],[0.65,'0.65'],[0.80,'0.80']].forEach(function(pair){
      var a=Math.PI+pair[0]*Math.PI, rr=r+18;
      ctx.fillText(pair[1], cx+Math.cos(a)*rr, cy+Math.sin(a)*rr+3);
    });
  }
  /* update text */
  var gv=$('gauge-val'), gt=$('gauge-tier');
  if(avgT!==null){
    gv.textContent=avgT.toFixed(3);
    gv.style.color=avgT>.7?'#16A34A':avgT>.4?'#D97706':'#DC2626';
    if(gt){
      gt.textContent = avgT>.7?'Healthy':avgT>.4?'Moderate Risk':'High Risk';
      gt.className   = 'gauge-tier '+(avgT>.7?'tier-ok':avgT>.4?'tier-mid':'tier-bad');
    }
  } else {
    gv.textContent='—'; gv.style.color='';
    if(gt){ gt.textContent='No data yet'; gt.className='gauge-tier badge-off'; }
  }
}

/* ── traffic table ── */
function renderTraffic(metrics){
  var tbody=$('traffic-tbody'); if(!tbody) return;
  var sorted=metrics.slice().sort(function(a,b){ return b.hourBucket-a.hourBucket; });
  if(!sorted.length){ tbody.innerHTML='<tr><td colspan="9" class="empty">No data in this range.</td></tr>'; return; }
  var maxT=Math.max.apply(null,sorted.map(function(m){ return m.total; }))||1;
  tbody.innerHTML=sorted.map(function(m){
    var w=((m.total/maxT)*100).toFixed(0);
    return '<tr>'+
      '<td class="td-mono">'+fmtHour(m.hourBucket)+'</td>'+
      '<td class="td-r">'+fmt(m.total)+'</td>'+
      '<td class="td-r" style="color:#16A34A">'+fmt(m.decisions.ALLOW_FULL)+'</td>'+
      '<td class="td-r" style="color:#22C55E">'+fmt(m.decisions.ALLOW_PARTIAL)+'</td>'+
      '<td class="td-r" style="color:#D97706">'+fmt(m.decisions.REQUIRE_POW)+'</td>'+
      '<td class="td-r" style="color:#EA580C">'+fmt(m.decisions.RATE_LIMITED)+'</td>'+
      '<td class="td-r" style="color:#DC2626">'+fmt(m.decisions.DENY)+'</td>'+
      '<td class="td-r">'+(m.total?m.trustScoreAvg.toFixed(3):'—')+'</td>'+
      '<td><div class="mini-bar"><div class="mini-fill" style="width:'+w+'%"></div></div></td>'+
    '</tr>';
  }).join('');
}

/* ── config tab ── */
function renderConfig(){
  var T=CFG.thresholds, RL=CFG.rateLimits, FT=CFG.features;
  function row(k,v,sub){
    return '<div class="cfg-row">'+
      '<div><div class="cfg-key">'+k+'</div>'+(sub?'<div class="cfg-key-sub">'+sub+'</div>':'')+'</div>'+
      '<div class="cfg-val">'+v+'</div></div>';
  }
  html('cfg-thresholds',
    row('DENY below',T.deny.toFixed(2),'Requests below this are blocked immediately')+
    row('REQUIRE PoW below',T.partial.toFixed(2),'Sessions must solve proof-of-work')+
    row('ALLOW PARTIAL below',T.full.toFixed(2),'Tier-1 content only')+
    row('ALLOW FULL at/above',T.full.toFixed(2),'Full access + fast token refill')
  );
  html('cfg-ratelimits',
    row('Trusted capacity',RL.trustedCapacity+' tokens','Max bucket size for trusted sessions')+
    row('Untrusted capacity',RL.untrustedCapacity+' tokens','Max bucket for new / low-trust sessions')+
    row('Trusted refill',RL.trustedRefillRate+' /s','Token refill rate at T=1.0')+
    row('Untrusted refill',RL.untrustedRefillRate+' /s','Token refill rate at T=0')+
    row('Standard cost',RL.standardCost+' token','Cost per normal endpoint request')+
    row('High-value cost',RL.highValueCost+' tokens','Cost for high-value endpoints')
  );
  function feat(label,on,sub){
    return '<div class="cfg-row">'+
      '<div><div class="cfg-key">'+label+'</div>'+(sub?'<div class="cfg-key-sub">'+sub+'</div>':'')+'</div>'+
      '<span class="badge '+(on?'badge-on':'badge-off')+'">'+(on?'Enabled':'Disabled')+'</span></div>';
  }
  html('cfg-features',
    feat('ML Scoring',FT.ml, FT.ml?(FT.mlUrl+' \u00b7 blend '+Math.round(FT.mlBlendWeight*100)+'%'):null)+
    feat('Federation',FT.federation, FT.federation&&FT.federationPartners.length?FT.federationPartners.join(', '):null)+
    feat('Verified Bots allowlist',FT.verifiedBots,'Googlebot, GPTBot, ClaudeBot, etc.')+
    feat('Debug mode',FT.debug,'Adds debugInfo to pipeline result')
  );
  var paths=FT.highValuePaths;
  html('cfg-paths', paths.length
    ? paths.map(function(p){ return '<div class="cfg-row"><span class="cfg-val" style="font-size:12px">'+p+'</span></div>'; }).join('')
    : '<div class="empty" style="padding:32px 24px">No high-value paths configured.</div>'
  );
  drawRuler();
}

/* ── threshold ruler ── */
function drawRuler(){
  var canvas=$('ruler-canvas'); if(!canvas) return;
  var ctx=canvas.getContext('2d');
  var T=CFG.thresholds;
  var dpr=window.devicePixelRatio||1;
  var rect=canvas.getBoundingClientRect();
  var W=rect.width||600, H=72;
  canvas.width=Math.round(W*dpr); canvas.height=Math.round(H*dpr);
  ctx.scale(dpr,dpr); ctx.clearRect(0,0,W,H);
  var BH=28, BY=20, r=5;
  function xv(v){ return v*W; }
  var zones=[
    {from:0,to:T.deny,color:'#FCA5A5',label:'DENY'},
    {from:T.deny,to:T.partial,color:'#FCD34D',label:'REQUIRE POW'},
    {from:T.partial,to:T.full,color:'#86EFAC',label:'ALLOW PARTIAL'},
    {from:T.full,to:1,color:'#4ADE80',label:'ALLOW FULL'},
  ];
  zones.forEach(function(z,i){
    var x1=xv(z.from), x2=xv(z.to), w2=x2-x1;
    ctx.fillStyle=z.color;
    if(i===0){
      ctx.beginPath();
      ctx.moveTo(x1+r,BY); ctx.lineTo(x2,BY); ctx.lineTo(x2,BY+BH); ctx.lineTo(x1+r,BY+BH);
      ctx.arcTo(x1,BY+BH,x1,BY+BH-r,r); ctx.lineTo(x1,BY+r); ctx.arcTo(x1,BY,x1+r,BY,r);
      ctx.closePath(); ctx.fill();
    } else if(i===zones.length-1){
      ctx.beginPath();
      ctx.moveTo(x1,BY); ctx.lineTo(x2-r,BY); ctx.arcTo(x2,BY,x2,BY+r,r);
      ctx.lineTo(x2,BY+BH-r); ctx.arcTo(x2,BY+BH,x2-r,BY+BH,r); ctx.lineTo(x1,BY+BH);
      ctx.closePath(); ctx.fill();
    } else {
      ctx.fillRect(x1,BY,w2,BH);
    }
    if(w2>70){
      ctx.fillStyle='rgba(0,0,0,.45)'; ctx.font='600 10px Inter'; ctx.textAlign='center';
      ctx.fillText(z.label, (x1+x2)/2, BY+BH/2+4);
    }
  });
  [T.deny,T.partial,T.full].forEach(function(v){
    var x=xv(v);
    ctx.beginPath(); ctx.moveTo(x,BY-5); ctx.lineTo(x,BY+BH+5);
    ctx.strokeStyle='rgba(0,0,0,.25)'; ctx.lineWidth=1.5; ctx.stroke();
    ctx.fillStyle='#64748B'; ctx.font='500 9px Inter'; ctx.textAlign='center';
    ctx.fillText(v.toFixed(2), x, BY-8);
  });
  ctx.fillStyle='#94A3B8'; ctx.font='500 9px Inter';
  ctx.textAlign='left';  ctx.fillText('0.00', 2,  BY-8);
  ctx.textAlign='right'; ctx.fillText('1.00', W-2, BY-8);
  /* zone labels row */
  var lbl=$('ruler-zone-labels');
  if(lbl) lbl.innerHTML=zones.map(function(z){
    return '<div class="rzl" style="width:'+(z.to-z.from)*100+'%;color:#64748B">'+z.from.toFixed(2)+'\u2013'+z.to.toFixed(2)+'</div>';
  }).join('');
}

/* ── resize ── */
var _rt;
window.addEventListener('resize', function(){
  clearTimeout(_rt);
  _rt=setTimeout(function(){
    if(_data){ drawChart(_data); drawGauge(_data); }
    if(_tab==='config') drawRuler();
  },150);
});

/* ── init ── */
refresh();
setInterval(refresh, INTERVAL);
renderConfig();

})();
</script>
</body>
</html>`
}
