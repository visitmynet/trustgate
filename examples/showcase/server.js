import express from 'express'
import { trustgate } from '@trustgate/server/express'

const app = express()
app.use(express.json())

// ── Article data ──────────────────────────────────────────────────────────────
const ARTICLES = [
  {
    slug: 'ai-agents-cryptographic-identity',
    title: 'Why AI Agents Need Cryptographic Identity',
    excerpt: 'As AI agents proliferate across the web, the old playbook of IP reputation and heuristic fingerprinting is collapsing under the weight of scale.',
    date: 'March 8, 2025',
    readTime: '6 min',
    tag: 'Security',
    content: `
      <p>The web was built for humans. Every assumption baked into its infrastructure — rate limiting by IP, browser fingerprinting, CAPTCHA challenges — assumes a human on one end and a server on the other. That model is breaking down fast.</p>
      <p>Today, a meaningful fraction of web traffic originates from AI agents: retrieval pipelines scraping content for RAG systems, autonomous agents executing multi-step tasks, LLM orchestrators calling APIs on behalf of users. These agents are legitimate actors. They should be able to identify themselves, carry reputation across sessions, and be treated differently from malicious scrapers running on the same infrastructure.</p>
      <h2>The problem with IP reputation</h2>
      <p>IP-based blocking is trivially defeated by residential proxy networks. A sophisticated scraping operation can cycle through millions of residential IPs, each appearing completely clean to any reputation database. Blocking by IP is an arms race the defender always loses.</p>
      <p>What we need is identity that travels with the agent — not the network path it happens to be routing through. Ed25519 keypairs, generated once and stored persistently, give agents a stable cryptographic identity that's computationally expensive to fake and free to verify.</p>
      <h2>Behavioral signals fill the gaps</h2>
      <p>Cryptographic identity proves <em>who</em> is making a request. Behavioral signals prove <em>what kind of entity</em> is making it. Mouse entropy, keystroke timing, scroll patterns — these signals are trivial for a browser running human interaction to produce authentically, and expensive for a bot to simulate convincingly at scale.</p>
      <p>The key insight is combining both: a session that has a verified Ed25519 identity <em>and</em> exhibits consistent human behavioral patterns earns a high trust score and full access. A session with a valid key but robotic behavior earns a lower score and faces challenges or rate limits. A session with no key at all is treated with minimum trust.</p>
      <h2>What this looks like in practice</h2>
      <p>On every page load, the browser SDK generates or retrieves a persistent Ed25519 keypair from IndexedDB. Every outbound fetch request is signed: the signature covers the site key, path, a fresh nonce, and a millisecond timestamp. The server verifies the signature, checks the nonce hasn't been replayed, looks up the session, and scores the request against nine behavioral features in under three milliseconds.</p>
      <p>The result: legitimate users and verified AI agents get full access. Malicious scrapers cycling IPs face PoW challenges that cost compute proportional to their distrust score. And the whole system runs on infrastructure you already have — Redis and Node.js.</p>
    `,
  },
  {
    slug: 'captcha-hidden-cost',
    title: 'The Hidden Cost of CAPTCHAs at Scale',
    excerpt: 'CAPTCHAs cost the average e-commerce site between 2% and 5% of completed conversions. At scale, that\'s a number that demands a reckoning.',
    date: 'March 5, 2025',
    readTime: '5 min',
    tag: 'Product',
    content: `
      <p>The average CAPTCHA takes 3.2 seconds to complete. That's not a UX annoyance — it's a measurable revenue event, repeated millions of times a day across the web.</p>
      <p>Cloudflare's data on CAPTCHA abandonment rates puts the number at 8–12% of users who encounter a CAPTCHA challenge. On a checkout flow with 100,000 daily users and a $60 average order value, a 10% abandonment rate on CAPTCHA challenges costs roughly $60,000 per day — assuming challenges appear on 10% of requests, and half of those are legitimate users.</p>
      <h2>The math gets worse</h2>
      <p>Those numbers assume your CAPTCHA is accurately targeting bots. In practice, modern bot operators use CAPTCHA-solving services (typically $0.50–$2 per thousand solves) that route challenges to human workers in low-wage economies. A sufficiently motivated adversary will beat your CAPTCHA; you're only filtering the unsophisticated ones.</p>
      <p>So you're paying a tax on your legitimate users to stop a threat that's actually being solved around you. The cost is real and distributed across millions of small friction events. The protection is partial at best.</p>
      <h2>What a better model looks like</h2>
      <p>The core problem with CAPTCHAs is that they're a binary, reactive check applied at the moment of suspicion. A better model operates continuously, building a probabilistic trust score based on how the session has behaved over time.</p>
      <p>A user who's been on the site for 45 seconds, scrolled through three pages, moved the mouse in patterns consistent with reading, and has a clean session history should never see a CAPTCHA. A session that appeared 200 milliseconds ago, has made 40 API calls, and has a fingerprint shared by 300 other sessions in the last hour should face strong verification immediately.</p>
      <p>Proof-of-Work challenges — the cryptographic kind, not the "identify the fire hydrant" kind — can serve as the friction layer when needed. They're invisible to users on fast machines, impose real compute cost on bot operators running at scale, and adjust their difficulty automatically based on session trust. No images of crosswalks required.</p>
    `,
  },
  {
    slug: 'redis-trust-engine',
    title: 'Redis as a Trust Engine',
    excerpt: 'Redis isn\'t just a cache. The right combination of SET NX, sorted sets, and atomic Lua scripts turns it into the backbone of a real-time trust system.',
    date: 'February 28, 2025',
    readTime: '7 min',
    tag: 'Engineering',
    content: `
      <p>When most engineers think of Redis, they think caching. Store a computed value, set a TTL, retrieve it later. But Redis's real superpower is its atomic command execution model — every command runs in a single-threaded event loop, making it uniquely suited for problems that require race-free state updates across multiple concurrent processes.</p>
      <p>Building a trust system requires exactly that. You need to consume nonces exactly once, update token buckets atomically, and cluster fingerprints without double-counting. Let's look at how each Redis primitive maps to a trust primitive.</p>
      <h2>Nonce replay prevention with SET NX</h2>
      <p>A replay attack works by capturing a valid signed request and re-submitting it. To prevent this, every request carries a nonce — a random value that can only be used once. The server needs to guarantee it processes each nonce at most once, even under concurrent load from multiple server instances.</p>
      <p>Redis SET NX (set if not exists) with a TTL solves this atomically: <code>SET nonce:{value} 1 NX PX 30000</code>. If the nonce is already present, the command returns 0 and the request is rejected. If it's new, the command returns 1 and the nonce is consumed. No locks, no race conditions — the underlying guarantee comes from Redis's single-threaded execution.</p>
      <h2>Token buckets with Lua scripts</h2>
      <p>Rate limiting via token buckets requires an atomic read-modify-write: read the current token count, refill based on elapsed time, consume the requested tokens, write back. If you do this with three separate Redis commands, a race condition between two concurrent requests can cause both to see enough tokens even when combined they'd exceed the limit.</p>
      <p>The solution is a Lua script that runs atomically inside Redis: load current state, compute refill based on millisecond timestamp, consume tokens, return remaining. The script executes as a single Redis command — no other command can interleave with it. This gives you precise rate limiting across a horizontally-scaled fleet of servers with a single Redis instance as the source of truth.</p>
      <h2>Cluster tracking with HyperLogLog and sorted sets</h2>
      <p>Detecting when many sessions share similar fingerprints requires counting distinct fingerprint values per cluster, with recency weighting. Redis sorted sets (ZADD with score = timestamp) give you a time-weighted cluster membership list. HyperLogLog gives you cardinality estimates in constant memory. Combined, you can detect a cluster of 400 sessions that all appeared in the last 10 minutes — a strong bot signal — with sub-millisecond latency and a few kilobytes of memory.</p>
    `,
  },
  {
    slug: 'self-hosting-2025',
    title: 'Self-Hosting in 2025: The Case for Owning Your Stack',
    excerpt: 'The pendulum is swinging back. After a decade of "just use the managed service," engineers are rediscovering that ownership has compounding returns.',
    date: 'February 22, 2025',
    readTime: '5 min',
    tag: 'Infrastructure',
    content: `
      <p>There was a period — roughly 2012 to 2020 — when the answer to almost every infrastructure question was "use the managed service." Don't run your own database; use RDS. Don't run your own cache; use ElastiCache. Don't run your own queue; use SQS. The argument was operational simplicity, and it was largely correct for teams without dedicated infrastructure engineers.</p>
      <p>That era isn't over, but it's being reconsidered. The reasons are compounding: managed service pricing has become increasingly aggressive at scale, data sovereignty requirements are tightening, and the tooling for self-hosting has dramatically matured.</p>
      <h2>The cost math has changed</h2>
      <p>A managed Redis instance at 50GB with multi-AZ replication costs roughly $800/month on AWS ElastiCache. A Hetzner VPS with 64GB RAM and 2TB NVMe runs $50/month and can host Redis, your application, and a Postgres instance. The performance characteristics are comparable for most workloads. The price difference is an order of magnitude.</p>
      <p>This matters most for data that doesn't need to be close to AWS services — session state, cache, rate limit buckets, behavioral signals. All of this can live on infrastructure you control, in a region you choose, with egress costs that are close to zero.</p>
      <h2>Operational complexity is no longer the barrier it was</h2>
      <p>The honest argument against self-hosting in 2015 was operational burden: backups, failover, monitoring, patching. That burden has decreased substantially. Modern Linux distributions with unattended upgrades handle security patching. Kamal and similar tools make zero-downtime deployments as simple as a single command. Restic makes offsite backups a cron job. Redis Sentinel provides automatic failover with minimal configuration.</p>
      <p>What remains is the organizational decision: do you want a team that understands its infrastructure, or a team that knows which managed service to blame when things break? For engineering organizations that care about reliability and cost, the answer is increasingly the former.</p>
    `,
  },
  {
    slug: 'behavioral-biometrics-ethics',
    title: 'Behavioral Biometrics Without the Creep Factor',
    excerpt: 'The line between security signal and surveillance is thinner than most engineers realize. Here\'s how to stay on the right side of it.',
    date: 'February 15, 2025',
    readTime: '6 min',
    tag: 'Privacy',
    content: `
      <p>Behavioral biometrics — using the way people interact with devices to verify their identity — has a reputation problem. The legitimate security use case is real: mouse movement entropy, keystroke timing, and scroll patterns are genuinely hard for bots to fake convincingly. But the same signals that distinguish a human from a script can also distinguish one human from another, enabling persistent cross-session tracking without cookies.</p>
      <p>This dual-use nature means the ethics of behavioral biometrics depend almost entirely on <em>how</em> the signals are used, not on the signals themselves.</p>
      <h2>Aggregation, not identification</h2>
      <p>The ethical constraint is the purpose of the signal. Using behavioral patterns to answer "is this session consistent with human interaction?" is security. Using the same patterns to answer "is this the same human as last week?" is surveillance. The technical difference is subtle but implementable.</p>
      <p>A well-designed system computes behavioral features once per session, feeds them into a trust model, and discards the raw signals. It never stores mouse coordinates, keystroke sequences, or scroll position history — only the derived statistical features (entropy, coefficient of variation, jerk mean). Those features can't be reversed to reconstruct raw behavior, and they're not unique enough to function as identifiers.</p>
      <h2>Transparency as a design principle</h2>
      <p>The other axis is transparency. Behavioral signals collected without disclosure are a privacy violation under most reasonable interpretations of GDPR and CCPA, regardless of whether they're used for security or tracking. Signals disclosed in a privacy policy, used only for the stated security purpose, and processed entirely server-side without third-party sharing occupy much cleaner legal and ethical ground.</p>
      <p>Self-hosting is relevant here: when behavioral signals are processed on your own infrastructure and never transmitted to a third party, you have complete control over what's stored, for how long, and who can access it. That's a materially different situation from using a SaaS behavioral analytics vendor whose data practices you're trusting by proxy.</p>
      <h2>The right mental model</h2>
      <p>Think of behavioral signals as you'd think of a bouncer's intuition at a venue: useful for making decisions in the moment, not for building a dossier. Collect what you need, make a decision, discard the raw material. The security benefit is in the decision, not the archive.</p>
    `,
  },
]

// ── Ring buffer for live feed ──────────────────────────────────────────────────
const recentRequests = []
function pushRecent(entry) {
  recentRequests.unshift(entry)
  if (recentRequests.length > 40) recentRequests.pop()
}

// ── Demo API routes (before TrustGate so SDK doesn't sign them) ───────────────
app.get('/api/trust', (req, res) => {
  res.json({ score: req.trustgate?.trustScore ?? 0.1, decision: req.trustgate?.decision ?? 'ALLOW_PARTIAL' })
})
app.get('/api/recent', (_req, res) => {
  res.json({ requests: recentRequests.slice(0, 20) })
})

// ── TrustGate middleware ───────────────────────────────────────────────────────
app.use(trustgate({
  siteKey:        process.env.TG_SITE_KEY ?? 'tg_showcase_site_key',
  redisUrl:       process.env.REDIS_URL   ?? 'redis://localhost:6379',
  highValuePaths: ['/api/protected'],
  dashboard:      { enabled: true, path: '/trustgate', auth: { user: 'admin', pass: 'changeme' } },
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

// ── Static ────────────────────────────────────────────────────────────────────
app.get('/tg.min.js', (_req, res) => {
  res.sendFile('node_modules/@trustgate/client/dist/tg.min.js', { root: '.' })
})

// ── Pages ─────────────────────────────────────────────────────────────────────
app.get('/', (_req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8')
  res.send(buildHome())
})

app.get('/articles/:slug', (req, res) => {
  const article = ARTICLES.find(a => a.slug === req.params.slug)
  if (!article) return res.status(404).send(build404())
  res.setHeader('Content-Type', 'text/html; charset=utf-8')
  res.send(buildArticle(article))
})

app.get('/about', (_req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8')
  res.send(buildAbout())
})

app.listen(3001, () => {
  console.log('\n  Showcase: http://localhost:3001')
  console.log('  Dashboard: http://localhost:3001/trustgate  (admin / changeme)\n')
})

// ─────────────────────────────────────────────────────────────────────────────

function shell(title, body, active) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} — Meridian</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Lora:ital,wght@0,400;0,600;1,400&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{-webkit-font-smoothing:antialiased;scroll-behavior:smooth}
body{font-family:'Inter',-apple-system,BlinkMacSystemFont,sans-serif;background:#fafaf9;color:#1c1917;line-height:1.6}
a{text-decoration:none;color:inherit}
img{max-width:100%;display:block}

/* NAV */
nav{
  position:sticky;top:0;z-index:50;
  background:rgba(250,250,249,.92);border-bottom:1px solid #e7e5e4;
  backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);
}
.nav-inner{
  max-width:1100px;margin:0 auto;padding:0 24px;
  height:56px;display:flex;align-items:center;gap:24px;
}
.nav-logo{font-size:17px;font-weight:800;letter-spacing:-.03em;color:#1c1917}
.nav-logo span{color:#f97316}
.nav-links{display:flex;align-items:center;gap:20px;margin-left:auto}
.nav-links a{font-size:13px;font-weight:500;color:#78716c;transition:color .15s}
.nav-links a:hover,.nav-links a.active{color:#1c1917}
.trust-badge{
  display:flex;align-items:center;gap:6px;
  padding:4px 10px;border-radius:999px;
  border:1px solid #e7e5e4;background:#fff;
  font-size:11px;font-weight:600;color:#78716c;
  transition:all .3s;
}
.trust-dot{width:6px;height:6px;border-radius:50%;background:#d6d3d1;transition:background .5s}
#trust-score-nav{font-family:'JetBrains Mono',monospace;font-size:11px;transition:color .5s}
.dash-link{
  display:inline-flex;align-items:center;gap:5px;
  padding:6px 12px;border-radius:6px;
  background:#f97316;color:#fff!important;
  font-size:12px;font-weight:600;transition:background .15s;
}
.dash-link:hover{background:#ea580c!important}
.dash-link svg{width:11px;height:11px}

/* LAYOUT */
.container{max-width:1100px;margin:0 auto;padding:0 24px}
.article-container{max-width:680px;margin:0 auto;padding:0 24px}

/* HOME HERO */
.home-hero{padding:64px 24px 48px;text-align:center;max-width:720px;margin:0 auto}
.home-kicker{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:#f97316;margin-bottom:16px}
.home-title{font-family:'Lora',Georgia,serif;font-size:clamp(32px,4vw,52px);font-weight:600;letter-spacing:-.02em;line-height:1.15;color:#1c1917;margin-bottom:20px}
.home-sub{font-size:16px;line-height:1.7;color:#78716c;max-width:500px;margin:0 auto 40px}

/* ARTICLE GRID */
.article-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:2px;margin:0 -1px}
@media(max-width:900px){.article-grid{grid-template-columns:1fr 1fr}}
@media(max-width:580px){.article-grid{grid-template-columns:1fr}}
.article-card{
  background:#fff;border:1px solid #e7e5e4;
  padding:28px;transition:border-color .2s,box-shadow .2s;
}
.article-card:hover{border-color:#d6d3d1;box-shadow:0 4px 24px rgba(0,0,0,.06)}
.card-tag{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:#f97316;margin-bottom:12px}
.card-title{font-family:'Lora',Georgia,serif;font-size:18px;font-weight:600;line-height:1.3;letter-spacing:-.01em;color:#1c1917;margin-bottom:10px;transition:color .15s}
.article-card:hover .card-title{color:#f97316}
.card-excerpt{font-size:13px;line-height:1.7;color:#78716c;margin-bottom:20px}
.card-meta{display:flex;align-items:center;gap:8px;font-size:11px;color:#a8a29e;font-weight:500}
.card-dot{width:3px;height:3px;border-radius:50%;background:#d6d3d1}

/* DIVIDER */
.divider{height:1px;background:#e7e5e4;margin:48px 0}

/* TRUST FEED */
.feed-section{background:#fff;border-top:1px solid #e7e5e4;padding:48px 0}
.feed-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:24px}
.feed-title{font-size:14px;font-weight:700;letter-spacing:-.01em}
.feed-live{display:flex;align-items:center;gap:6px;font-size:11px;font-weight:600;color:#22c55e}
.feed-live-dot{width:5px;height:5px;border-radius:50%;background:#22c55e;animation:blink 2s infinite}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.25}}
.feed-sub{font-size:12px;color:#a8a29e;margin-top:2px}
.feed-tbl{width:100%;border-collapse:collapse;font-size:12px}
.feed-tbl th{text-align:left;font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:#a8a29e;padding:0 12px 10px;border-bottom:1px solid #e7e5e4}
.feed-tbl td{padding:10px 12px;border-bottom:1px solid #f5f5f4;vertical-align:middle;font-variant-numeric:tabular-nums}
.feed-tbl tr:last-child td{border-bottom:none}
.feed-tbl tr{transition:background .1s}
.feed-tbl tr:hover td{background:#fafaf9}
.feed-new td{animation:rowIn .35s ease}
@keyframes rowIn{from{opacity:0;transform:translateY(-3px)}to{opacity:1;transform:none}}
.dec-pill{display:inline-flex;align-items:center;font-size:10px;font-weight:700;padding:2px 7px;border-radius:3px}
.path-c{font-family:'JetBrains Mono',monospace;font-size:11px;color:#78716c}
.score-c{font-family:'JetBrains Mono',monospace;font-size:11px;font-weight:700}
.ts-c{font-size:11px;color:#a8a29e}
.sid-c{font-family:'JetBrains Mono',monospace;font-size:10px;color:#a8a29e}
.empty-feed{text-align:center;padding:40px;font-size:13px;color:#a8a29e}

/* ARTICLE PAGE */
.article-hero{padding:56px 24px 40px;border-bottom:1px solid #e7e5e4}
.article-tag{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.1em;color:#f97316;margin-bottom:16px}
.article-title{font-family:'Lora',Georgia,serif;font-size:clamp(28px,4vw,46px);font-weight:600;letter-spacing:-.02em;line-height:1.15;color:#1c1917;margin-bottom:20px}
.article-meta{display:flex;align-items:center;gap:8px;font-size:12px;color:#a8a29e;font-weight:500}

.article-body{padding:48px 0 64px;color:#1c1917}
.article-body p{font-family:'Lora',Georgia,serif;font-size:18px;line-height:1.85;color:#292524;margin-bottom:24px}
.article-body h2{font-size:22px;font-weight:700;letter-spacing:-.02em;color:#1c1917;margin:40px 0 16px}
.article-body code{font-family:'JetBrains Mono',monospace;font-size:14px;background:#f5f5f4;padding:2px 6px;border-radius:4px;color:#c2410c}

.back-link{display:inline-flex;align-items:center;gap:6px;font-size:13px;font-weight:500;color:#78716c;margin-bottom:32px;transition:color .15s}
.back-link:hover{color:#1c1917}
.back-link svg{width:14px;height:14px}

/* MORE ARTICLES */
.more-section{border-top:1px solid #e7e5e4;padding:48px 0}
.more-title{font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:#a8a29e;margin-bottom:24px}
.more-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:580px){.more-grid{grid-template-columns:1fr}}
.more-card{border:1px solid #e7e5e4;border-radius:8px;padding:20px;transition:border-color .15s}
.more-card:hover{border-color:#f97316}
.more-card .card-tag{margin-bottom:8px}
.more-card .card-title{font-size:15px;margin-bottom:0}

/* ABOUT */
.about-hero{padding:64px 24px 48px}
.about-title{font-family:'Lora',Georgia,serif;font-size:clamp(28px,3.5vw,42px);font-weight:600;letter-spacing:-.02em;line-height:1.2;color:#1c1917;margin-bottom:20px;max-width:600px}
.about-body p{font-family:'Lora',Georgia,serif;font-size:17px;line-height:1.85;color:#292524;margin-bottom:20px;max-width:640px}
.about-badge{
  display:inline-flex;align-items:center;gap:8px;
  margin-top:32px;padding:12px 20px;
  background:#fff;border:1px solid #e7e5e4;border-radius:8px;
  font-size:13px;font-weight:600;color:#1c1917;
}
.about-badge svg{color:#f97316;width:16px;height:16px}

/* FOOTER */
footer{border-top:1px solid #e7e5e4;padding:32px 24px}
.foot-inner{max-width:1100px;margin:0 auto;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:16px}
.foot-logo{font-size:14px;font-weight:800;letter-spacing:-.02em;color:#a8a29e}
.foot-logo span{color:#f97316}
.foot-links{display:flex;gap:20px}
.foot-links a{font-size:12px;color:#a8a29e;transition:color .15s}
.foot-links a:hover{color:#78716c}
.foot-tg{display:flex;align-items:center;gap:6px;font-size:11px;color:#a8a29e}
.foot-tg svg{color:#f97316;width:13px;height:13px}
</style>
</head>
<body>

<nav>
  <div class="nav-inner">
    <a href="/" class="nav-logo">Meridi<span>a</span>n</a>
    <div class="nav-links">
      <a href="/" class="${active === 'home' ? 'active' : ''}">Articles</a>
      <a href="/about" class="${active === 'about' ? 'active' : ''}">About</a>
      <div class="trust-badge">
        <span class="trust-dot" id="trust-dot-nav"></span>
        <span id="trust-score-nav">—</span>
      </div>
      <a href="/trustgate" class="dash-link">
        Dashboard
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="m9 18 6-6-6-6"/></svg>
      </a>
    </div>
  </div>
</nav>

${body}

<footer>
  <div class="foot-inner">
    <div class="foot-logo">Meridi<span>a</span>n</div>
    <div class="foot-links">
      <a href="/">Articles</a>
      <a href="/about">About</a>
      <a href="/trustgate">Dashboard</a>
    </div>
    <div class="foot-tg">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2 3 6.5V11c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V6.5L12 2z"/></svg>
      Protected by TrustGate
    </div>
  </div>
</footer>

<script src="/tg.min.js" data-site-key="tg_showcase_site_key" data-api="/api/trustgate" data-debug="true"></script>
<script>
(function() {
  'use strict';
  var C = {
    ALLOW_FULL:    { bg:'rgba(34,197,94,.12)',  text:'#16a34a', label:'Allow Full'    },
    ALLOW_PARTIAL: { bg:'rgba(34,197,94,.07)',  text:'#4ade80', label:'Allow Partial' },
    REQUIRE_POW:   { bg:'rgba(234,179,8,.10)',  text:'#ca8a04', label:'Require PoW'   },
    RATE_LIMITED:  { bg:'rgba(249,115,22,.10)', text:'#ea580c', label:'Rate Limited'  },
    DENY:          { bg:'rgba(239,68,68,.10)',  text:'#dc2626', label:'Deny'          },
    UNKNOWN:       { bg:'rgba(161,161,170,.08)',text:'#9ca3af', label:'—'             },
  };

  function scoreColor(s) { return s > .7 ? '#16a34a' : s > .4 ? '#ca8a04' : s > 0 ? '#dc2626' : '#9ca3af'; }
  function timeAgo(ts) {
    var sec = Math.floor((Date.now()-ts)/1000);
    if(sec<5) return 'just now'; if(sec<60) return sec+'s ago';
    return Math.floor(sec/60)+'m ago';
  }
  function pill(d) {
    var ci=C[d]||C.UNKNOWN;
    return '<span class="dec-pill" style="background:'+ci.bg+';color:'+ci.text+'">'+ci.label+'</span>';
  }

  /* Trust badge in nav */
  function updateNavBadge() {
    fetch('/api/trust').then(function(r){return r.json();}).then(function(d) {
      var s = d.score || 0;
      var dot = document.getElementById('trust-dot-nav');
      var score = document.getElementById('trust-score-nav');
      if(dot) dot.style.background = scoreColor(s);
      if(score) { score.textContent = s.toFixed(3); score.style.color = scoreColor(s); }
    }).catch(function(){});
  }

  /* Live feed on home page */
  var seenIds = new Set();
  function updateFeed() {
    var tbody = document.getElementById('feed-body');
    if(!tbody) return;
    fetch('/api/recent').then(function(r){return r.json();}).then(function(d) {
      var reqs = d.requests || [];
      var empty = document.getElementById('feed-empty');
      var tbl = document.getElementById('feed-tbl');
      if(reqs.length===0){
        if(empty) empty.style.display='';
        if(tbl) tbl.style.display='none';
        return;
      }
      if(empty) empty.style.display='none';
      if(tbl) tbl.style.display='';
      var rows=''; var hasNew=false;
      reqs.forEach(function(r) {
        var id=r.ts+r.sessionId; var isNew=!seenIds.has(id); seenIds.add(id);
        rows+='<tr'+(isNew?' class="feed-new"':'')+'>'+
          '<td class="ts-c">'+timeAgo(r.ts)+'</td>'+
          '<td class="path-c">'+(r.path||'/')+'</td>'+
          '<td class="score-c" style="color:'+scoreColor(r.trustScore)+'">'+(r.trustScore!=null?r.trustScore.toFixed(3):'—')+'</td>'+
          '<td>'+pill(r.decision)+'</td>'+
          '<td class="sid-c">'+(r.sessionId||'—')+'</td>'+
          '</tr>';
        if(isNew) hasNew=true;
      });
      if(hasNew||tbody.innerHTML==='') tbody.innerHTML=rows;
    }).catch(function(){});
  }

  updateNavBadge();
  setInterval(updateNavBadge, 5000);
  updateFeed();
  setInterval(updateFeed, 3000);
})();
</script>
</body>
</html>`
}

// ─────────────────────────────────────────────────────────────────────────────

function buildHome() {
  const cards = ARTICLES.map(a => `
    <a href="/articles/${a.slug}" class="article-card">
      <div class="card-tag">${a.tag}</div>
      <div class="card-title">${a.title}</div>
      <div class="card-excerpt">${a.excerpt}</div>
      <div class="card-meta">
        <span>${a.date}</span>
        <span class="card-dot"></span>
        <span>${a.readTime} read</span>
      </div>
    </a>`).join('')

  const body = `
<div style="padding:0 0 64px">
  <div class="home-hero">
    <div class="home-kicker">Engineering &amp; Infrastructure</div>
    <h1 class="home-title">Ideas at the edge of what's possible.</h1>
    <p class="home-sub">Long-form writing on security, distributed systems, and the infrastructure decisions that compound.</p>
  </div>

  <div class="container">
    <div class="article-grid">${cards}</div>
  </div>

  <div class="divider" style="margin:48px 24px"></div>

  <!-- Live TrustGate feed -->
  <div class="feed-section">
    <div class="container">
      <div class="feed-header">
        <div>
          <div class="feed-title">Live TrustGate Feed</div>
          <div class="feed-sub">Every request through the trust pipeline — scored in real time</div>
        </div>
        <div class="feed-live"><span class="feed-live-dot"></span> Streaming</div>
      </div>
      <div id="feed-empty" class="empty-feed">Browse the site to generate pipeline traffic.</div>
      <table class="feed-tbl" id="feed-tbl" style="display:none">
        <thead><tr><th>Time</th><th>Path</th><th>Score</th><th>Decision</th><th>Session</th></tr></thead>
        <tbody id="feed-body"></tbody>
      </table>
    </div>
  </div>
</div>`

  return shell('Engineering &amp; Infrastructure', body, 'home')
}

// ─────────────────────────────────────────────────────────────────────────────

function buildArticle(article) {
  const more = ARTICLES.filter(a => a.slug !== article.slug).slice(0, 2)
  const moreCards = more.map(a => `
    <a href="/articles/${a.slug}" class="more-card">
      <div class="card-tag">${a.tag}</div>
      <div class="card-title">${a.title}</div>
    </a>`).join('')

  const body = `
<div class="article-hero">
  <div class="article-container">
    <a href="/" class="back-link">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m15 18-6-6 6-6"/></svg>
      All articles
    </a>
    <div class="article-tag">${article.tag}</div>
    <h1 class="article-title">${article.title}</h1>
    <div class="article-meta">
      <span>${article.date}</span>
      <span class="card-dot"></span>
      <span>${article.readTime} read</span>
    </div>
  </div>
</div>
<div class="article-container">
  <div class="article-body">${article.content}</div>
  <div class="more-section">
    <div class="more-title">More articles</div>
    <div class="more-grid">${moreCards}</div>
  </div>
</div>`

  return shell(article.title, body, '')
}

// ─────────────────────────────────────────────────────────────────────────────

function buildAbout() {
  const body = `
<div class="article-container">
  <div class="about-hero">
    <h1 class="about-title">A publication about the systems that matter.</h1>
    <div class="about-body">
      <p>Meridian is a showcase for TrustGate — an open-source trust layer that distinguishes legitimate AI agents from malicious bots using cryptographic identity and behavioral biometrics.</p>
      <p>Every request to this site passes through the TrustGate pipeline. The live feed on the home page shows real pipeline decisions in real time. The dashboard at <a href="/trustgate" style="color:#f97316;font-style:normal">/trustgate</a> shows full metrics, traffic analysis, and configuration.</p>
      <p>This site exists to demonstrate what a TrustGate-protected application looks like from both the user's perspective (invisible, zero friction) and the operator's perspective (full visibility into trust scores, decisions, and session behavior).</p>
      <div class="about-badge">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2 3 6.5V11c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V6.5L12 2z"/></svg>
        Protected by TrustGate — self-hosted, zero egress
      </div>
    </div>
  </div>
</div>`

  return shell('About', body, 'about')
}

// ─────────────────────────────────────────────────────────────────────────────

function build404() {
  return shell('Not found', `
<div class="article-container" style="padding:80px 24px;text-align:center">
  <div style="font-size:48px;font-weight:900;color:#e7e5e4;margin-bottom:16px">404</div>
  <div style="font-size:16px;color:#78716c;margin-bottom:24px">This article doesn't exist.</div>
  <a href="/" style="color:#f97316;font-weight:600;font-size:14px">← Back to articles</a>
</div>`, '')
}
