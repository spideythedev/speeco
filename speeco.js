// ============================================================
// speeco-worker.js – Deploy directly in Cloudflare Dashboard
// ============================================================

// ---------- Lightweight Hono clone (no external deps) ----------
class Hono {
  constructor() { this.routes = []; }
  get(path, handler) { this.routes.push({ method: 'GET', path, handler }); }
  async fetch(request, env) {
    const url = new URL(request.url);
    for (const route of this.routes) {
      const match = route.path === url.pathname;
      if (match && route.method === request.method) {
        const c = { req: request, env, url, text: (body, status=200) => new Response(body, { status }) };
        return await route.handler(c);
      }
    }
    return new Response('Not Found', { status: 404 });
  }
}

const app = new Hono();

// ---------- GraphQL Fetcher ----------
async function fetchRepoStats(owner, repo, token) {
  const query = `{
    repository(owner: "${owner}", name: "${repo}") {
      diskUsage
      openPullRequests: pullRequests(states: OPEN) { totalCount }
      vulnerabilityAlerts(first: 1) { totalCount }
    }
  }`;
  const resp = await fetch('https://api.github.com/graphql', {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query })
  });
  const json = await resp.json();
  const data = json.data.repository;
  return {
    diskUsage: data.diskUsage ?? 0,
    openPRs: data.openPullRequests.totalCount,
    securityAlerts: data.vulnerabilityAlerts.totalCount
  };
}

// ---------- KV Cache with SWR ----------
async function getCachedStats(env, owner, repo) {
  const key = `repo:${owner}/${repo}`;
  const cached = await env.SPEECO_CACHE.get(key, 'json');
  if (!cached) return null;
  const age = Date.now() - cached.timestamp;
  const isStale = age > (env.CACHE_TTL || 300) * 1000;
  const isExpired = age > (env.STALE_TTL || 86400) * 1000;
  if (isExpired) return null;
  return { stats: cached.stats, isStale };
}

async function cacheStats(env, owner, repo, stats) {
  const key = `repo:${owner}/${repo}`;
  await env.SPEECO_CACHE.put(key, JSON.stringify({ stats, timestamp: Date.now() }), {
    expirationTtl: env.STALE_TTL || 86400
  });
}

async function withFreshStats(env, owner, repo, fetcher) {
  const cached = await getCachedStats(env, owner, repo);
  if (!cached || cached.isStale) {
    fetcher().then(fresh => cacheStats(env, owner, repo, fresh)).catch(console.error);
  }
  if (cached) return cached.stats;
  const fresh = await fetcher();
  await cacheStats(env, owner, repo, fresh);
  return fresh;
}

// ---------- HMAC Verification ----------
async function verifyHmacSignature(secret, owner, repo, expiry, signature) {
  if (Date.now() / 1000 > expiry) return false;
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  const message = `${owner}/${repo}:${expiry}`;
  const sigBytes = new Uint8Array(signature.match(/.{1,2}/g).map(b => parseInt(b, 16)));
  return await crypto.subtle.verify('HMAC', key, sigBytes, encoder.encode(message));
}

// ---------- Simple SVG Badge Renderer (no Satori) ----------
function renderBadge(stats, metric, owner, repo) {
  let value, label, color;
  switch (metric) {
    case 'disk': value = `${(stats.diskUsage / 1024).toFixed(1)} MB`; label = '📦 Disk Usage'; color = '#2563eb'; break;
    case 'prs':  value = `${stats.openPRs} open`; label = '🔀 Open PRs'; color = '#16a34a'; break;
    case 'alerts': value = `${stats.securityAlerts} alerts`; label = '⚠️ Security Alerts'; color = '#dc2626'; break;
    default: value = '0'; label = 'Metric'; color = '#6b7280';
  }
  // Dynamic width based on text length
  const labelWidth = label.length * 7 + 24;
  const valueWidth = value.length * 7 + 48;
  const totalWidth = labelWidth + valueWidth;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="40">
    <rect width="${totalWidth}" height="40" fill="#1f2937" rx="6"/>
    <rect width="${labelWidth}" height="40" fill="${color}" rx="6"/>
    <text x="12" y="25" fill="#ffffff" font-family="sans-serif" font-size="14" font-weight="bold">${label}</text>
    <text x="${labelWidth + 8}" y="25" fill="#ffffff" font-family="sans-serif" font-size="14">${value}</text>
    <text x="${labelWidth + 8}" y="36" fill="#9ca3af" font-family="sans-serif" font-size="10">${owner}/${repo}</text>
  </svg>`;
}

// ---------- Route Handler ----------
app.get('/badge/:owner/:repo', async (c) => {
  const { owner, repo } = c.req.param();
  const metric = c.url.searchParams.get('metric');
  const isPrivate = c.url.searchParams.get('private') === 'true';
  const signature = c.url.searchParams.get('signature');
  const expiry = parseInt(c.url.searchParams.get('expiry') || '0');

  if (!owner || !repo || !metric) return c.text('Missing parameters', 400);

  // Private repo check
  if (isPrivate) {
    if (!signature || !expiry) return c.text('Missing signature/expiry', 401);
    const valid = await verifyHmacSignature(c.env.HMAC_SECRET, owner, repo, expiry, signature);
    if (!valid) return c.text('Invalid or expired signature', 401);
  }

  // Fetch stats with SWR
  const stats = await withFreshStats(c.env, owner, repo, () =>
    fetchRepoStats(owner, repo, c.env.GITHUB_TOKEN)
  );

  const svg = renderBadge(stats, metric, owner, repo);
  return new Response(svg, {
    headers: {
      'Content-Type': 'image/svg+xml',
      'Cache-Control': 'public, max-age=300, stale-while-revalidate=86400'
    }
  });
});

// Health check
app.get('/health', (c) => c.text('OK'));

// ---------- Export for Cloudflare ----------
export default {
  fetch(request, env) {
    return app.fetch(request, env);
  }
};