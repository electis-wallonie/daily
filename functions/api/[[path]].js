// Daily — API (Cloudflare Pages Functions + D1), pensée pour l'offre gratuite.
//
// Économies :
// - /api/sync ne renvoie que ce qui a changé depuis la dernière révision (index sur rev).
//   Sans changement : 2 lignes lues, réponse de quelques octets.
// - /api/batch regroupe jusqu'à 40 écritures en une requête et une transaction.
// - Les suppressions sont des pierres tombales légères, purgées après 30 jours.
// - Les données sont renvoyées telles qu'elles sont stockées (pas de re-sérialisation).
//
// Sécurité : chaque requête doit porter un jeton Cloudflare Access valide (signature,
// audience, émetteur, expiration). ADMIN_EMAILS (facultatif) limite les opérations lourdes.

const COLS = new Set(['tasks', 'clients', 'cats', 'notes', 'reviews', 'config', 'pays', 'vault']);
// Coffre à mots de passe : un document chiffré par personne, identifiant dérivé de son email,
// envoyé à elle seule et modifiable par elle seule (le contenu est déjà chiffré côté navigateur).
async function vaultId(email) {
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(email.toLowerCase()));
  return 'u' + [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 32);
}
const ID_RE = /^[A-Za-z0-9_.:-]{1,80}$/;
const MAX_DOC = 90_000;        // octets par document (limite D1 : 100 Ko par requête)
const MAX_BODY = 1_000_000;    // octets par requête
const MAX_OPS = 40;            // < 50 requêtes D1 par invocation (offre gratuite)
const TOMBSTONE_DAYS = 30;

const json = (o, status = 200) =>
  new Response(typeof o === 'string' ? o : JSON.stringify(o), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });

/* ---------- Cloudflare Access ---------- */
const b64urlToBytes = (s) => {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};
const b64urlJSON = (s) => JSON.parse(new TextDecoder().decode(b64urlToBytes(s)));
let certCache = { at: 0, keys: [] };
async function accessKeys(team, force) {
  if (!force && Date.now() - certCache.at < 3600e3 && certCache.keys.length) return certCache.keys;
  const r = await fetch(`https://${team}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error('certs');
  const { keys } = await r.json();
  certCache = { at: Date.now(), keys: keys || [] };
  return certCache.keys;
}
function readToken(req) {
  const h = req.headers.get('Cf-Access-Jwt-Assertion');
  if (h) return h;
  const m = (req.headers.get('Cookie') || '').match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  return m ? m[1] : null;
}
async function auth(req, env) {
  const host = new URL(req.url).hostname;
  if (env.DEV_NO_AUTH === '1' && (host === 'localhost' || host === '127.0.0.1')) return 'dev@localhost';
  const team = env.ACCESS_TEAM_DOMAIN, aud = env.ACCESS_AUD;
  const token = readToken(req);
  if (!token || !team || !aud || /REMPLACEZ|^$/.test(aud)) throw new Error('no token');
  const [h, p, s] = token.split('.');
  if (!h || !p || !s) throw new Error('format');
  const header = b64urlJSON(h), payload = b64urlJSON(p);
  if (header.alg !== 'RS256') throw new Error('alg');
  let jwk = (await accessKeys(team)).find((k) => k.kid === header.kid);
  if (!jwk) jwk = (await accessKeys(team, true)).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error('kid');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64urlToBytes(s), new TextEncoder().encode(`${h}.${p}`)))) throw new Error('signature');
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!auds.includes(aud)) throw new Error('aud');
  if (payload.iss !== `https://${team}`) throw new Error('iss');
  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp < now) throw new Error('exp');
  if (payload.nbf && payload.nbf > now + 60) throw new Error('nbf');
  return String(payload.email || payload.common_name || 'inconnu').toLowerCase();
}
const isAdmin = (env, email) => {
  const list = String(env.ADMIN_EMAILS || '').toLowerCase().split(/[,;\s]+/).filter(Boolean);
  return list.length === 0 || list.includes(email);
};

/* ---------- requêtes ---------- */
const UPSERT =
  "INSERT INTO docs (col, id, data, rev, updated, by) VALUES (?1, ?2, ?3, (SELECT v FROM meta WHERE k = 'rev'), ?4, ?5) " +
  'ON CONFLICT (col, id) DO UPDATE SET data = excluded.data, rev = excluded.rev, updated = excluded.updated, by = excluded.by';

function rowsToJSON(rows) {
  // data est déjà du JSON valide (écrit par nous) : on l'insère tel quel.
  return '[' + rows.map((r) => `[${JSON.stringify(r.col)},${JSON.stringify(r.id)},${r.data ?? 'null'}]`).join(',') + ']';
}

async function readMeta(DB) {
  const { results } = await DB.prepare('SELECT k, v FROM meta').all();
  const m = { rev: 0, pruned: 0 };
  for (const r of results) m[r.k] = r.v;
  return m;
}

function validOps(ops, vid) {
  if (!Array.isArray(ops) || ops.length === 0 || ops.length > MAX_OPS) return null;
  const out = [];
  for (const op of ops) {
    if (!Array.isArray(op) || op.length !== 3) return null;
    const [col, id, data] = op;
    if (!COLS.has(col) || typeof id !== 'string' || !ID_RE.test(id)) return null;
    if (col === 'vault' && id !== vid) return null;
    if (data === null) { out.push([col, id, null]); continue; }
    if (typeof data !== 'object' || Array.isArray(data)) return null;
    const s = JSON.stringify(data);
    if (s.length > MAX_DOC) return null;
    out.push([col, id, s]);
  }
  return out;
}

async function writeOps(DB, ops, email) {
  const now = Math.floor(Date.now() / 1000);
  const stmts = [DB.prepare("UPDATE meta SET v = v + 1 WHERE k = 'rev'")];
  for (const [col, id, data] of ops) stmts.push(DB.prepare(UPSERT).bind(col, id, data, now, email));
  // Purge occasionnelle des pierres tombales (≈ 1 lot sur 50).
  if (Math.random() < 0.02) {
    const cutoff = now - TOMBSTONE_DAYS * 86400;
    stmts.push(DB.prepare("UPDATE meta SET v = max(v, (SELECT coalesce(max(rev), 0) FROM docs WHERE data IS NULL AND updated < ?1)) WHERE k = 'pruned'").bind(cutoff));
    stmts.push(DB.prepare('DELETE FROM docs WHERE data IS NULL AND updated < ?1').bind(cutoff));
  }
  stmts.push(DB.prepare("SELECT v FROM meta WHERE k = 'rev'"));
  const res = await DB.batch(stmts);
  return res[res.length - 1].results[0].v;
}

export async function onRequest({ request, env, params }) {
  let email;
  try { email = await auth(request, env); } catch (_) { return json({ error: 'unauthorized' }, 401); }
  const parts = Array.isArray(params.path) ? params.path : [params.path].filter(Boolean);
  const route = parts.join('/');
  const m = request.method;
  const DB = env.DB;
  const vid = await vaultId(email);

  try {
    if (route === 'me' && m === 'GET') return json({ email, admin: isAdmin(env, email) });

    if (route === 'sync' && m === 'GET') {
      const since = Math.max(0, parseInt(new URL(request.url).searchParams.get('since') || '0', 10) || 0);
      const meta = await readMeta(DB);
      if (since > 0 && since === meta.rev) return json(`{"rev":${meta.rev}}`);
      if (since === 0 || since < meta.pruned || since > meta.rev) {
        const { results } = await DB.prepare("SELECT col, id, data FROM docs WHERE data IS NOT NULL AND (col <> 'vault' OR id = ?1)").bind(vid).all();
        return json(`{"rev":${meta.rev},"full":true,"docs":${rowsToJSON(results)}}`);
      }
      const { results } = await DB.prepare("SELECT col, id, data FROM docs WHERE rev > ?1 AND (col <> 'vault' OR id = ?2)").bind(since, vid).all();
      return json(`{"rev":${meta.rev},"docs":${rowsToJSON(results)}}`);
    }

    if (route === 'batch' && m === 'POST') {
      const body = await request.text();
      if (body.length > MAX_BODY) return json({ error: 'too large' }, 413);
      let parsed;
      try { parsed = JSON.parse(body); } catch (_) { return json({ error: 'bad json' }, 400); }
      const ops = validOps(parsed && parsed.ops, vid);
      if (!ops) return json({ error: 'bad ops' }, 400);
      return json({ rev: await writeOps(DB, ops, email) });
    }

    if (route === 'wipe' && m === 'POST') {
      if (!isAdmin(env, email)) return json({ error: 'admin only' }, 403);
      const now = Math.floor(Date.now() / 1000);
      const res = await DB.batch([
        DB.prepare("UPDATE meta SET v = v + 1 WHERE k = 'rev'"),
        DB.prepare("UPDATE docs SET data = NULL, rev = (SELECT v FROM meta WHERE k = 'rev'), updated = ?1, by = ?2 WHERE data IS NOT NULL AND col <> 'vault'").bind(now, email),
        DB.prepare("SELECT v FROM meta WHERE k = 'rev'"),
      ]);
      return json({ rev: res[2].results[0].v });
    }

    if (route === 'stats' && m === 'GET') {
      const meta = await readMeta(DB);
      const { results } = await DB.prepare(
        'SELECT col, count(data) AS n, count(*) - count(data) AS dead, coalesce(sum(length(data)), 0) AS bytes FROM docs GROUP BY col'
      ).all();
      return json({ rev: meta.rev, cols: results });
    }

    return json({ error: 'not found' }, 404);
  } catch (e) {
    return json({ error: 'server', detail: String(e && e.message || e).slice(0, 200) }, 500);
  }
}
