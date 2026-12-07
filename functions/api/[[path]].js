// Daily — API (Cloudflare Pages Functions + D1), pensée pour l'offre gratuite.
//
// Économies :
// - /api/sync ne renvoie que ce qui a changé depuis la dernière révision (index sur rev).
//   Sans changement : 2 lignes lues, réponse de quelques octets.
// - /api/batch regroupe jusqu'à 40 écritures en une requête et une transaction.
// - Les suppressions sont des pierres tombales légères, purgées après 30 jours.
// - Les données sont renvoyées telles qu'elles sont stockées (pas de re-sérialisation).
//
// Sécurité, deux modes :
// - Cloudflare Access configuré (ACCESS_AUD renseigné) : chaque requête doit porter un jeton Access valide.
// - Sinon : code d'équipe à 4 chiffres. Créé à la première visite, stocké haché (PBKDF2-SHA256) dans D1,
//   puis session par cookie signé (HMAC-SHA256, HttpOnly, Secure). Essais limités contre le forçage.
// ADMIN_EMAILS (facultatif) limite les opérations lourdes.

const COLS = new Set(['tasks', 'clients', 'cats', 'notes', 'reviews', 'config', 'pays', 'pw']);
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
const accessOn = (env) => !!(env.ACCESS_TEAM_DOMAIN && env.ACCESS_AUD && !/REMPLACEZ/.test(env.ACCESS_AUD));

/* ---------- mot de passe d'équipe (quand Access n'est pas configuré) ---------- */
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
const b64u = (s) => btoa(unescape(encodeURIComponent(s))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => decodeURIComponent(escape(atob(s.replace(/-/g, '+').replace(/_/g, '/'))));
const PBKDF2_ITER = 100000;
const SESSION_DAYS = 365;
async function pwHash(pw, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, k, 256));
}
async function hmac(keyHex, msg) {
  const k = await crypto.subtle.importKey('raw', unhex(keyHex), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
function same(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
async function authTable(DB) {
  await DB.prepare('CREATE TABLE IF NOT EXISTS auth (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID').run();
  const { results } = await DB.prepare('SELECT k, v FROM auth').all();
  const m = {}; for (const r of results) m[r.k] = r.v; return m;
}
const cookieName = 'daily_s';
function readCookie(req) {
  const m = (req.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + cookieName + '=([^;]+)'));
  return m ? m[1] : null;
}
function setCookie(value, maxAge) {
  return `${cookieName}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}
async function sessionUser(req, env) {
  const c = readCookie(req);
  if (!c) throw new Error('no session');
  const [p, sig] = c.split('.');
  if (!p || !sig) throw new Error('format');
  const a = await authTable(env.DB);
  if (!a.key || !same(await hmac(a.key, p), sig)) throw new Error('signature');
  const d = JSON.parse(unb64u(p));
  if (!d.exp || d.exp < Date.now() / 1000) throw new Error('exp');
  return String(d.n || 'équipe');
}
async function issueSession(env, name) {
  const a = await authTable(env.DB);
  const p = b64u(JSON.stringify({ n: name, exp: Math.floor(Date.now() / 1000) + SESSION_DAYS * 86400 }));
  return setCookie(`${p}.${await hmac(a.key, p)}`, SESSION_DAYS * 86400);
}
const cleanName = (n) => String(n || '').trim().replace(/\s+/g, ' ').slice(0, 40);
// Code à 4 chiffres : 10 000 possibilités, donc blocage dur. 5 erreurs = 1 h de blocage,
// puis la durée double à chaque nouveau blocage (2 h, 4 h… jusqu'à 24 h). Remis à zéro dès qu'un code juste passe.
const MAX_FAILS = 5, LOCK_BASE_MIN = 60, LOCK_MAX_MIN = 24 * 60;
const isCode = (c) => /^\d{4}$/.test(c);
const lockMin = (level) => Math.min(LOCK_MAX_MIN, LOCK_BASE_MIN * 2 ** level);
const lockText = (min) => min >= 60 ? `${Math.round(min / 60)} h` : `${min} min`;

async function authRoutes(route, m, request, env) {
  const DB = env.DB;
  if (route === 'auth/status' && m === 'GET') {
    if (accessOn(env)) return json({ mode: 'access' });
    const a = await authTable(DB);
    return json({ mode: 'password', setup: !!a.hash });
  }
  if (accessOn(env)) return json({ error: 'access' }, 404);
  let body = {};
  if (m === 'POST') { const t = (await request.text()).slice(0, 4000); if (t) { try { body = JSON.parse(t); } catch (_) { return json({ error: 'bad json' }, 400); } } }
  const name = cleanName(body.name), pw = String(body.password || '');
  if (route === 'auth/setup' && m === 'POST') {
    const a = await authTable(DB);
    if (a.hash) return json({ error: 'Le mot de passe existe déjà.' }, 409);
    if (!name) return json({ error: 'Indiquez votre prénom.' }, 400);
    if (!isCode(pw)) return json({ error: 'Le code doit faire 4 chiffres.' }, 400);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = hex(crypto.getRandomValues(new Uint8Array(32)));
    // INSERT OR IGNORE : si deux personnes créent en même temps, seule la première compte.
    const r = await DB.prepare("INSERT OR IGNORE INTO auth (k, v) VALUES ('hash', ?1)").bind(hex(salt) + ':' + (await pwHash(pw, salt))).run();
    if (!r.meta.changes) return json({ error: 'Le mot de passe existe déjà.' }, 409);
    await DB.prepare("INSERT OR REPLACE INTO auth (k, v) VALUES ('key', ?1)").bind(key).run();
    return new Response('{"ok":true}', { headers: { 'content-type': 'application/json', 'set-cookie': await issueSession(env, name) } });
  }
  if (route === 'auth/login' && m === 'POST') {
    const a = await authTable(DB);
    if (!a.hash) return json({ error: 'setup' }, 409);
    const f = JSON.parse(a.fails || '{"n":0,"t":0,"l":0}'), now = Date.now();
    if (f.until && now < f.until) return json({ error: `Trop d'essais. Réessayez dans ${lockText(Math.ceil((f.until - now) / 60000))}.` }, 429);
    if (!name) return json({ error: 'Indiquez votre prénom.' }, 400);
    const [saltHex, h] = a.hash.split(':');
    if (!same(await pwHash(pw, unhex(saltHex)), h)) {
      const n = (f.n || 0) + 1, l = f.l || 0;
      const nf = n >= MAX_FAILS ? { n: 0, t: now, l: l + 1, until: now + lockMin(l) * 60000 } : { n, t: now, l };
      await DB.prepare("INSERT OR REPLACE INTO auth (k, v) VALUES ('fails', ?1)").bind(JSON.stringify(nf)).run();
      if (nf.until) return json({ error: `Code incorrect. Trop d'essais : réessayez dans ${lockText(lockMin(l))}.` }, 429);
      return json({ error: `Code incorrect. ${MAX_FAILS - n} essai${MAX_FAILS - n > 1 ? 's' : ''} avant blocage.` }, 401);
    }
    if (a.fails) await DB.prepare("DELETE FROM auth WHERE k = 'fails'").run();
    return new Response('{"ok":true}', { headers: { 'content-type': 'application/json', 'set-cookie': await issueSession(env, name) } });
  }
  if (route === 'auth/logout' && m === 'POST') {
    return new Response('{"ok":true}', { headers: { 'content-type': 'application/json', 'set-cookie': setCookie('', 0) } });
  }
  if (route === 'auth/change' && m === 'POST') {
    let who; try { who = await sessionUser(request, env); } catch (_) { return json({ error: 'unauthorized' }, 401); }
    const a = await authTable(DB);
    const [saltHex, h] = a.hash.split(':');
    if (!same(await pwHash(String(body.current || ''), unhex(saltHex)), h)) return json({ error: 'Code actuel incorrect.' }, 401);
    if (!isCode(pw)) return json({ error: 'Le code doit faire 4 chiffres.' }, 400);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    // Nouvelle clé de session : tous les appareils devront se reconnecter avec le nouveau mot de passe.
    await DB.batch([
      DB.prepare("INSERT OR REPLACE INTO auth (k, v) VALUES ('hash', ?1)").bind(hex(salt) + ':' + (await pwHash(pw, salt))),
      DB.prepare("INSERT OR REPLACE INTO auth (k, v) VALUES ('key', ?1)").bind(hex(crypto.getRandomValues(new Uint8Array(32)))),
    ]);
    return new Response('{"ok":true}', { headers: { 'content-type': 'application/json', 'set-cookie': await issueSession(env, who) } });
  }
  return null;
}

async function auth(req, env) {
  const host = new URL(req.url).hostname;
  if (env.DEV_NO_AUTH === '1' && (host === 'localhost' || host === '127.0.0.1')) return 'dev@localhost';
  if (!accessOn(env)) return sessionUser(req, env);
  const team = env.ACCESS_TEAM_DOMAIN, aud = env.ACCESS_AUD;
  const token = readToken(req);
  if (!token) throw new Error('no token');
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

function validOps(ops) {
  if (!Array.isArray(ops) || ops.length === 0 || ops.length > MAX_OPS) return null;
  const out = [];
  for (const op of ops) {
    if (!Array.isArray(op) || op.length !== 3) return null;
    const [col, id, data] = op;
    if (!COLS.has(col) || typeof id !== 'string' || !ID_RE.test(id)) return null;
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
  const parts = Array.isArray(params.path) ? params.path : [params.path].filter(Boolean);
  const route = parts.join('/');
  const m = request.method;
  if (route.startsWith('auth/')) {
    // Protection CSRF simple : les POST doivent venir de la même origine.
    const o = request.headers.get('Origin');
    if (m === 'POST' && o && o !== new URL(request.url).origin) return json({ error: 'origin' }, 403);
    try { const r = await authRoutes(route, m, request, env); if (r) return r; } catch (e) { return json({ error: 'server' }, 500); }
    return json({ error: 'not found' }, 404);
  }
  let email;
  try { email = await auth(request, env); } catch (_) { return json({ error: 'unauthorized' }, 401); }
  const DB = env.DB;

  try {
    if (route === 'me' && m === 'GET') return json({ email, admin: isAdmin(env, email), via: accessOn(env) ? 'access' : 'password' });

    if (route === 'sync' && m === 'GET') {
      const since = Math.max(0, parseInt(new URL(request.url).searchParams.get('since') || '0', 10) || 0);
      const meta = await readMeta(DB);
      if (since > 0 && since === meta.rev) return json(`{"rev":${meta.rev}}`);
      if (since === 0 || since < meta.pruned || since > meta.rev) {
        const { results } = await DB.prepare('SELECT col, id, data FROM docs WHERE data IS NOT NULL').all();
        return json(`{"rev":${meta.rev},"full":true,"docs":${rowsToJSON(results)}}`);
      }
      const { results } = await DB.prepare('SELECT col, id, data FROM docs WHERE rev > ?1').bind(since).all();
      return json(`{"rev":${meta.rev},"docs":${rowsToJSON(results)}}`);
    }

    if (route === 'batch' && m === 'POST') {
      const body = await request.text();
      if (body.length > MAX_BODY) return json({ error: 'too large' }, 413);
      let parsed;
      try { parsed = JSON.parse(body); } catch (_) { return json({ error: 'bad json' }, 400); }
      const ops = validOps(parsed && parsed.ops);
      if (!ops) return json({ error: 'bad ops' }, 400);
      return json({ rev: await writeOps(DB, ops, email) });
    }

    if (route === 'wipe' && m === 'POST') {
      if (!isAdmin(env, email)) return json({ error: 'admin only' }, 403);
      const now = Math.floor(Date.now() / 1000);
      const res = await DB.batch([
        DB.prepare("UPDATE meta SET v = v + 1 WHERE k = 'rev'"),
        DB.prepare("UPDATE docs SET data = NULL, rev = (SELECT v FROM meta WHERE k = 'rev'), updated = ?1, by = ?2 WHERE data IS NOT NULL").bind(now, email),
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
