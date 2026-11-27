// Renseigne wrangler.toml à partir des variables d'environnement (utilisé par le workflow GitHub).
// Variables : D1_DATABASE_ID, ACCESS_TEAM_DOMAIN, ACCESS_AUD, ADMIN_EMAILS (facultatif), PAGES_PROJECT (facultatif).
import { readFileSync, writeFileSync } from 'node:fs';
const f = new URL('../wrangler.toml', import.meta.url);
let t = readFileSync(f, 'utf8');
const set = (key, value) => {
  if (value === undefined || value === '') return;
  if (!/^[\w.@,\- ]*$/.test(value)) throw new Error(`Valeur invalide pour ${key}`);
  t = t.replace(new RegExp(`^(${key}\\s*=\\s*)".*"`, 'm'), `$1"${value}"`);
};
const e = process.env;
set('database_id', e.D1_DATABASE_ID);
set('ACCESS_TEAM_DOMAIN', e.ACCESS_TEAM_DOMAIN);
set('ACCESS_AUD', e.ACCESS_AUD);
set('ADMIN_EMAILS', e.ADMIN_EMAILS);
set('name', e.PAGES_PROJECT);
writeFileSync(f, t);
const missing = ['database_id', 'ACCESS_TEAM_DOMAIN', 'ACCESS_AUD'].filter((k) => new RegExp(`^${k}\\s*=\\s*".*REMPLACEZ`, 'm').test(t));
if (missing.length) { console.error('Manquant : ' + missing.join(', ')); process.exit(1); }
console.log('wrangler.toml prêt.');
