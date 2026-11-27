// Vérifie la syntaxe du script de l'app et de l'API (utilisé avant chaque déploiement).
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
const js = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]).join('\n');
const dir = mkdtempSync(join(tmpdir(), 'daily-'));
writeFileSync(join(dir, 'app.js'), js);
execFileSync(process.execPath, ['--check', join(dir, 'app.js')], { stdio: 'inherit' });
execFileSync(process.execPath, ['--check', new URL('../functions/api/[[path]].js', import.meta.url).pathname], { stdio: 'inherit' });
console.log('OK : app et API valides.');
