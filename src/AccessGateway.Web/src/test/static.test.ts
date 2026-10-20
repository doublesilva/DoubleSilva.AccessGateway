import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const root = join(__dirname, '..', '..');
const read = (p: string) => readFileSync(join(root, p), 'utf8');

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) return n === 'test' ? [] : sources(p);
    return /\.(ts|tsx)$/.test(n) ? [p] : [];
  });
}

describe('proteção de credenciais no código-fonte', () => {
  const files = sources(join(root, 'src'));

  it('não usa armazenamento persistente, cookies, console, analytics nem recursos de terceiros', () => {
    expect(files.length).toBeGreaterThan(5);
    for (const f of files) {
      const text = readFileSync(f, 'utf8');
      expect(text, f).not.toMatch(/localStorage|sessionStorage|indexedDB|document\.cookie|caches\./);
      expect(text, f).not.toMatch(/console\.|debugger/);
      expect(text, f).not.toMatch(/analytics|gtag|dataLayer|sentry|hotjar|fbq/i);
      expect(text, f).not.toMatch(/https?:\/\/(?!www\.w3\.org)/); // nada de URL absoluta/terceiros
      expect(text, f).not.toMatch(/navigator\.sendBeacon|XMLHttpRequest|WebSocket/);
    }
  });

  it('só chama as duas rotas públicas de mesma origem e envia sempre pelo corpo', () => {
    const api = read('src/api/invitations.ts');
    expect([...api.matchAll(/'(\/api\/[^']+)'/g)].map((m) => m[1]).sort()).toEqual(['/api/invitations/accept', '/api/invitations/set-password']);
    expect(api).toContain("credentials: 'omit'");
    expect(api).toContain("referrerPolicy: 'no-referrer'");
  });

  it('a página HTML restringe recursos à própria origem, sem Referer e com viewport móvel', () => {
    const html = read('index.html');
    expect(html).toContain('width=device-width, initial-scale=1');
    expect(html).toContain('name="referrer" content="no-referrer"');
    expect(html).toMatch(/Content-Security-Policy[^>]*default-src 'self'/);
    expect(html).toMatch(/connect-src 'self'/);
    expect(html).not.toMatch(/<script[^>]+src="https?:/);
    expect(html).not.toMatch(/<link[^>]+href="https?:/);
  });
});

describe('responsividade', () => {
  const css = read('src/styles.css');

  it('é mobile-first: só media queries de largura mínima', () => {
    const queries = [...css.matchAll(/@media\s*([^{]+)\{/g)].map((m) => m[1]!.trim());
    const width = queries.filter((q) => /width/.test(q));
    expect(width.length).toBeGreaterThan(0);
    for (const q of width) expect(q).toMatch(/min-width/);
    expect(css).not.toMatch(/max-width:\s*\d+px\)/);
  });

  it('usa alvos de toque de 44px, fonte de 16px nos campos e foco visível', () => {
    expect(css).toMatch(/\.agw-input\s*\{[^}]*min-height:\s*44px/);
    expect(css).toMatch(/\.agw-input\s*\{[^}]*font-size:\s*1rem/);
    expect(css).toMatch(/\.agw-btn\s*\{[^}]*min-height:\s*48px/);
    expect(css).toContain(':focus-visible');
    expect(css).toContain('prefers-reduced-motion');
    expect(css).toMatch(/\.agw-card\s*\{[^}]*max-width:\s*28rem/);
    expect(css).not.toMatch(/https?:\/\/|@import|url\(/); // sem fontes/imagens externas
  });
});
