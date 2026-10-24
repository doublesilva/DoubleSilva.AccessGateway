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

  it('o navegador não conhece tokens OIDC nem cabeçalho Authorization (a sessão é um cookie HttpOnly do BFF)', () => {
    for (const f of files) {
      const text = readFileSync(f, 'utf8');
      expect(text, f).not.toMatch(/access_token|id_token|refresh_token|Authorization|Bearer|client_secret/i);
    }
  });

  it('a área administrativa só fala com o BFF de mesma origem (/bff, /api/admin/users, /api/admin/invitations e /api/admin/audit-events e o perfil /api/me) e os comandos levam CSRF', () => {
    const api = read('src/api/admin.ts');
    const paths = [...api.matchAll(/['`](\/(?:bff|api)\/[^'`?$]*)/g)].map((m) => m[1]!.replace(/\/$/, ''));
    for (const p of paths) expect(p, p).toMatch(/^\/(bff\/(user|logout)|api\/admin\/(users|invitations|audit-events)|api\/me(\/cpf)?$)/);
    const profile = api.slice(api.indexOf('async profile'), api.indexOf('async logout'));
    expect(profile).toContain("call('GET', '/api/me'");
    expect(profile).toContain("call('PUT', '/api/me/cpf', { csrf, body: { cpf } })"); // o CPF vai no corpo, nunca na URL
    expect(profile).not.toMatch(/call\('(GET|PUT)', [`'][^`',]*(\$\{|\?)/); // nenhum dado na URL (nem consulta nem interpolação)
    expect(api).toContain("credentials: 'same-origin'");
    expect(api).toContain("'X-CSRF-Token'");
    expect(api).toContain("'Idempotency-Key'");
    expect(api).not.toMatch(/api\/admin\/(invitations\/\$\{[^}]*\}\/(?!revoke))/); // nada além de listar/criar/revogar convites
  });

  it('a auditoria é somente leitura: um único GET, sem corpo, sem exportação e sem armazenamento', () => {
    const api = read('src/api/admin.ts');
    const audit = api.slice(api.indexOf('async listAudit'), api.indexOf('async listInvitations'));
    expect(audit).toContain("call('GET', `/api/admin/audit-events?");
    expect(audit).not.toMatch(/'(POST|PUT|PATCH|DELETE)'|csrf|body:/);
    expect(api.match(/audit-events/g)?.length).toBe(1);
    const page = read('src/admin/AuditPage.tsx');
    expect(page).not.toMatch(/Blob|createObjectURL|download=|localStorage|sessionStorage|navigator\.clipboard|window\.print|URLSearchParams|history\./i);
  });

  it('o token do convite só é mantido em estado React e nunca é gravado, enviado de novo ou registrado', () => {
    const page = read('src/admin/CreateInvitationPage.tsx');
    expect(page).toContain('useState<CreatedInvitation | null>');
    expect(page).not.toMatch(/localStorage|sessionStorage|history\.|location\.(hash|search|href)|console\.|fetch\(/);
    const api = read('src/api/admin.ts');
    const revoke = api.slice(api.indexOf('async revokeInvitation'));
    expect(revoke.slice(0, 700)).not.toContain('token'); // a revogação usa só o id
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

describe('layout administrativo responsivo', () => {
  const css = read('src/styles.css');

  it('celular primeiro: navegação compacta e tabela em cartões; menu lateral e tabela só a partir de 640px', () => {
    expect(css).toMatch(/\.agw-nav\s*\{[^}]*display:\s*none/); // recolhida no celular
    expect(css).toMatch(/\.agw-table td::before\s*\{[^}]*attr\(data-label\)/);
    const desktop = css.slice(css.indexOf('@media (min-width: 640px)'));
    expect(desktop).toMatch(/\.agw-admin\s*\{[^}]*grid-template-columns:\s*14rem/);
    expect(desktop).toMatch(/\.agw-menu-btn\s*\{[^}]*display:\s*none/);
    expect(desktop).toMatch(/\.agw-table tr\s*\{[^}]*display:\s*table-row/);
  });

  it('o cabeçalho tem identidade e sair, e o menu é anunciado como navegação', () => {
    const shell = read('src/admin/AdminShell.tsx');
    expect(shell).toContain('aria-label="Principal"');
    expect(shell).toContain('aria-expanded');
    expect(shell).toContain('>Sair<');
    expect(read('src/components/admin.tsx')).toContain('role="dialog"');
  });
});
