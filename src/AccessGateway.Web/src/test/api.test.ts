import { describe, expect, it, vi } from 'vitest';
import { createAdminApi } from '../api/admin';
import { createInvitationsApi } from '../api/invitations';
import { readInviteToken } from '../lib/inviteLink';
import { validCpf, validPassword, validPhone, validUsername } from '../lib/validation';

const SETUP = 'agwp_' + 'B'.repeat(43);

function respond(status: number, body: unknown, headers: Record<string, string> = {}) {
  return vi.fn(async () => new Response(body === null ? null : JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } }));
}

const problem = (code: string, extra: object = {}) => ({ type: `urn:accessgateway:problem:${code}`, status: 0, ...extra });

describe('cliente da API de convites', () => {
  it('envia token e dados somente no corpo, de mesma origem, sem cookies, cache nem Referer', async () => {
    const f = respond(201, { username: 'ana', passwordSetupToken: SETUP, passwordSetupExpiresAt: '2030-01-01T00:00:00Z' });
    const out = await createInvitationsApi(f as unknown as typeof fetch).accept({ token: 'agwi_x', username: 'ana', fullName: 'Ana', cpf: '52998224725' });
    expect(out).toEqual({ kind: 'created', username: 'ana', passwordSetupToken: SETUP, passwordSetupExpiresAt: '2030-01-01T00:00:00Z' });
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('/api/invitations/accept');
    expect(url).not.toMatch(/[?#]|agw|token/);
    expect(init).toMatchObject({ method: 'POST', credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
    expect(JSON.parse(init.body as string)).toEqual({ token: 'agwi_x', username: 'ana', fullName: 'Ana', cpf: '52998224725' }); // telefone ausente não é enviado
  });

  it('mapeia os resultados do cadastro', async () => {
    const api = (status: number, body: unknown, headers?: Record<string, string>) => createInvitationsApi(respond(status, body, headers) as unknown as typeof fetch);
    const input = { token: 't', username: 'a', fullName: 'A', cpf: '1' };
    expect(await api(400, problem('invalid-invitation')).accept(input)).toEqual({ kind: 'invalid-invitation' });
    expect(await api(400, problem('validation', { errors: [{ field: 'Cpf', code: 'Invalid' }, { field: 'Email', code: 'X' }, { field: 'Cpf', code: 'Y' }] })).accept(input)).toEqual({ kind: 'validation', fields: ['cpf'] });
    expect(await api(409, problem('username-unavailable')).accept(input)).toEqual({ kind: 'username-unavailable' });
    expect(await api(409, problem('registration-conflict')).accept(input)).toEqual({ kind: 'registration-conflict' });
    expect(await api(429, problem('rate-limit-exceeded'), { 'Retry-After': '17' }).accept(input)).toEqual({ kind: 'rate-limited', retryAfterSeconds: 17 });
    expect(await api(429, null).accept(input)).toEqual({ kind: 'rate-limited', retryAfterSeconds: 60 }); // sem cabeçalho legível
    expect(await api(429, null, { 'Retry-After': 'amanha' }).accept(input)).toEqual({ kind: 'rate-limited', retryAfterSeconds: 60 });
    expect(await api(503, problem('outcome-unknown')).accept(input)).toEqual({ kind: 'outcome-unknown' });
    expect(await api(503, problem('unavailable')).accept(input)).toEqual({ kind: 'unavailable' });
    expect(await api(500, null).accept(input)).toEqual({ kind: 'failed' });
    expect(await api(201, { oops: true }).accept(input)).toEqual({ kind: 'failed' });
    expect(await createInvitationsApi((async () => { throw new TypeError('x'); }) as unknown as typeof fetch).accept(input)).toEqual({ kind: 'network' });
  });

  it('mapeia os resultados da definição de senha e envia a senha só no corpo', async () => {
    const f = respond(200, { state: 'PasswordConfigured' });
    expect(await createInvitationsApi(f as unknown as typeof fetch).setPassword({ token: SETUP, password: 'Segredo-Lab-123456' })).toEqual({ kind: 'configured' });
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('/api/invitations/set-password');
    expect(url).not.toMatch(/[?#]|Segredo|agw/);
    expect(JSON.parse(init.body as string)).toEqual({ token: SETUP, password: 'Segredo-Lab-123456' });
    const api = (status: number, body: unknown, headers?: Record<string, string>) => createInvitationsApi(respond(status, body, headers) as unknown as typeof fetch);
    const input = { token: SETUP, password: 'x' };
    expect(await api(409, problem('provisioning-pending'), { 'Retry-After': '60' }).setPassword(input)).toEqual({ kind: 'provisioning-pending', retryAfterSeconds: 60 });
    expect(await api(400, problem('invalid-password-setup')).setPassword(input)).toEqual({ kind: 'invalid-setup' });
    expect(await api(400, problem('invalid-password', { minLength: 12, maxLength: 128 })).setPassword(input)).toEqual({ kind: 'invalid-password', minLength: 12, maxLength: 128 });
    expect(await api(400, problem('password-rejected')).setPassword(input)).toEqual({ kind: 'password-rejected' });
    expect(await api(429, null, { 'Retry-After': '3' }).setPassword(input)).toEqual({ kind: 'rate-limited', retryAfterSeconds: 3 });
    expect(await api(503, problem('directory-unavailable')).setPassword(input)).toEqual({ kind: 'directory-unavailable' });
    expect(await api(503, problem('outcome-unknown')).setPassword(input)).toEqual({ kind: 'outcome-unknown' });
    expect(await api(503, problem('unavailable')).setPassword(input)).toEqual({ kind: 'unavailable' });
    expect(await api(404, null).setPassword(input)).toEqual({ kind: 'failed' });
  });
});

describe('token do convite e validações de interface', () => {
  const T = 'agwi_' + 'a1_-'.repeat(10) + 'abc';

  it('lê o token só de um fragmento bem formado', () => {
    expect(readInviteToken('')).toEqual({ status: 'missing' });
    expect(readInviteToken('#')).toEqual({ status: 'missing' });
    expect(readInviteToken(`#t=${T}`)).toEqual({ status: 'ok', token: T });
    expect(readInviteToken(`#${T}`)).toEqual({ status: 'ok', token: T });
    for (const bad of [`#t=${T}x`, `#t=${T.slice(0, -1)}`, '#t=agwp_' + 'A'.repeat(43), '#algo', `#t=${T} `, `#t=${T}&x=1`]) expect(readInviteToken(bad).status).toBe('malformed');
  });

  it('valida CPF, usuário, telefone e senha', () => {
    expect(validCpf('529.982.247-25')).toBeNull();
    expect(validCpf('52998224726')).toBe('CPF inválido.');
    expect(validCpf('00000000000')).toBe('CPF inválido.');
    expect(validCpf('123')).toBe('CPF inválido.');
    expect(validUsername('Maria.Silva')).toBeNull();
    expect(validUsername('1maria')).not.toBeNull();
    expect(validUsername('a')).not.toBeNull();
    expect(validPhone('')).toBeNull();
    expect(validPhone('(51) 99999-0001')).toBeNull();
    expect(validPhone('12345')).not.toBeNull();
    expect(validPassword('Senha-Inicial-Lab-9x!Z1')).toBeNull();
    expect(validPassword('curta')).not.toBeNull();
    expect(validPassword(' espaco-na-ponta-12345')).not.toBeNull();
    expect(validPassword('a'.repeat(129))).not.toBeNull();
    expect(validPassword('com-controle\u0007-1234567')).not.toBeNull();
  });
});

describe('cliente da API administrativa (via BFF)', () => {
  const userJson = { personId: '11111111-1111-4111-8111-111111111111', fullName: 'Ana', username: 'ana', email: 'a@e.test', phone: null, status: 'Pending', identityVersion: 2 };
  const adminApi = (f: unknown) => createAdminApi(f as typeof fetch);
  const call = (f: ReturnType<typeof respond>, i = 0) => f.mock.calls[i] as unknown as [string, RequestInit];

  it('consulta de mesma origem, com cookie de sessão apenas, sem cache nem Referer, e parâmetros da API', async () => {
    const f = respond(200, { items: [userJson], page: 2, pageSize: 20, totalCount: 21, totalPages: 2 });
    const out = await adminApi(f).list({ search: ' ana ', status: 'Active', sortBy: 'fullName', sortDirection: 'desc', page: 2, pageSize: 20 });
    expect(out.ok && out.data.totalCount).toBe(21);
    const [url, init] = call(f);
    expect(url).toBe('/api/admin/users?search=ana&status=Active&sortBy=fullName&sortDirection=desc&page=2&pageSize=20');
    expect(init).toMatchObject({ method: 'GET', credentials: 'same-origin', cache: 'no-store', referrerPolicy: 'no-referrer' });
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBeUndefined(); // leitura não leva CSRF
    expect(init.body).toBeUndefined();
    expect(JSON.stringify(init)).not.toMatch(/Authorization|Bearer/i); // o navegador não conhece o token da API
  });

  it('comandos levam CSRF; cadastro leva Idempotency-Key; CPF só quando informado', async () => {
    const created = respond(201, { ...userJson, directoryProvisioning: 'Pending', idempotentReplay: true });
    const c = await adminApi(created).create({ username: 'ana', fullName: 'Ana', email: 'a@e.test', cpf: '52998224725' }, 'k-1', 'csrf-1');
    expect(c.ok && c.data.replayed).toBe(true);
    const [curl, cinit] = call(created);
    expect(curl).toBe('/api/admin/users');
    expect(cinit.headers).toMatchObject({ 'X-CSRF-Token': 'csrf-1', 'Idempotency-Key': 'k-1', 'Content-Type': 'application/json' });
    expect(JSON.parse(cinit.body as string)).toEqual({ username: 'ana', fullName: 'Ana', email: 'a@e.test', cpf: '52998224725' });
    const upd = respond(200, { ...userJson, changed: false });
    await adminApi(upd).update('id 1', { expectedVersion: 2, fullName: 'Ana B', phone: null }, 'csrf-2');
    const [uurl, uinit] = call(upd);
    expect(uurl).toBe('/api/admin/users/id%201');
    expect(uinit.method).toBe('PUT');
    expect(JSON.parse(uinit.body as string)).toEqual({ expectedVersion: 2, fullName: 'Ana B', phone: null }); // sem cpf quando vazio, sem campos não alterados
    const st = respond(200, { ...userJson, status: 'Active', changed: true });
    const s = await adminApi(st).setStatus('abc', 'activate', 2, 'csrf-3');
    expect(s.ok && s.data.changed).toBe(true);
    expect(call(st)[0]).toBe('/api/admin/users/abc/activate');
    expect(JSON.parse(call(st)[1].body as string)).toEqual({ expectedVersion: 2 });
  });

  it('mapeia erros: sessão, permissão, CSRF, conflitos, pendências, limite, desconhecido e rede', async () => {
    const run = (status: number, body: unknown, headers?: Record<string, string>) => adminApi(respond(status, body, headers)).setStatus('a', 'activate', 1, 'c');
    const kind = async (p: ReturnType<typeof run>) => { const r = await p; return r.ok ? 'ok' : r.error; };
    expect(await kind(run(401, problem('unauthenticated')))).toEqual({ kind: 'unauthenticated' });
    expect(await kind(run(403, problem('csrf-failed')))).toEqual({ kind: 'csrf' });
    expect(await kind(run(403, null))).toEqual({ kind: 'forbidden' });
    expect(await kind(run(404, problem('not-found')))).toEqual({ kind: 'not-found' });
    expect(await kind(run(409, problem('version-conflict')))).toEqual({ kind: 'version-conflict' });
    expect(await kind(run(409, problem('invalid-transition')))).toEqual({ kind: 'invalid-transition' });
    expect(await kind(run(409, problem('activation-not-ready', { pendingSteps: ['directoryAccount', 7, 'initialPassword'] })))).toEqual({ kind: 'activation-not-ready', pendingSteps: ['directoryAccount', 'initialPassword'] });
    expect(await kind(run(409, problem('idempotency-key-conflict')))).toEqual({ kind: 'idempotency-key-conflict' });
    expect(await kind(run(409, problem('conflict', { fields: ['Email'] })))).toEqual({ kind: 'conflict', fields: ['Email'] });
    expect(await kind(run(400, problem('validation', { errors: [{ field: 'Cpf', code: 'x' }, { field: 'Cpf', code: 'y' }] })))).toEqual({ kind: 'validation', fields: ['Cpf'] });
    expect(await kind(run(429, null, { 'Retry-After': '12' }))).toEqual({ kind: 'rate-limited', retryAfterSeconds: 12 });
    expect(await kind(run(429, null))).toEqual({ kind: 'rate-limited', retryAfterSeconds: 60 });
    expect(await kind(run(503, problem('outcome-unknown')))).toEqual({ kind: 'outcome-unknown' });
    expect(await kind(run(503, problem('unavailable')))).toEqual({ kind: 'unavailable' });
    expect(await kind(run(500, null))).toEqual({ kind: 'failed' });
    expect(await kind(run(200, { oops: true }))).toEqual({ kind: 'failed' });
    expect(await kind(adminApi(async () => { throw new TypeError('x'); }).setStatus('a', 'disable', 1, 'c'))).toEqual({ kind: 'network' });
  });

  it('sessão, logout e provisionamento', async () => {
    const me = await adminApi(respond(200, { authenticated: true, name: 'Ana', username: 'ana', email: 'a@e.test', csrfToken: 'tok' })).session();
    expect(me).toEqual({ ok: true, data: { name: 'Ana', username: 'ana', email: 'a@e.test', csrfToken: 'tok', publicBaseUrl: null, isAdmin: true } });
    const common = await adminApi(respond(200, { authenticated: true, isAdmin: false, csrfToken: 'tok' })).session();
    expect(common.ok && common.data.isAdmin).toBe(false);
    expect(await adminApi(respond(401, { authenticated: false })).session()).toEqual({ ok: false, error: { kind: 'unauthenticated' } });
    const out = respond(204, null);
    await adminApi(out).logout('tok');
    expect(call(out)[0]).toBe('/bff/logout');
    expect(call(out)[1].method).toBe('POST');
    expect(call(out)[1].headers).toMatchObject({ 'X-CSRF-Token': 'tok' });
    const pv = await adminApi(respond(200, { overallStatus: 'OutOfSync', identityVersion: 3, lastSucceededIdentityVersion: 2, pendingCount: 1 })).provisioning('x');
    expect(pv.ok && pv.data.overallStatus).toBe('OutOfSync');
    expect(pv.ok && pv.data.pendingCount).toBe(1);
  });
});
