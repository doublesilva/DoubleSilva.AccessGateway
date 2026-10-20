import { describe, expect, it, vi } from 'vitest';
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
