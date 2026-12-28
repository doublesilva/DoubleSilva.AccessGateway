import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AdminApi, Invitation, InvitationPage, Result } from '../api/admin';
import { AdminShell } from '../admin/AdminShell';
import { buildInviteLink } from '../admin/CreateInvitationPage';

const CSRF = 'csrf-token-XYZ-123456789';
const ORIGIN = 'https://portal.example.test';
const ME = { isAdmin: true, name: 'Ana Admin', username: 'ana', email: 'ana@example.test', csrfToken: CSRF, publicBaseUrl: ORIGIN };
const TOKEN = 'agwi_' + 'T'.repeat(43);
const ID1 = '11111111-1111-4111-8111-111111111111';

const inv = (over: Partial<Invitation> = {}): Invitation => ({ invitationId: ID1, email: 'ana.convidada@example.test', status: 'Pending', createdAt: '2030-01-01T10:00:00Z', expiresAt: '2030-01-04T10:00:00Z', consumedAt: null, revokedAt: null, ...over });

const pageOf = (items: Invitation[], over: Partial<InvitationPage> = {}): InvitationPage => ({ items, page: 1, pageSize: 20, totalCount: items.length, totalPages: items.length ? 1 : 0, ...over });

const ok = <T,>(data: T): Result<T> => ({ ok: true, data });

function mockAdmin() {
  return {
    session: vi.fn<AdminApi['session']>(async () => ok(ME)),
    logout: vi.fn<AdminApi['logout']>(async () => {}),
    list: vi.fn<AdminApi['list']>(async () => ok({ items: [], page: 1, pageSize: 20, totalCount: 0, totalPages: 0 })),
    get: vi.fn<AdminApi['get']>(),
    provisioning: vi.fn<AdminApi['provisioning']>(),
    create: vi.fn<AdminApi['create']>(),
    update: vi.fn<AdminApi['update']>(),
    setStatus: vi.fn<AdminApi['setStatus']>(),
    listAudit: vi.fn<AdminApi['listAudit']>(async () => ok({ items: [], page: 1, pageSize: 20, totalCount: 0, totalPages: 0 })),
    profile: vi.fn<AdminApi['profile']>(async () => ok({ cpfRegistered: false, cpf: null })),
    registerCpf: vi.fn<AdminApi['registerCpf']>(async () => ok({ cpfRegistered: true, cpf: null })),
    listInvitations: vi.fn<AdminApi['listInvitations']>(async () => ok(pageOf([inv()]))),
    createInvitation: vi.fn<AdminApi['createInvitation']>(async (i) => ok({ invitationId: ID1, email: i.email, createdAt: '2030-01-01T10:00:00Z', expiresAt: '2030-01-04T10:00:00Z', token: TOKEN })),
    revokeInvitation: vi.fn<AdminApi['revokeInvitation']>(async (id) => ok({ invitationId: id, changed: true, revokedAt: '2030-01-02T10:00:00Z' })),
  };
}

function renderAdmin(path: string, api: ReturnType<typeof mockAdmin>, goToLogin = vi.fn()) {
  window.history.replaceState(null, '', path);
  render(<AdminShell api={api as unknown as AdminApi} goToLogin={goToLogin} />);
  return goToLogin;
}

const consoleSpies = ['log', 'info', 'warn', 'error', 'debug'].map((m) => vi.spyOn(console, m as 'log').mockImplementation(() => {}));

beforeEach(() => {
  consoleSpies.forEach((s) => s.mockClear());
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('navegação e listagem de convites', () => {
  it('a navegação principal ganha Convites sem tirar Usuários, e a rota abre a lista paginada pelo servidor', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/usuarios', api);
    const u = userEvent.setup();
    const nav = await screen.findByRole('navigation', { name: 'Principal' });
    expect(within(nav).getByRole('link', { name: 'Usuários' })).toHaveAttribute('aria-current', 'page');
    await u.click(within(nav).getByRole('link', { name: 'Convites' }));
    expect(await screen.findByRole('heading', { name: 'Convites' })).toBeInTheDocument();
    expect(within(nav).getByRole('link', { name: 'Convites' })).toHaveAttribute('aria-current', 'page');
    expect(window.location.pathname).toBe('/admin/convites');
    expect(api.listInvitations).toHaveBeenCalledWith({ email: '', status: '', page: 1, pageSize: 20 }, expect.anything());
    await u.click(within(nav).getByRole('link', { name: 'Usuários' }));
    expect(await screen.findByRole('heading', { name: 'Usuários' })).toBeInTheDocument();
  });

  it('sem sessão leva ao login e não consulta convites', async () => {
    const api = mockAdmin();
    api.session.mockResolvedValue({ ok: false, error: { kind: 'unauthenticated' } });
    const go = renderAdmin('/admin/convites', api);
    await waitFor(() => expect(go).toHaveBeenCalledWith('/bff/login?returnUrl=%2Fadmin%2Fconvites'));
    expect(api.listInvitations).not.toHaveBeenCalled();
  });

  it('lista com e-mail, datas, status e as ações certas para cada estado', async () => {
    const api = mockAdmin();
    api.listInvitations.mockResolvedValue(ok(pageOf([
      inv({ invitationId: 'a1', email: 'p@example.test', status: 'Pending' }),
      inv({ invitationId: 'a2', email: 'c@example.test', status: 'Consumed', consumedAt: '2030-01-02T10:00:00Z' }),
      inv({ invitationId: 'a3', email: 'e@example.test', status: 'Expired' }),
      inv({ invitationId: 'a4', email: 'r@example.test', status: 'Revoked', revokedAt: '2030-01-02T10:00:00Z' }),
    ])));
    renderAdmin('/admin/convites', api);
    const table = await screen.findByRole('table');
    const row = (email: string) => within(table).getByText(email).closest('tr') as HTMLElement;
    expect(within(row('p@example.test')).getByLabelText('Status do convite: Pendente')).toBeInTheDocument();
    expect(within(row('c@example.test')).getByLabelText('Status do convite: Utilizado')).toBeInTheDocument();
    expect(within(row('e@example.test')).getByLabelText('Status do convite: Expirado')).toBeInTheDocument();
    expect(within(row('r@example.test')).getByLabelText('Status do convite: Revogado')).toBeInTheDocument();
    expect(within(row('p@example.test')).getByRole('button', { name: /Revogar/ })).toBeInTheDocument();
    expect(within(row('p@example.test')).queryByRole('button', { name: /Reemitir/ })).not.toBeInTheDocument();
    for (const e of ['e@example.test', 'r@example.test']) {
      expect(within(row(e)).getByRole('button', { name: /Reemitir/ })).toBeInTheDocument();
      expect(within(row(e)).queryByRole('button', { name: /Revogar/ })).not.toBeInTheDocument();
    }

    expect(within(row('c@example.test')).queryByRole('button')).not.toBeInTheDocument(); // consumido: nada a fazer
    expect(document.body.textContent).not.toMatch(/agwi_|token/i); // a lista nunca traz nem pede token
    expect(screen.getByText(/Página 1 de 1 · 4 convites/)).toBeInTheDocument();
  });

  it('estado vazio, filtro por e-mail (validado), filtro por status e paginação com parâmetros da API', async () => {
    const api = mockAdmin();
    api.listInvitations.mockImplementation(async (q) => ok(pageOf(q.email === 'zero@example.test' ? [] : [inv()], q.email === 'zero@example.test' ? {} : { page: q.page, totalPages: 3, totalCount: 55 })));
    renderAdmin('/admin/convites', api);
    const u = userEvent.setup();
    await screen.findByRole('table');
    await u.type(screen.getByLabelText('E-mail do destinatário'), 'invalido{Enter}');
    expect(screen.getByText('Informe o e-mail completo do destinatário.')).toBeInTheDocument();
    expect(api.listInvitations).toHaveBeenCalledTimes(1); // e-mail inválido não vai à API
    await u.clear(screen.getByLabelText('E-mail do destinatário'));
    await u.type(screen.getByLabelText('E-mail do destinatário'), 'zero@example.test{Enter}');
    expect(await screen.findByText('Nenhum convite encontrado com estes filtros.')).toBeInTheDocument();
    expect(api.listInvitations).toHaveBeenLastCalledWith({ email: 'zero@example.test', status: '', page: 1, pageSize: 20 }, expect.anything());
    await u.clear(screen.getByLabelText('E-mail do destinatário'));
    await u.type(screen.getByLabelText('E-mail do destinatário'), 'ana@example.test{Enter}');
    await screen.findByText(/Página 1 de 3 · 55 convites/);
    await u.selectOptions(screen.getByLabelText('Status'), 'Revoked');
    await waitFor(() => expect(api.listInvitations).toHaveBeenLastCalledWith({ email: 'ana@example.test', status: 'Revoked', page: 1, pageSize: 20 }, expect.anything()));
    await u.click(screen.getByRole('button', { name: 'Próxima' }));
    await waitFor(() => expect(api.listInvitations).toHaveBeenLastCalledWith(expect.objectContaining({ page: 2, pageSize: 20 }), expect.anything()));
    expect(window.location.search).toBe(''); // o e-mail filtrado não vai para a URL
  });

  it('erro de consulta e limite de requisições com contagem regressiva, sem repetir sozinho', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = mockAdmin();
    api.listInvitations.mockResolvedValueOnce({ ok: false, error: { kind: 'rate-limited', retryAfterSeconds: 9 } }).mockResolvedValue(ok(pageOf([inv()])));
    renderAdmin('/admin/convites', api);
    const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    expect(await screen.findByText('Muitas requisições.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Tente novamente em 9s/ })).toBeDisabled();
    await act(async () => { await vi.advanceTimersByTimeAsync(9000); });
    expect(api.listInvitations).toHaveBeenCalledTimes(1);
    await u.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    expect(await screen.findByRole('table')).toBeInTheDocument();
  });
});

async function createInvitation(u: ReturnType<typeof userEvent.setup>, email = 'nova@example.test') {
  await u.type(screen.getByLabelText('E-mail do destinatário'), email);
  await u.click(screen.getByRole('button', { name: 'Criar convite' }));
}

describe('criação e compartilhamento', () => {
  it('valida e-mail e validade (1 a 168 horas) antes de enviar', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/convites/novo', api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo convite' });
    expect(screen.getByLabelText('Validade (horas)')).toHaveValue('72');
    await u.click(screen.getByRole('button', { name: 'Criar convite' }));
    expect(screen.getByText('Informe o e-mail do destinatário.')).toBeInTheDocument();
    expect(screen.getByLabelText('E-mail do destinatário')).toHaveFocus();
    await u.type(screen.getByLabelText('E-mail do destinatário'), 'x@example.test');
    for (const bad of ['0', '169', 'abc', '']) {
      await u.clear(screen.getByLabelText('Validade (horas)'));
      if (bad) await u.type(screen.getByLabelText('Validade (horas)'), bad);
      await u.click(screen.getByRole('button', { name: 'Criar convite' }));
      expect(screen.getByText('Informe de 1 a 168 horas.')).toBeInTheDocument();
    }

    expect(api.createInvitation).not.toHaveBeenCalled();
  });

  it('cria com CSRF e exibe o link /convite#t=… na origem configurada, com os avisos e sem guardar o token', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/convites/novo', api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo convite' });
    await createInvitation(u);
    expect(await screen.findByRole('heading', { name: 'Convite criado' })).toBeInTheDocument();
    expect(api.createInvitation).toHaveBeenCalledWith({ email: 'nova@example.test', validityHours: 72 }, CSRF);
    const link = screen.getByLabelText('Link do convite') as HTMLInputElement;
    expect(link.value).toBe(`${ORIGIN}/convite#t=${TOKEN}`);
    expect(link).toHaveAttribute('readonly');
    expect(screen.getByText(/credencial temporária/)).toBeInTheDocument();
    expect(screen.getByText(/somente agora/)).toBeInTheDocument();
    expect(screen.getByText(/não pode ser recuperado depois/)).toBeInTheDocument();
    expect(screen.getByText(/canal apropriado/)).toBeInTheDocument();
    expect(screen.getByText(/deixa de funcionar em/)).toBeInTheDocument();
    // nada de token em URL, storage, cookies ou console
    expect(window.location.href).not.toContain('agwi_');
    expect(window.location.hash).toBe('');
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(document.cookie).toBe('');
    for (const spy of consoleSpies) expect(spy).not.toHaveBeenCalled();
    expect(api.createInvitation).toHaveBeenCalledTimes(1);
  });

  it('a origem do link é a configurada, nunca a do navegador, e vem sem barra final', () => {
    expect(buildInviteLink('https://portal.example.test/', TOKEN)).toBe(`https://portal.example.test/convite#t=${TOKEN}`);
    expect(buildInviteLink('https://portal.example.test', TOKEN)).toBe(`https://portal.example.test/convite#t=${TOKEN}`);
    expect(buildInviteLink('https://portal.example.test', TOKEN)).not.toContain(window.location.origin === 'https://portal.example.test' ? 'zzz' : window.location.origin);
  });

  it('sem origem pública configurada não monta link (nem arrisca outra origem) e orienta revogar', async () => {
    const api = mockAdmin();
    api.session.mockResolvedValue(ok({ ...ME, publicBaseUrl: null as unknown as string }));
    renderAdmin('/admin/convites/novo', api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo convite' });
    await createInvitation(u);
    expect(await screen.findByText('Origem pública não configurada.')).toBeInTheDocument();
    expect(screen.queryByLabelText('Link do convite')).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain(TOKEN);
  });

  it('copiar o link usa a área de transferência e dá feedback; falha orienta copiar à mão', async () => {
    const write = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('negado'));
    renderAdmin('/admin/convites/novo', mockAdmin());
    const u = userEvent.setup();
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: write }, configurable: true }); // depois do setup, que instala um clipboard próprio
    await screen.findByRole('heading', { name: 'Novo convite' });
    await createInvitation(u);
    await screen.findByRole('heading', { name: 'Convite criado' });
    await u.click(screen.getByRole('button', { name: 'Copiar link' }));
    expect(write).toHaveBeenCalledWith(`${ORIGIN}/convite#t=${TOKEN}`);
    expect(await screen.findByText('Link copiado.')).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Copiar link' }));
    expect(await screen.findByText(/Não foi possível copiar automaticamente/)).toBeInTheDocument();
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it('o link só existe na resposta inicial: ao sair da tela ou emitir outro, o token some da memória e da tela', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/convites/novo', api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo convite' });
    await createInvitation(u);
    await screen.findByLabelText('Link do convite');
    await u.click(screen.getByRole('link', { name: 'Voltar para convites' }));
    await screen.findByRole('heading', { name: 'Convites' });
    expect(document.body.innerHTML).not.toContain(TOKEN);
    await u.click(screen.getByRole('link', { name: 'Novo convite' }));
    await screen.findByRole('heading', { name: 'Novo convite' });
    expect(screen.queryByLabelText('Link do convite')).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain(TOKEN);
    await createInvitation(u, 'outra@example.test');
    await screen.findByLabelText('Link do convite');
    await u.click(screen.getByRole('button', { name: 'Emitir outro convite' }));
    expect(screen.queryByLabelText('Link do convite')).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain(TOKEN);
    expect(screen.getByLabelText('E-mail do destinatário')).toHaveValue('');
  });

  it('erros do backend: identidade existente, convite ativo, limite diário e validade; nada de token', async () => {
    const api = mockAdmin();
    const cases: [Parameters<typeof api.createInvitation.mockResolvedValueOnce>[0], string][] = [
      [{ ok: false, error: { kind: 'conflict', fields: ['Email'] } }, 'Dados já em uso.'],
      [{ ok: false, error: { kind: 'invitation-already-pending' } }, 'Já existe um convite ativo para este e-mail.'],
      [{ ok: false, error: { kind: 'invitation-limit-reached' } }, 'Limite de convites atingido.'],
      [{ ok: false, error: { kind: 'invalid-validity' } }, 'Validade fora da faixa.'],
      [{ ok: false, error: { kind: 'validation', fields: ['Email'] } }, 'Confira os dados.'],
    ];
    for (const [r] of cases) api.createInvitation.mockResolvedValueOnce(r);
    renderAdmin('/admin/convites/novo', api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo convite' });
    await u.type(screen.getByLabelText('E-mail do destinatário'), 'dup@example.test');
    for (const [, title] of cases) {
      await u.click(screen.getByRole('button', { name: 'Criar convite' }));
      expect(await screen.findByText(title)).toBeInTheDocument();
    }

    expect(document.body.textContent).not.toMatch(/agwi_|Exception|Npgsql/);
  });

  it('limite de requisições desabilita o botão pelo Retry-After; falha de comunicação ou resultado desconhecido nunca recria sozinho', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = mockAdmin();
    api.createInvitation
      .mockResolvedValueOnce({ ok: false, error: { kind: 'rate-limited', retryAfterSeconds: 20 } })
      .mockResolvedValueOnce({ ok: false, error: { kind: 'network' } })
      .mockResolvedValueOnce({ ok: false, error: { kind: 'outcome-unknown' } });
    renderAdmin('/admin/convites/novo', api);
    const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await screen.findByRole('heading', { name: 'Novo convite' });
    await createInvitation(u);
    expect(await screen.findByText('Muitas requisições.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Aguarde 20s/ })).toBeDisabled();
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });
    await u.click(screen.getByRole('button', { name: 'Criar convite' }));
    expect(await screen.findByText('Falha de comunicação.')).toBeInTheDocument();
    expect(screen.getByText(/Confira a lista de convites antes de tentar novamente/)).toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(10 * 60_000); });
    expect(api.createInvitation).toHaveBeenCalledTimes(2); // nada automático, mesmo depois de muito tempo
    await u.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    expect(await screen.findByText('Resultado desconhecido.')).toBeInTheDocument();
    expect(api.createInvitation).toHaveBeenCalledTimes(3);
  });

  it('clique repetido durante a criação gera uma única requisição', async () => {
    let release!: (r: Result<{ invitationId: string; email: string; createdAt: string; expiresAt: string; token: string }>) => void;
    const api = mockAdmin();
    api.createInvitation.mockImplementation(() => new Promise((r) => { release = r; }));
    renderAdmin('/admin/convites/novo', api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo convite' });
    await createInvitation(u);
    await u.click(screen.getByRole('button', { name: /Criando/ }));
    await u.keyboard('{Enter}');
    expect(api.createInvitation).toHaveBeenCalledTimes(1);
    await act(async () => { release(ok({ invitationId: ID1, email: 'nova@example.test', createdAt: '2030-01-01T10:00:00Z', expiresAt: '2030-01-04T10:00:00Z', token: TOKEN })); });
    await screen.findByRole('heading', { name: 'Convite criado' });
  });
});

describe('revogação e reemissão', () => {
  it('revogar pede confirmação, usa o CSRF da sessão e atualiza o status na lista', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/convites', api);
    const u = userEvent.setup();
    const trigger = await screen.findByRole('button', { name: /Revogar/ });
    await u.click(trigger);
    const dialog = screen.getByRole('dialog', { name: 'Revogar este convite?' });
    expect(within(dialog).getByRole('button', { name: 'Cancelar' })).toHaveFocus();
    await u.keyboard('{Escape}');
    expect(api.revokeInvitation).not.toHaveBeenCalled();
    await u.click(trigger);
    await u.click(screen.getByRole('button', { name: 'Confirmar revogação' }));
    expect(await screen.findByText('Convite revogado.')).toBeInTheDocument();
    expect(api.revokeInvitation).toHaveBeenCalledWith(ID1, CSRF);
    const table = screen.getByRole('table');
    expect(within(table).getByLabelText('Status do convite: Revogado')).toBeInTheDocument();
    expect(within(table).queryByRole('button', { name: /Revogar/ })).not.toBeInTheDocument(); // não se revoga duas vezes
    expect(within(table).getByRole('button', { name: /Reemitir/ })).toBeInTheDocument();
  });

  it('revogação repetida (já revogado), convite já utilizado/expirado e falhas são tratados sem repetir sozinho', async () => {
    const cases: [Result<{ invitationId: string; changed: boolean; revokedAt: string | null }>, string][] = [
      [ok({ invitationId: ID1, changed: false, revokedAt: '2030-01-02T10:00:00Z' }), 'Nenhuma alteração.'],
      [{ ok: false, error: { kind: 'invitation-consumed' } }, 'O convite já foi utilizado.'],
      [{ ok: false, error: { kind: 'invitation-expired' } }, 'O convite já expirou.'],
      [{ ok: false, error: { kind: 'rate-limited', retryAfterSeconds: 5 } }, 'Muitas requisições.'],
      [{ ok: false, error: { kind: 'outcome-unknown' } }, 'Resultado desconhecido.'],
      [{ ok: false, error: { kind: 'network' } }, 'Falha de comunicação.'],
    ];
    for (const [result, title] of cases) {
      const api = mockAdmin();
      api.revokeInvitation.mockResolvedValue(result);
      renderAdmin('/admin/convites', api);
      const u = userEvent.setup();
      await u.click(await screen.findByRole('button', { name: /Revogar/ }));
      await u.click(screen.getByRole('button', { name: 'Confirmar revogação' }));
      expect(await screen.findByText(title)).toBeInTheDocument();
      expect(api.revokeInvitation).toHaveBeenCalledTimes(1);
      await new Promise((r) => setTimeout(r, 30));
      expect(api.revokeInvitation).toHaveBeenCalledTimes(1); // nunca repetido sozinho
      if (title === 'Nenhuma alteração.') expect(screen.getByLabelText('Status do convite: Revogado')).toBeInTheDocument();
      else expect(screen.getByLabelText('Status do convite: Pendente')).toBeInTheDocument();
      cleanup();
    }
  });

  it('reemitir leva ao formulário já com o e-mail, sem colocá-lo na URL, e cria convite novo (token novo)', async () => {
    const api = mockAdmin();
    api.listInvitations.mockResolvedValue(ok(pageOf([inv({ status: 'Revoked', revokedAt: '2030-01-02T10:00:00Z', email: 'volta@example.test' })])));
    renderAdmin('/admin/convites', api);
    const u = userEvent.setup();
    await u.click(await screen.findByRole('button', { name: /Reemitir/ }));
    expect(await screen.findByRole('heading', { name: 'Novo convite' })).toBeInTheDocument();
    expect(window.location.pathname).toBe('/admin/convites/novo');
    expect(window.location.href).not.toContain('volta');
    expect(screen.getByLabelText('E-mail do destinatário')).toHaveValue('volta@example.test');
    await u.click(screen.getByRole('button', { name: 'Criar convite' }));
    await screen.findByLabelText('Link do convite');
    expect(api.createInvitation).toHaveBeenCalledWith({ email: 'volta@example.test', validityHours: 72 }, CSRF);
    // o rascunho é lido uma única vez: um novo formulário abre vazio
    await u.click(screen.getByRole('link', { name: 'Voltar para convites' }));
    await u.click(await screen.findByRole('link', { name: 'Novo convite' }));
    expect(await screen.findByLabelText('E-mail do destinatário')).toHaveValue('');
  });

  it('reemissão após expiração usa o mesmo caminho e respeita o limite diário informado pelo backend', async () => {
    const api = mockAdmin();
    api.listInvitations.mockResolvedValue(ok(pageOf([inv({ status: 'Expired', email: 'exp@example.test' })])));
    api.createInvitation.mockResolvedValueOnce({ ok: false, error: { kind: 'invitation-limit-reached' } });
    renderAdmin('/admin/convites', api);
    const u = userEvent.setup();
    await u.click(await screen.findByRole('button', { name: /Reemitir/ }));
    await screen.findByRole('heading', { name: 'Novo convite' });
    await u.click(screen.getByRole('button', { name: 'Criar convite' }));
    expect(await screen.findByText('Limite de convites atingido.')).toBeInTheDocument();
    expect(screen.getByText(/cinco convites/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Link do convite')).not.toBeInTheDocument();
  });
});
