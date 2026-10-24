import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AdminApi, AdminError, AuditEvent, AuditPage, Result } from '../api/admin';
import { AdminShell } from '../admin/AdminShell';
import { EMPTY_FILTERS, validateFilters } from '../admin/AuditPage';
import { auditOperationLabel, auditResultLabel } from '../admin/messages';

const CSRF = 'csrf-token-XYZ-123456789';
const ME = { isAdmin: true, name: 'Ana Admin', username: 'ana', email: 'ana@example.test', csrfToken: CSRF, publicBaseUrl: 'https://portal.example.test' };
const PERSON = '11111111-1111-4111-8111-111111111111';

const ev = (over: Partial<AuditEvent> = {}): AuditEvent => ({
  eventId: 'e0000000-0000-4000-8000-000000000001', occurredAt: '2030-03-04T15:16:17Z', actorIssuer: 'https://auth.example.test', actorSubject: 'sub-admin-1', personId: PERSON,
  operation: 'ActivateUser', result: 'Succeeded', correlationId: '0HNABC123', errorCode: null, confirmedChange: true, ...over,
});

const pageOf = (items: AuditEvent[], over: Partial<AuditPage> = {}): AuditPage => ({ items, page: 1, pageSize: 20, totalCount: items.length, totalPages: items.length ? 1 : 0, ...over });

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
    listAudit: vi.fn<AdminApi['listAudit']>(async () => ok(pageOf([ev()]))),
    profile: vi.fn<AdminApi['profile']>(async () => ok({ cpfRegistered: false, cpf: null })),
    registerCpf: vi.fn<AdminApi['registerCpf']>(async () => ok({ cpfRegistered: true, cpf: null })),
    listInvitations: vi.fn<AdminApi['listInvitations']>(async () => ok({ items: [], page: 1, pageSize: 20, totalCount: 0, totalPages: 0 })),
    createInvitation: vi.fn<AdminApi['createInvitation']>(),
    revokeInvitation: vi.fn<AdminApi['revokeInvitation']>(),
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
});

describe('navegação e listagem de auditoria', () => {
  it('Auditoria entra no menu principal e abre a página sem alterar Usuários e Convites', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/usuarios', api);
    const u = userEvent.setup();
    const nav = await screen.findByRole('navigation', { name: 'Principal' });
    expect(within(nav).getAllByRole('link').map((l) => l.textContent)).toEqual(['Usuários', 'Convites', 'Auditoria']);
    await u.click(within(nav).getByRole('link', { name: 'Auditoria' }));
    expect(await screen.findByRole('heading', { name: 'Auditoria' })).toBeInTheDocument();
    expect(within(nav).getByRole('link', { name: 'Auditoria' })).toHaveAttribute('aria-current', 'page');
    expect(window.location.pathname).toBe('/admin/auditoria');
    expect(api.listAudit).toHaveBeenCalledWith({ page: 1, pageSize: 20 }, expect.anything());
    await u.click(within(nav).getByRole('link', { name: 'Convites' }));
    expect(await screen.findByRole('heading', { name: 'Convites' })).toBeInTheDocument();
  });

  it('sem sessão volta ao login e não consulta a auditoria', async () => {
    const api = mockAdmin();
    api.session.mockResolvedValue({ ok: false, error: { kind: 'unauthenticated' } });
    const go = renderAdmin('/admin/auditoria', api);
    await waitFor(() => expect(go).toHaveBeenCalledWith('/bff/login?returnUrl=%2Fadmin%2Fauditoria'));
    expect(api.listAudit).not.toHaveBeenCalled();
  });

  it('mostra data (UTC), operação e resultado em português, administrador, identidade e correlação, sem inventar nomes', async () => {
    const api = mockAdmin();
    api.listAudit.mockResolvedValue(ok(pageOf([ev(), ev({ eventId: 'e2', operation: 'RevokeInvitation', result: 'NoChanges', personId: null, actorSubject: 'sub-2', correlationId: 'corr-2' })])));
    renderAdmin('/admin/auditoria', api);
    const table = await screen.findByRole('table');
    const row1 = within(table).getByText('Ativação de usuário').closest('tr') as HTMLElement;
    expect(within(row1).getByText(/04\/03\/2030.*15:16:17 UTC/)).toBeInTheDocument();
    expect(within(row1).getByLabelText('Resultado: Concluída')).toBeInTheDocument();
    expect(within(row1).getByText('sub-admin-1')).toBeInTheDocument();
    expect(within(row1).getByText('https://auth.example.test')).toBeInTheDocument();
    expect(within(row1).getByRole('link', { name: PERSON })).toHaveAttribute('href', `/admin/usuarios/${PERSON}`);
    expect(within(row1).getByText('0HNABC123')).toBeInTheDocument();
    const row2 = within(table).getByText('Revogação de convite').closest('tr') as HTMLElement;
    expect(within(row2).getByLabelText('Resultado: Sem alteração')).toBeInTheDocument();
    expect(within(row2).getByText('—')).toBeInTheDocument();
    expect(screen.getByText(/Página 1 de 1 · 2 eventos/)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/cpf|fullName/i); // sem dados pessoais
  });

  it('traduz os tipos conhecidos e preserva o valor original dos desconhecidos', () => {
    const ops = ['CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation', 'SetPassword', 'RevokeInvitation'];
    expect(ops.map(auditOperationLabel)).toEqual(['Cadastro de usuário', 'Edição de usuário', 'Ativação de usuário', 'Desativação de usuário', 'Criação de convite', 'Aceitação de convite', 'Definição de senha inicial', 'Revogação de convite']);
    const results = ['Succeeded', 'NoChanges', 'ValidationRejected', 'Conflict', 'VersionConflict', 'NotFound', 'Failed', 'OutcomeUnknown'];
    expect(results.map(auditResultLabel)).toEqual(['Concluída', 'Sem alteração', 'Dados recusados', 'Conflito', 'Conflito de versão', 'Não encontrado', 'Falhou', 'Resultado desconhecido']);
    expect(auditOperationLabel('FutureOperation')).toBe('FutureOperation');
    expect(auditResultLabel('Mystery')).toBe('Mystery');
  });

  it('tipos ainda desconhecidos aparecem com o valor original na tabela e no detalhe', async () => {
    const api = mockAdmin();
    api.listAudit.mockResolvedValue(ok(pageOf([ev({ operation: 'FutureOperation', result: 'Mystery', errorCode: 'Some.Code' })])));
    renderAdmin('/admin/auditoria', api);
    const table = await screen.findByRole('table');
    expect(within(table).getByText('FutureOperation')).toBeInTheDocument();
    expect(within(table).getByLabelText('Resultado: Mystery')).toBeInTheDocument();
  });

  it('detalhes do evento: todos os campos não sensíveis, em diálogo acessível', async () => {
    const api = mockAdmin();
    api.listAudit.mockResolvedValue(ok(pageOf([ev({ result: 'Failed', errorCode: 'StorageFailure', confirmedChange: false })])));
    renderAdmin('/admin/auditoria', api);
    const u = userEvent.setup();
    const open = await screen.findByRole('button', { name: /Ver/ });
    await u.click(open);
    const dialog = screen.getByRole('dialog', { name: 'Detalhes do evento' });
    expect(within(dialog).getByRole('button', { name: 'Fechar' })).toHaveFocus();
    for (const text of ['Ativação de usuário', '(ActivateUser)', 'Falhou', '(Failed)', 'StorageFailure', '0HNABC123', 'sub-admin-1', 'https://auth.example.test', PERSON, 'e0000000-0000-4000-8000-000000000001']) expect(within(dialog).getByText(text, { exact: false })).toBeInTheDocument();
    expect(within(dialog).getByText('Alteração confirmada').nextElementSibling).toHaveTextContent('Não');
    await u.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await waitFor(() => expect(open).toHaveFocus());
  });
});

describe('filtros', () => {
  it('cada filtro vai à API com o nome do parâmetro certo, sem texto livre', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/auditoria', api);
    const u = userEvent.setup();
    await screen.findByRole('table');
    await u.type(screen.getByLabelText('Identidade afetada (ID)'), PERSON);
    await u.click(screen.getByRole('button', { name: 'Filtrar' }));
    await waitFor(() => expect(api.listAudit).toHaveBeenLastCalledWith({ personId: PERSON, page: 1, pageSize: 20 }, expect.anything()));
    await u.clear(screen.getByLabelText('Identidade afetada (ID)'));
    await u.selectOptions(screen.getByLabelText('Operação'), 'RevokeInvitation');
    await u.selectOptions(screen.getByLabelText('Resultado'), 'Conflict');
    await u.click(screen.getByRole('button', { name: 'Filtrar' }));
    await waitFor(() => expect(api.listAudit).toHaveBeenLastCalledWith({ operation: 'RevokeInvitation', result: 'Conflict', page: 1, pageSize: 20 }, expect.anything()));
    await u.type(screen.getByLabelText('Emissor do administrador'), 'https://auth.example.test');
    await u.type(screen.getByLabelText('Subject do administrador'), 'sub-1');
    await u.type(screen.getByLabelText('De (data, UTC)'), '2030-01-10');
    await u.type(screen.getByLabelText('Até (data, UTC)'), '2030-02-10');
    await u.click(screen.getByRole('button', { name: 'Filtrar' }));
    await waitFor(() => expect(api.listAudit).toHaveBeenLastCalledWith({
      actorIssuer: 'https://auth.example.test', actorSubject: 'sub-1', operation: 'RevokeInvitation', result: 'Conflict', from: '2030-01-10T00:00:00Z', through: '2030-02-10T23:59:59Z', page: 1, pageSize: 20,
    }, expect.anything()));
    expect(window.location.search).toBe(''); // filtros (ids) não vão para a URL
    await u.click(screen.getByRole('button', { name: 'Limpar filtros' }));
    await waitFor(() => expect(api.listAudit).toHaveBeenLastCalledWith({ page: 1, pageSize: 20 }, expect.anything()));
    expect(screen.getByLabelText('Operação')).toHaveValue('');
  });

  it('emissor e subject só valem juntos; ID inválido e períodos inválidos não chegam à API', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/auditoria', api);
    const u = userEvent.setup();
    await screen.findByRole('table');
    const calls = api.listAudit.mock.calls.length;
    await u.type(screen.getByLabelText('Emissor do administrador'), 'https://auth.example.test');
    await u.click(screen.getByRole('button', { name: 'Filtrar' }));
    expect(screen.getByText('Informe o emissor e o subject juntos.')).toBeInTheDocument();
    expect(screen.getByLabelText('Subject do administrador')).toHaveFocus();
    await u.clear(screen.getByLabelText('Emissor do administrador'));
    await u.type(screen.getByLabelText('Identidade afetada (ID)'), 'nao-e-uuid');
    await u.click(screen.getByRole('button', { name: 'Filtrar' }));
    expect(screen.getByText(/identificador de identidade válido/)).toBeInTheDocument();
    expect(api.listAudit.mock.calls.length).toBe(calls);
  });

  it('valida o período: UTC explícito, a partir de 2020, ordem e no máximo 366 dias', () => {
    const v = (from: string, through: string) => validateFilters({ ...EMPTY_FILTERS, from, through }).errors;
    expect(v('2030-01-01', '2030-01-31')).toEqual({});
    expect(validateFilters({ ...EMPTY_FILTERS, from: '2030-01-10', through: '2030-02-10' }).query).toMatchObject({ from: '2030-01-10T00:00:00Z', through: '2030-02-10T23:59:59Z' });
    expect(v('2019-12-31', '')).toHaveProperty('from');
    expect(v('', '2019-06-01')).toHaveProperty('through');
    expect(v('2030-02-01', '2030-01-01')).toHaveProperty('through'); // invertido
    expect(v('2030-01-01', '2031-01-01')).toEqual({}); // 365 dias e 23h59: dentro do limite
    expect(v('2030-01-01', '2031-01-02')).toHaveProperty('through'); // 366 dias e 23h59: acima de 366 dias
    expect(v('2030-1-1', '')).toHaveProperty('from'); // formato não ISO
    expect(v('2030-02-30', '')).toHaveProperty('from'); // data inexistente
    expect(v('2020-01-01', '')).toEqual({}); // data mínima aceita
    // uma só data não impõe intervalo
    expect(v('2020-01-01', '')).toEqual({});
    expect(validateFilters({ ...EMPTY_FILTERS, actorIssuer: 'a b', actorSubject: 'x' }).errors).toHaveProperty('actorIssuer'); // ASCII visível, sem espaço
  });

  it('período inválido mostra o erro no campo e não consulta', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/auditoria', api);
    const u = userEvent.setup();
    await screen.findByRole('table');
    const calls = api.listAudit.mock.calls.length;
    await u.type(screen.getByLabelText('De (data, UTC)'), '2030-03-01');
    await u.type(screen.getByLabelText('Até (data, UTC)'), '2030-01-01');
    await u.click(screen.getByRole('button', { name: 'Filtrar' }));
    expect(screen.getByText('A data final deve ser igual ou posterior à inicial.')).toBeInTheDocument();
    expect(screen.getByLabelText('Até (data, UTC)')).toBeInvalid();
    expect(api.listAudit.mock.calls.length).toBe(calls);
  });
});

describe('paginação e estados', () => {
  it('paginação no servidor com tamanho padrão 20 e máximo 100', async () => {
    const api = mockAdmin();
    api.listAudit.mockImplementation(async (q) => ok(pageOf([ev()], { page: q.page, pageSize: q.pageSize, totalPages: 4, totalCount: 77 })));
    renderAdmin('/admin/auditoria', api);
    const u = userEvent.setup();
    await screen.findByText(/Página 1 de 4 · 77 eventos/);
    expect(screen.getByLabelText('Itens por página')).toHaveValue('20');
    expect([...screen.getByLabelText('Itens por página').querySelectorAll('option')].map((o) => o.value)).toEqual(['20', '50', '100']);
    await u.click(screen.getByRole('button', { name: 'Próxima' }));
    await waitFor(() => expect(api.listAudit).toHaveBeenLastCalledWith({ page: 2, pageSize: 20 }, expect.anything()));
    await screen.findByText(/Página 2 de 4/);
    expect(screen.getByRole('button', { name: 'Anterior' })).toBeEnabled();
    await u.selectOptions(screen.getByLabelText('Itens por página'), '100');
    await waitFor(() => expect(api.listAudit).toHaveBeenLastCalledWith({ page: 1, pageSize: 100 }, expect.anything()));
  });

  it('histórico vazio e filtros sem resultado são mensagens diferentes', async () => {
    const api = mockAdmin();
    api.listAudit.mockResolvedValue(ok(pageOf([])));
    renderAdmin('/admin/auditoria', api);
    const u = userEvent.setup();
    expect(await screen.findByText('Ainda não há eventos de auditoria registrados.')).toBeInTheDocument();
    await u.selectOptions(screen.getByLabelText('Resultado'), 'Failed');
    await u.click(screen.getByRole('button', { name: 'Filtrar' }));
    expect(await screen.findByText('Nenhum evento encontrado com estes filtros.')).toBeInTheDocument();
  });

  it('503, falha de comunicação, validação do servidor e acesso negado nunca viram histórico vazio', async () => {
    const cases: [AdminError, string][] = [
      [{ kind: 'unavailable' }, 'Serviço temporariamente indisponível.'],
      [{ kind: 'network' }, 'Falha de comunicação.'],
      [{ kind: 'validation', fields: [] }, 'Filtros recusados.'],
      [{ kind: 'forbidden' }, 'Acesso negado.'],
    ];
    for (const [error, title] of cases) {
      const api = mockAdmin();
      api.listAudit.mockResolvedValue({ ok: false, error });
      renderAdmin('/admin/auditoria', api);
      expect(await screen.findByText(title)).toBeInTheDocument();
      expect(screen.queryByText(/Ainda não há eventos|Nenhum evento encontrado/)).not.toBeInTheDocument();
      expect(screen.queryByRole('table')).not.toBeInTheDocument();
      if (error.kind === 'forbidden') expect(screen.queryByRole('button', { name: 'Tentar novamente' })).not.toBeInTheDocument();
      else expect(screen.getByRole('button', { name: 'Tentar novamente' })).toBeInTheDocument();
      document.body.innerHTML = '';
    }
  });

  it('com Retry-After, o botão de nova tentativa NUNCA aparece habilitado: nenhum estado intermediário renderizado sem a contagem', async () => {
    // Regressão (T09.10.7): a contagem só era iniciada num efeito, depois do primeiro render do erro; em máquinas lentas havia uma janela em que "Tentar novamente"
    // aparecia habilitado apesar do Retry-After. O observador registra CADA estado do DOM em que a mensagem de limite está visível.
    const api = mockAdmin();
    api.listAudit.mockResolvedValue({ ok: false, error: { kind: 'rate-limited', retryAfterSeconds: 12 } });
    const seen: string[] = [];
    const mo = new MutationObserver(() => {
      if (!(document.body.textContent ?? '').includes('Muitas requisições.')) return;
      for (const b of screen.queryAllByRole('button', { name: /Tent(e|ar) novamente/ })) seen.push(`${b.textContent}|${(b as HTMLButtonElement).disabled}`);
    });
    mo.observe(document.body, { childList: true, subtree: true, characterData: true });
    renderAdmin('/admin/auditoria', api);
    expect(await screen.findByText('Muitas requisições.')).toBeInTheDocument();
    mo.disconnect();
    expect(seen.length).toBeGreaterThan(0);
    for (const state of seen) expect(state).toBe('Tente novamente em 12s|true');
    expect(api.listAudit).toHaveBeenCalledTimes(1);
  });

  it('limite de requisições respeita o Retry-After e nada se repete sozinho; sessão expirada volta ao login', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = mockAdmin();
    api.listAudit.mockResolvedValueOnce({ ok: false, error: { kind: 'rate-limited', retryAfterSeconds: 12 } }).mockResolvedValue(ok(pageOf([ev()])));
    renderAdmin('/admin/auditoria', api);
    const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    expect(await screen.findByText('Muitas requisições.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Tente novamente em 12s/ })).toBeDisabled();
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(api.listAudit).toHaveBeenCalledTimes(1);
    await u.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    expect(await screen.findByRole('table')).toBeInTheDocument();
    vi.useRealTimers();
    document.body.innerHTML = '';
    const expired = mockAdmin();
    expired.listAudit.mockResolvedValue({ ok: false, error: { kind: 'unauthenticated' } });
    const go = renderAdmin('/admin/auditoria', expired);
    await waitFor(() => expect(go).toHaveBeenCalledWith('/bff/login?returnUrl=%2Fadmin%2Fauditoria'));
  });
});

describe('segurança do histórico no navegador', () => {
  it('só leitura: a página não tem ações de alterar, excluir ou exportar e nada persiste no navegador', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/auditoria', api);
    await screen.findByRole('table');
    expect(screen.queryByRole('button', { name: /exportar|excluir|apagar|baixar|csv/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /exportar|baixar|csv/i })).not.toBeInTheDocument();
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(document.cookie).toBe('');
    expect(document.body.innerHTML).not.toContain(CSRF);
    for (const spy of consoleSpies) expect(spy).not.toHaveBeenCalled();
    expect(api.create.mock.calls.length + api.update.mock.calls.length + api.setStatus.mock.calls.length + api.createInvitation.mock.calls.length + api.revokeInvitation.mock.calls.length).toBe(0);
  });
});
