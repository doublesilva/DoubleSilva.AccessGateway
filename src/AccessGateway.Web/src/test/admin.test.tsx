import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AdminApi, AdminUser, Provisioning, ProvisioningState, Result, UserPage } from '../api/admin';
import { AdminShell } from '../admin/AdminShell';
import { App } from '../App';

const CSRF = 'csrf-token-XYZ-123456789';
const ME = { isAdmin: true, name: 'Ana Admin', username: 'ana', email: 'ana@example.test', csrfToken: CSRF, publicBaseUrl: 'https://portal.example.test' };
const CPF = '52998224725';

const user = (over: Partial<AdminUser> = {}): AdminUser => ({ personId: '11111111-1111-4111-8111-111111111111', fullName: 'Maria Souza', username: 'maria.souza', email: 'maria@example.test', phone: '+5551999990001', status: 'Pending', identityVersion: 3, ...over });

const pageOf = (items: AdminUser[], over: Partial<UserPage> = {}): UserPage => ({ items, page: 1, pageSize: 20, totalCount: items.length, totalPages: 1, ...over });

const prov = (status: ProvisioningState = 'Synchronized', over: Partial<Provisioning> = {}): Provisioning => ({
  overallStatus: status, identityVersion: 3, lastOperationType: 'CreateUser', lastOperationStatus: 'Succeeded', lastOperationAt: '2030-01-02T10:00:00Z',
  pendingCount: 0, processingCount: 0, failedCount: 0, reconciliationRequiredCount: 0, lastSucceededIdentityVersion: 3, ...over,
});

const ok = <T,>(data: T): Result<T> => ({ ok: true, data });

function mockAdmin(over: Partial<Record<keyof AdminApi, unknown>> = {}) {
  const api = {
    session: vi.fn<AdminApi['session']>(async () => ok(ME)),
    logout: vi.fn<AdminApi['logout']>(async () => {}),
    list: vi.fn<AdminApi['list']>(async () => ok(pageOf([user()]))),
    get: vi.fn<AdminApi['get']>(async () => ok(user())),
    provisioning: vi.fn<AdminApi['provisioning']>(async () => ok(prov())),
    create: vi.fn<AdminApi['create']>(async () => ok({ user: user(), replayed: false })),
    update: vi.fn<AdminApi['update']>(async () => ok({ user: user({ identityVersion: 4 }), changed: true })),
    setStatus: vi.fn<AdminApi['setStatus']>(async () => ok({ user: user({ status: 'Active', identityVersion: 4 }), changed: true })),
    listAudit: vi.fn<AdminApi['listAudit']>(async () => ok({ items: [], page: 1, pageSize: 20, totalCount: 0, totalPages: 0 })),
    profile: vi.fn<AdminApi['profile']>(async () => ok({ cpfRegistered: false, cpf: null })),
    registerCpf: vi.fn<AdminApi['registerCpf']>(async () => ok({ cpfRegistered: true, cpf: null })),
    listInvitations: vi.fn<AdminApi['listInvitations']>(async () => ok({ items: [], page: 1, pageSize: 20, totalCount: 0, totalPages: 0 })),
    createInvitation: vi.fn<AdminApi['createInvitation']>(async () => { throw new Error('não esperado'); }),
    revokeInvitation: vi.fn<AdminApi['revokeInvitation']>(async () => { throw new Error('não esperado'); }),
  };
  Object.assign(api, over);
  return api;
}

function renderAdmin(path: string, api: AdminApi, goToLogin = vi.fn()) {
  window.history.replaceState(null, '', path);
  render(<AdminShell api={api} goToLogin={goToLogin} />);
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

describe('sessão e layout', () => {
  it('sem sessão leva ao login do BFF com retorno local, sem mostrar a área administrativa', async () => {
    const api = mockAdmin({ session: vi.fn(async () => ({ ok: false, error: { kind: 'unauthenticated' } })) });
    const go = renderAdmin('/admin/usuarios', api as unknown as AdminApi);
    await waitFor(() => expect(go).toHaveBeenCalledWith('/bff/login?returnUrl=%2Fadmin%2Fusuarios'));
    expect(screen.queryByRole('navigation', { name: 'Principal' })).not.toBeInTheDocument();
    expect(api.list).not.toHaveBeenCalled();
  });

  it('falha ao consultar a sessão mostra erro com nova tentativa, sem redirecionar', async () => {
    const api = mockAdmin({ session: vi.fn().mockResolvedValueOnce({ ok: false, error: { kind: 'network' } }).mockResolvedValue(ok(ME)) });
    const go = renderAdmin('/admin/usuarios', api as unknown as AdminApi);
    const user = userEvent.setup();
    expect(await screen.findByText('Portal indisponível')).toBeInTheDocument();
    expect(go).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    expect(await screen.findByRole('heading', { name: 'Usuários' })).toBeInTheDocument();
  });

  it('páginas de acesso negado e de login falho não consultam a sessão', () => {
    const api = mockAdmin();
    renderAdmin('/admin/acesso-negado', api);
    expect(screen.getByRole('heading', { name: 'Acesso negado' })).toBeInTheDocument();
    expect(api.session).not.toHaveBeenCalled();
    expect(screen.queryByRole('navigation', { name: 'Principal' })).not.toBeInTheDocument();
    cleanup();
    const go = renderAdmin('/admin/login-falhou', api);
    expect(screen.getByRole('heading', { name: 'Não foi possível entrar' })).toBeInTheDocument();
    void userEvent.setup().click(screen.getByRole('button', { name: 'Entrar novamente' }));
    return waitFor(() => expect(go).toHaveBeenCalledWith('/bff/login?returnUrl=%2Fadmin%2Fusuarios'));
  });

  it('mostra identidade do administrador, menu principal e sair com o token CSRF em memória', async () => {
    const api = mockAdmin();
    const go = renderAdmin('/admin/usuarios', api);
    expect(await screen.findByRole('heading', { name: 'Usuários' })).toBeInTheDocument();
    expect(screen.getByText('Ana Admin')).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'Principal' });
    expect(within(nav).getByRole('link', { name: 'Usuários' })).toHaveAttribute('aria-current', 'page');
    const menu = screen.getByRole('button', { name: 'Menu' });
    expect(menu).toHaveAttribute('aria-expanded', 'false');
    await userEvent.setup().click(menu);
    expect(menu).toHaveAttribute('aria-expanded', 'true');
    await userEvent.setup().click(screen.getByRole('button', { name: 'Sair' }));
    expect(api.logout).toHaveBeenCalledWith(CSRF);
    await waitFor(() => expect(go).toHaveBeenCalled());
    expect(document.body.innerHTML).not.toContain(CSRF);
  });

  it('a rota pública do convite não depende da sessão administrativa', () => {
    const api = mockAdmin();
    window.history.replaceState(null, '', '/convite');
    render(<App adminApi={api} pathname="/convite" />);
    expect(screen.getByRole('heading', { name: 'Convite necessário' })).toBeInTheDocument();
    expect(api.session).not.toHaveBeenCalled();
  });

  it('rota administrativa desconhecida mostra página não encontrada', async () => {
    renderAdmin('/admin/qualquer-coisa', mockAdmin());
    expect(await screen.findByRole('heading', { name: 'Página não encontrada' })).toBeInTheDocument();
  });
});

describe('listagem de usuários', () => {
  it('lista com status visuais e nunca mostra CPF; abre o detalhe', async () => {
    const api = mockAdmin({ list: vi.fn(async () => ok(pageOf([user(), user({ personId: '22222222-2222-4222-8222-222222222222', fullName: 'João Lima', username: 'joao', status: 'Active' }), user({ personId: '33333333-3333-4333-8333-333333333333', fullName: 'Rita Dias', username: 'rita', status: 'Disabled' })]))) });
    renderAdmin('/admin/usuarios', api as unknown as AdminApi);
    const table = await screen.findByRole('table');
    expect(within(table).getByLabelText('Status do cadastro: Pendente')).toBeInTheDocument();
    expect(within(table).getByLabelText('Status do cadastro: Ativo')).toBeInTheDocument();
    expect(within(table).getByLabelText('Status do cadastro: Desativado')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Maria Souza' })).toHaveAttribute('href', '/admin/usuarios/11111111-1111-4111-8111-111111111111');
    expect(document.body.textContent).not.toContain(CPF);
    expect(screen.getByText(/Página 1 de 1 · 3 usuários/)).toBeInTheDocument();
    expect(api.list).toHaveBeenCalledWith({ search: '', status: '', sortBy: 'username', sortDirection: 'asc', page: 1, pageSize: 20 }, expect.anything());
  });

  it('pesquisa, filtra por status, ordena e pagina com os parâmetros da API sem carregar tudo', async () => {
    const list = vi.fn(async (q: { page: number }) => ok(pageOf([user()], { page: q.page, totalPages: 3, totalCount: 55 })));
    renderAdmin('/admin/usuarios', mockAdmin({ list }) as unknown as AdminApi);
    const u = userEvent.setup();
    await screen.findByRole('table');
    await u.type(screen.getByLabelText('Pesquisar'), 'maria{Enter}');
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(expect.objectContaining({ search: 'maria', page: 1 }), expect.anything()));
    await u.selectOptions(screen.getByLabelText('Status'), 'Active');
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(expect.objectContaining({ search: 'maria', status: 'Active', page: 1 }), expect.anything()));
    await u.selectOptions(screen.getByLabelText('Ordenar por'), 'email');
    await u.selectOptions(screen.getByLabelText('Ordem'), 'desc');
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(expect.objectContaining({ sortBy: 'email', sortDirection: 'desc', page: 1 }), expect.anything()));
    await screen.findByText(/Página 1 de 3 · 55 usuários/);
    await u.click(screen.getByRole('button', { name: 'Próxima' }));
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(expect.objectContaining({ page: 2, pageSize: 20 }), expect.anything()));
    await screen.findByText(/Página 2 de 3/);
    expect(screen.getByRole('button', { name: 'Anterior' })).toBeEnabled();
    await u.selectOptions(screen.getByLabelText('Status'), '');
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(expect.objectContaining({ status: '', page: 1 }), expect.anything())); // filtro volta à primeira página
    expect(window.location.search).toBe(''); // o termo pesquisado não vai para a URL
  });

  it('estado vazio, erro com nova tentativa e limite de requisições com contagem regressiva', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const list = vi.fn<AdminApi['list']>()
      .mockResolvedValueOnce(ok(pageOf([])))
      .mockResolvedValueOnce({ ok: false, error: { kind: 'rate-limited', retryAfterSeconds: 7 } })
      .mockResolvedValue(ok(pageOf([user()])));
    renderAdmin('/admin/usuarios', mockAdmin({ list }) as unknown as AdminApi);
    const u = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    expect(await screen.findByText('Nenhum usuário encontrado com estes filtros.')).toBeInTheDocument();
    await u.selectOptions(screen.getByLabelText('Status'), 'Disabled');
    expect(await screen.findByText('Muitas requisições.')).toBeInTheDocument();
    const retry = screen.getByRole('button', { name: /Tente novamente em 7s/ });
    expect(retry).toBeDisabled();
    await act(async () => { await vi.advanceTimersByTimeAsync(7000); });
    expect(list).toHaveBeenCalledTimes(2); // sem repetição automática
    await u.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    expect(await screen.findByRole('table')).toBeInTheDocument();
  });

  it('sessão expirada durante a consulta devolve ao login', async () => {
    const go = renderAdmin('/admin/usuarios', mockAdmin({ list: vi.fn(async () => ({ ok: false, error: { kind: 'unauthenticated' } })) }) as unknown as AdminApi);
    await waitFor(() => expect(go).toHaveBeenCalled());
  });
});

async function fillCreate(u: ReturnType<typeof userEvent.setup>, over: Partial<Record<'username' | 'fullName' | 'email' | 'cpf' | 'phone', string>> = {}) {
  const v = { username: 'Nova.Pessoa', fullName: ' Nova Pessoa ', email: 'nova@example.test', cpf: '529.982.247-25', phone: '', ...over };
  await u.type(screen.getByLabelText('Nome de usuário'), v.username);
  await u.type(screen.getByLabelText('Nome completo'), v.fullName);
  await u.type(screen.getByLabelText('E-mail'), v.email);
  await u.type(screen.getByLabelText('CPF'), v.cpf);
  if (v.phone) await u.type(screen.getByLabelText(/Telefone/), v.phone);
}

describe('cadastro de usuário', () => {
  it('valida antes de enviar e foca o primeiro campo inválido', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/usuarios/novo', api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo usuário' });
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(api.create).not.toHaveBeenCalled();
    expect(screen.getByLabelText('Nome de usuário')).toHaveFocus();
    expect(screen.getByText('Informe o e-mail.')).toBeInTheDocument();
    expect(screen.getByText('Informe o CPF.')).toBeInTheDocument();
  });

  it('envia com Idempotency-Key UUID e CSRF, informa pendência de provisionamento e nunca guarda CPF', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/usuarios/novo', api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo usuário' });
    await fillCreate(u);
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByRole('heading', { name: 'Identidade cadastrada' })).toBeInTheDocument();
    expect(screen.getByText(/aguarda o provisionamento/)).toBeInTheDocument();
    expect(screen.queryByText(/pode autenticar|já está ativo/i)).not.toBeInTheDocument();
    const [input, key, csrf] = api.create.mock.calls[0]!;
    expect(input).toEqual({ username: 'nova.pessoa', fullName: 'Nova Pessoa', email: 'nova@example.test', cpf: CPF, phone: undefined });
    expect(key).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(csrf).toBe(CSRF);
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(document.cookie).toBe('');
    expect(document.body.textContent).not.toContain(CPF);
  });

  it('falha de comunicação ou resultado desconhecido reenvia com a MESMA chave; novo cadastro gera chave nova', async () => {
    const create = vi.fn<AdminApi['create']>()
      .mockResolvedValueOnce({ ok: false, error: { kind: 'network' } })
      .mockResolvedValueOnce({ ok: false, error: { kind: 'outcome-unknown' } })
      .mockResolvedValueOnce(ok({ user: user(), replayed: true }))
      .mockResolvedValue(ok({ user: user(), replayed: false }));
    renderAdmin('/admin/usuarios/novo', mockAdmin({ create }) as unknown as AdminApi);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo usuário' });
    await fillCreate(u);
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByText('Falha de comunicação.')).toBeInTheDocument();
    expect(create).toHaveBeenCalledTimes(1); // nada automático
    await u.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    expect(await screen.findByText('Resultado desconhecido.')).toBeInTheDocument();
    expect(screen.getByText(/não duplica o cadastro/)).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    expect(await screen.findByText('Cadastro já existente.')).toBeInTheDocument();
    const keys = create.mock.calls.map((c) => c[1]);
    expect(new Set(keys).size).toBe(1);
    expect(create.mock.calls[0]![0]).toEqual(create.mock.calls[1]![0]);
    await u.click(screen.getByRole('button', { name: 'Cadastrar outro' }));
    await fillCreate(u, { username: 'outra.pessoa', email: 'outra@example.test' });
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    await screen.findByRole('heading', { name: 'Identidade cadastrada' });
    expect(create.mock.calls[3]![1]).not.toBe(keys[0]);
  });

  it('chave usada com outro conteúdo oferece iniciar novo cadastro (nova chave)', async () => {
    const create = vi.fn<AdminApi['create']>()
      .mockResolvedValueOnce({ ok: false, error: { kind: 'idempotency-key-conflict' } })
      .mockResolvedValue(ok({ user: user(), replayed: false }));
    renderAdmin('/admin/usuarios/novo', mockAdmin({ create }) as unknown as AdminApi);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo usuário' });
    await fillCreate(u);
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByText('Cadastro anterior com outro conteúdo.')).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Iniciar um novo cadastro' }));
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    await screen.findByRole('heading', { name: 'Identidade cadastrada' });
    expect(create.mock.calls[1]![1]).not.toBe(create.mock.calls[0]![1]);
  });

  it('conflitos de unicidade e validação do servidor ficam nos campos, sem eco de valores', async () => {
    const create = vi.fn<AdminApi['create']>().mockResolvedValueOnce({ ok: false, error: { kind: 'conflict', fields: ['Email', 'Cpf'] } }).mockResolvedValueOnce({ ok: false, error: { kind: 'validation', fields: ['Phone'] } });
    renderAdmin('/admin/usuarios/novo', mockAdmin({ create }) as unknown as AdminApi);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo usuário' });
    await fillCreate(u);
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByText('Dados já em uso.')).toBeInTheDocument();
    expect(screen.getByLabelText('E-mail')).toBeInvalid();
    expect(screen.getByLabelText('CPF')).toBeInvalid();
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByText('Confira os dados.')).toBeInTheDocument();
    expect(screen.getByLabelText(/Telefone/)).toBeInvalid();
    expect(document.body.textContent).not.toContain(CPF);
  });

  it('clique repetido durante o envio gera uma única requisição', async () => {
    let release!: (r: Result<{ user: AdminUser; replayed: boolean }>) => void;
    const create = vi.fn<AdminApi['create']>(() => new Promise((r) => { release = r; }));
    renderAdmin('/admin/usuarios/novo', mockAdmin({ create }) as unknown as AdminApi);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo usuário' });
    await fillCreate(u);
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    await u.click(screen.getByRole('button', { name: /Enviando/ }));
    await u.keyboard('{Enter}');
    expect(create).toHaveBeenCalledTimes(1);
    await act(async () => { release(ok({ user: user(), replayed: false })); });
    await screen.findByRole('heading', { name: 'Identidade cadastrada' });
  });
});

describe('detalhe, edição e estado de provisionamento', () => {
  const ID = '11111111-1111-4111-8111-111111111111';

  it('mostra o status do cadastro separado do estado de sincronização, para todos os estados', async () => {
    for (const state of ['NotProvisioned', 'Pending', 'Processing', 'Synchronized', 'OutOfSync', 'Failed', 'ReconciliationRequired'] as ProvisioningState[]) {
      const api = mockAdmin({ provisioning: vi.fn(async () => ok(prov(state))) });
      renderAdmin(`/admin/usuarios/${ID}`, api as unknown as AdminApi);
      expect(await screen.findByLabelText('Status do cadastro: Pendente')).toBeInTheDocument();
      const label = await screen.findByLabelText(/^Sincronização: /);
      expect(label.textContent).toBe({ NotProvisioned: 'Não provisionado', Pending: 'Pendente', Processing: 'Em processamento', Synchronized: 'Sincronizado', OutOfSync: 'Desatualizado', Failed: 'Falhou', ReconciliationRequired: 'Requer reconciliação' }[state]);
      expect(screen.getByRole('heading', { name: 'Cadastro' })).toBeInTheDocument();
      expect(screen.getByRole('heading', { name: 'Sincronização com o diretório' })).toBeInTheDocument();
      cleanup();
    }
  });

  it('o CPF nunca é preenchido e só é enviado quando informado; só os campos alterados vão com a versão esperada', async () => {
    const api = mockAdmin();
    renderAdmin(`/admin/usuarios/${ID}`, api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Maria Souza' });
    expect(screen.getByLabelText(/^CPF/)).toHaveValue('');
    expect(screen.getByLabelText('Nome de usuário', { selector: 'input' })).toHaveAttribute('readonly');
    await u.clear(screen.getByLabelText('Nome completo'));
    await u.type(screen.getByLabelText('Nome completo'), 'Maria Souza Lima');
    await u.click(screen.getByRole('button', { name: 'Salvar alterações' }));
    expect(await screen.findByText('Dados atualizados.')).toBeInTheDocument();
    expect(api.update).toHaveBeenCalledWith(ID, { expectedVersion: 3, fullName: 'Maria Souza Lima' }, CSRF);
    expect(screen.getByLabelText(/^CPF/)).toHaveValue('');
    await u.type(screen.getByLabelText(/^CPF/), '529.982.247-25');
    await u.clear(screen.getByLabelText(/Telefone/));
    await u.click(screen.getByRole('button', { name: 'Salvar alterações' }));
    await waitFor(() => expect(api.update).toHaveBeenCalledTimes(2));
    expect(api.update.mock.calls[1]![1]).toEqual({ expectedVersion: 4, phone: null, cpf: CPF }); // sem fullName/email inalterados
    expect(document.body.textContent).not.toContain(CPF);
  });

  it('conflito de versão não sobrescreve: avisa, mantém o que foi digitado e só recarrega por ação do administrador', async () => {
    const update = vi.fn<AdminApi['update']>().mockResolvedValueOnce({ ok: false, error: { kind: 'version-conflict' } });
    const get = vi.fn<AdminApi['get']>().mockResolvedValueOnce(ok(user())).mockResolvedValue(ok(user({ fullName: 'Nome Vindo De Outro Admin', identityVersion: 9 })));
    renderAdmin(`/admin/usuarios/${ID}`, mockAdmin({ update, get }) as unknown as AdminApi);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Maria Souza' });
    await u.clear(screen.getByLabelText('Nome completo'));
    await u.type(screen.getByLabelText('Nome completo'), 'Minha Edicao');
    await u.click(screen.getByRole('button', { name: 'Salvar alterações' }));
    expect(await screen.findByText('O cadastro foi alterado por outra pessoa.')).toBeInTheDocument();
    expect(screen.getByLabelText('Nome completo')).toHaveValue('Minha Edicao'); // nada foi apagado
    expect(get).toHaveBeenCalledTimes(1);
    await u.click(screen.getByRole('button', { name: 'Recarregar dados atuais' }));
    expect(await screen.findByRole('heading', { name: 'Nome Vindo De Outro Admin' })).toBeInTheDocument();
    expect(screen.getByLabelText('Nome completo')).toHaveValue('Nome Vindo De Outro Admin');
    expect(screen.getByText('9')).toBeInTheDocument();
  });

  it('ativação pede confirmação, envia a versão esperada e não afirma acesso liberado', async () => {
    const api = mockAdmin();
    renderAdmin(`/admin/usuarios/${ID}`, api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Maria Souza' });
    const trigger = screen.getByRole('button', { name: 'Ativar' });
    await u.click(trigger);
    const dialog = screen.getByRole('dialog', { name: 'Ativar este cadastro?' });
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(within(dialog).getByRole('button', { name: 'Cancelar' })).toHaveFocus();
    expect(api.setStatus).not.toHaveBeenCalled();
    await u.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await waitFor(() => expect(trigger).toHaveFocus()); // o foco volta ao botão que abriu o diálogo
    await u.click(trigger);
    await u.click(screen.getByRole('button', { name: 'Confirmar ativação' }));
    expect(await screen.findByText('Ativação registrada.')).toBeInTheDocument();
    expect(api.setStatus).toHaveBeenCalledWith(ID, 'activate', 3, CSRF);
    expect(screen.getByText(/não é imediato/)).toBeInTheDocument();
    expect(screen.queryByText(/acesso liberado|já pode (entrar|autenticar)/i)).not.toBeInTheDocument();
    expect(screen.getByLabelText('Status do cadastro: Ativo')).toBeInTheDocument();
    expect(api.provisioning.mock.calls.length).toBeGreaterThanOrEqual(2); // o estado de sincronização foi consultado de novo
  });

  it('desativação, operação sem alteração e foco preso no diálogo', async () => {
    const setStatus = vi.fn<AdminApi['setStatus']>(async () => ok({ user: user({ status: 'Disabled', identityVersion: 3 }), changed: false }));
    renderAdmin(`/admin/usuarios/${ID}`, mockAdmin({ get: vi.fn(async () => ok(user({ status: 'Active' }))), setStatus }) as unknown as AdminApi);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Maria Souza' });
    expect(screen.queryByRole('button', { name: 'Ativar' })).not.toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Desativar' }));
    const dialog = screen.getByRole('dialog');
    await u.tab();
    expect(within(dialog).getByRole('button', { name: 'Confirmar desativação' })).toHaveFocus();
    await u.tab();
    expect(within(dialog).getByRole('button', { name: 'Cancelar' })).toHaveFocus(); // dá a volta dentro do diálogo
    await u.click(within(dialog).getByRole('button', { name: 'Confirmar desativação' }));
    expect(await screen.findByText('Nenhuma alteração.')).toBeInTheDocument();
    expect(setStatus).toHaveBeenCalledWith(ID, 'disable', 3, CSRF);
  });

  it('ativação com requisitos pendentes mostra as etapas de forma compreensível e não altera o status', async () => {
    const setStatus = vi.fn<AdminApi['setStatus']>(async () => ({ ok: false, error: { kind: 'activation-not-ready', pendingSteps: ['directoryAccount', 'initialPassword'] } }));
    renderAdmin(`/admin/usuarios/${ID}`, mockAdmin({ setStatus }) as unknown as AdminApi);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Maria Souza' });
    await u.click(screen.getByRole('button', { name: 'Ativar' }));
    await u.click(screen.getByRole('button', { name: 'Confirmar ativação' }));
    const alert = await screen.findByRole('alert');
    expect(within(alert).getByText('O cadastro ainda não está pronto para ativação.')).toBeInTheDocument();
    expect(within(alert).getByText('A conta ainda não foi criada no diretório.')).toBeInTheDocument();
    expect(within(alert).getByText('O convidado ainda não definiu a senha inicial.')).toBeInTheDocument();
    expect(screen.getByLabelText('Status do cadastro: Pendente')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/directoryAccount|initialPassword/);
  });

  it('conflito de versão, resultado desconhecido e falha de rede nas ações de status', async () => {
    const setStatus = vi.fn<AdminApi['setStatus']>()
      .mockResolvedValueOnce({ ok: false, error: { kind: 'version-conflict' } })
      .mockResolvedValueOnce({ ok: false, error: { kind: 'outcome-unknown' } })
      .mockResolvedValueOnce({ ok: false, error: { kind: 'network' } })
      .mockResolvedValueOnce({ ok: false, error: { kind: 'rate-limited', retryAfterSeconds: 30 } });
    renderAdmin(`/admin/usuarios/${ID}`, mockAdmin({ setStatus }) as unknown as AdminApi);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Maria Souza' });
    for (const text of ['O cadastro foi alterado por outra pessoa.', 'Resultado desconhecido.', 'Falha de comunicação.', 'Muitas requisições.']) {
      await u.click(screen.getByRole('button', { name: 'Ativar' }));
      await u.click(screen.getByRole('button', { name: 'Confirmar ativação' }));
      expect(await screen.findByText(text)).toBeInTheDocument();
    }

    expect(setStatus).toHaveBeenCalledTimes(4); // nunca repetido sozinho
    expect(document.body.textContent).not.toMatch(/Exception|Npgsql|LDAP|stack/i);
  });

  it('cadastro inexistente e falha do provisionamento têm mensagens próprias', async () => {
    renderAdmin(`/admin/usuarios/${ID}`, mockAdmin({ get: vi.fn(async () => ({ ok: false, error: { kind: 'not-found' } })) }) as unknown as AdminApi);
    expect(await screen.findByText('Não encontrado.')).toBeInTheDocument();
    cleanup();
    renderAdmin(`/admin/usuarios/${ID}`, mockAdmin({ provisioning: vi.fn(async () => ({ ok: false, error: { kind: 'unavailable' } })) }) as unknown as AdminApi);
    expect(await screen.findByText('Não foi possível consultar a sincronização.')).toBeInTheDocument();
    expect(screen.getByLabelText('Status do cadastro: Pendente')).toBeInTheDocument();
  });
});

describe('dados sensíveis', () => {
  it('a jornada administrativa não escreve em console, storage, cookies nem na URL', async () => {
    const api = mockAdmin();
    renderAdmin('/admin/usuarios/novo', api);
    const u = userEvent.setup();
    await screen.findByRole('heading', { name: 'Novo usuário' });
    await fillCreate(u);
    await u.click(screen.getByRole('button', { name: 'Cadastrar' }));
    await screen.findByRole('heading', { name: 'Identidade cadastrada' });
    for (const spy of consoleSpies) expect(spy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    expect(document.cookie).toBe('');
    expect(window.location.href).not.toMatch(new RegExp(`${CPF}|${CSRF}|nova.pessoa`));
  });
});

