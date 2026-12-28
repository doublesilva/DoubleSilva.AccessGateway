import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { StrictMode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AdminApi, AdminError, Profile, Result, Session } from '../api/admin';
import { AdminShell } from '../admin/AdminShell';
import { loginUrl } from '../admin/useSession';
import { App } from '../App';
import { ProfileShell } from '../profile/ProfileShell';

/** Meu Perfil (T09.10.8): cadastro e consulta do próprio CPF pelo BFF; o CPF só em memória, nunca em storage, console ou URL. */

const CSRF = 'csrf-token-XYZ-123456789';
const CPF = '52998224725';
const ME: Session = { name: 'Ana Usuária', username: 'ana', email: 'ana@example.test', csrfToken: CSRF, publicBaseUrl: null, isAdmin: false };
const ok = <T,>(data: T): Result<T> => ({ ok: true, data });
const fail = <T,>(error: AdminError): Result<T> => ({ ok: false, error });

function mockApi(over: { session?: Result<Session>; profile?: Result<Profile> | (() => Promise<Result<Profile>>); register?: Result<Profile> } = {}) {
  const session = vi.fn<AdminApi['session']>(async () => over.session ?? ok(ME));
  const profile = vi.fn<AdminApi['profile']>(async () => (typeof over.profile === 'function' ? over.profile() : over.profile ?? ok({ cpfRegistered: false, cpf: null })));
  const registerCpf = vi.fn<AdminApi['registerCpf']>(async () => over.register ?? ok({ cpfRegistered: true, cpf: null }));
  const logout = vi.fn<AdminApi['logout']>(async () => {});
  const list = vi.fn(async () => ok({ items: [], page: 1, pageSize: 20, totalCount: 0, totalPages: 0 }));
  return { api: { session, profile, registerCpf, logout, list } as unknown as AdminApi, session, profile, registerCpf, logout, list };
}

const settle = () => act(async () => { await new Promise((r) => setTimeout(r, 120)); });

const consoleSpies = ['log', 'info', 'warn', 'error', 'debug'].map((m) => vi.spyOn(console, m as 'log').mockImplementation(() => {}));
beforeEach(() => {
  consoleSpies.forEach((s) => s.mockClear());
  localStorage.clear();
  sessionStorage.clear();
  window.history.replaceState(null, '', '/perfil');
});
afterEach(() => cleanup());

describe('Meu Perfil: CPF', () => {
  it('sem CPF cadastrado: valida no cliente, envia só os dígitos com o token CSRF e passa a mostrar o CPF mascarado', async () => {
    const m = mockApi();
    render(<ProfileShell api={m.api} goToLogin={vi.fn()} />);
    const field = await screen.findByLabelText('CPF');
    await userEvent.type(field, '123.456.789-00');
    await userEvent.click(screen.getByRole('button', { name: 'Salvar CPF' }));
    expect(m.registerCpf).not.toHaveBeenCalled(); // dígitos verificadores inválidos: nem chega à rede
    expect(screen.getByLabelText('CPF')).toBeInvalid(); // o campo é marcado como inválido e a mensagem aparece
    expect(m.registerCpf).not.toHaveBeenCalled();

    await userEvent.clear(field);
    await userEvent.type(field, '529.982.247-25');
    await userEvent.click(screen.getByRole('button', { name: 'Salvar CPF' }));
    await waitFor(() => expect(m.registerCpf).toHaveBeenCalledTimes(1));
    expect(m.registerCpf).toHaveBeenCalledWith(CPF, CSRF);
    expect(await screen.findByTestId('cpf-value')).toHaveTextContent('***.***.***-25');
    expect(screen.queryByLabelText('CPF')).not.toBeInTheDocument(); // o formulário some e o digitado não fica na tela
    await userEvent.click(screen.getByRole('button', { name: 'Mostrar CPF' }));
    expect(screen.getByTestId('cpf-value')).toHaveTextContent('529.982.247-25');
    await userEvent.click(screen.getByRole('button', { name: 'Ocultar CPF' }));
    expect(screen.getByTestId('cpf-value')).toHaveTextContent('***.***.***-25');
    expect(m.profile).toHaveBeenCalledTimes(1);
  });

  it('com CPF cadastrado: mostra mascarado, sem formulário, e explica que a alteração é administrativa', async () => {
    const m = mockApi({ profile: ok({ cpfRegistered: true, cpf: CPF }) });
    render(<ProfileShell api={m.api} goToLogin={vi.fn()} />);
    expect(await screen.findByTestId('cpf-value')).toHaveTextContent('***.***.***-25');
    expect(screen.queryByLabelText('CPF')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Salvar CPF' })).not.toBeInTheDocument();
    expect(screen.getByText(/procure o administrador/i)).toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain(CPF); // os 11 dígitos puros nunca estão no HTML (só mascarado ou formatado ao revelar)
  });

  it('CPF de outra pessoa: mensagem genérica, sem revelar de quem é nem repetir o número', async () => {
    const m = mockApi({ register: fail({ kind: 'cpf-in-use' }) });
    render(<ProfileShell api={m.api} goToLogin={vi.fn()} />);
    await userEvent.type(await screen.findByLabelText('CPF'), CPF);
    await userEvent.click(screen.getByRole('button', { name: 'Salvar CPF' }));
    expect(await screen.findByText(/Não foi possível usar este CPF/)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('outra pessoa');
    expect(screen.getByLabelText('CPF')).toBeInTheDocument(); // pode corrigir e tentar de novo
  });

  it('perfil que já tem CPF (mudou fora desta tela): recarrega e mostra o estado atual', async () => {
    const answers: Result<Profile>[] = [ok({ cpfRegistered: false, cpf: null }), ok({ cpfRegistered: true, cpf: CPF })];
    const m = mockApi({ profile: async () => answers.shift()!, register: fail({ kind: 'cpf-already-registered' }) });
    render(<ProfileShell api={m.api} goToLogin={vi.fn()} />);
    await userEvent.type(await screen.findByLabelText('CPF'), '111.444.777-35');
    await userEvent.click(screen.getByRole('button', { name: 'Salvar CPF' }));
    expect(await screen.findByTestId('cpf-value')).toHaveTextContent('***.***.***-25');
    expect(m.profile).toHaveBeenCalledTimes(2);
  });

  it.each<[AdminError, RegExp]>([
    [{ kind: 'rate-limited', retryAfterSeconds: 30 }, /30 s/],
    [{ kind: 'unavailable' }, /indisponível/],
    [{ kind: 'network' }, /indisponível/],
    [{ kind: 'outcome-unknown' }, /confirmar/],
    [{ kind: 'csrf' }, /Recarregue/],
    [{ kind: 'validation', fields: ['cpf'] }, /inválido/],
  ])('falha %o: erro controlado e o CPF continua editável', async (error, text) => {
    const m = mockApi({ register: fail(error) });
    render(<ProfileShell api={m.api} goToLogin={vi.fn()} />);
    await userEvent.type(await screen.findByLabelText('CPF'), CPF);
    await userEvent.click(screen.getByRole('button', { name: 'Salvar CPF' }));
    expect(await screen.findByText(text)).toBeInTheDocument();
    expect(m.registerCpf).toHaveBeenCalledTimes(1); // sem repetição automática
    await settle();
    expect(m.registerCpf).toHaveBeenCalledTimes(1);
  });

  it('perfil negado (cliente sem acesso) e falha ao carregar viram avisos, sem formulário', async () => {
    const denied = mockApi({ profile: fail({ kind: 'forbidden' }) });
    render(<ProfileShell api={denied.api} goToLogin={vi.fn()} />);
    expect(await screen.findByText(/não tem acesso ao perfil/)).toBeInTheDocument();
    cleanup();
    const broken = mockApi({ profile: fail({ kind: 'unavailable' }) });
    render(<ProfileShell api={broken.api} goToLogin={vi.fn()} />);
    expect(await screen.findByText(/Não foi possível carregar/)).toBeInTheDocument();
    await settle();
    expect(broken.profile).toHaveBeenCalledTimes(1);
  });
});

describe('Meu Perfil: sessão', () => {
  it('sem sessão (401 do /bff/user): leva ao login do Meu Perfil uma única vez', async () => {
    const m = mockApi({ session: fail({ kind: 'unauthenticated' }) });
    const go = vi.fn();
    render(<ProfileShell api={m.api} goToLogin={go} />);
    await waitFor(() => expect(go).toHaveBeenCalledTimes(1));
    await settle();
    expect(go).toHaveBeenCalledWith('/bff/login?returnUrl=%2Fperfil');
    expect(m.session).toHaveBeenCalledTimes(1);
    expect(m.profile).not.toHaveBeenCalled();
  });

  it('sessão que expira durante o uso (401 do perfil): login uma vez, sem repetir consultas', async () => {
    const m = mockApi({ profile: fail({ kind: 'unauthenticated' }) });
    const go = vi.fn();
    render(<ProfileShell api={m.api} goToLogin={go} />);
    await waitFor(() => expect(go).toHaveBeenCalledTimes(1));
    await settle();
    expect(go).toHaveBeenCalledTimes(1);
    expect(m.profile).toHaveBeenCalledTimes(1);
  });

  it('erro de rede na sessão: erro controlado, sem loop; nova tentativa só pelo botão', async () => {
    const m = mockApi({ session: fail({ kind: 'network' }) });
    render(<ProfileShell api={m.api} goToLogin={vi.fn()} />);
    expect(await screen.findByText('Portal indisponível')).toBeInTheDocument();
    await settle();
    expect(m.session).toHaveBeenCalledTimes(1);
    await userEvent.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    await settle();
    expect(m.session).toHaveBeenCalledTimes(2);
  });

  it('StrictMode: remontagem finita (uma sessão) e perfil sem tempestade; goToLogin padrão estável', async () => {
    const m = mockApi({ profile: ok({ cpfRegistered: true, cpf: CPF }) });
    render(<StrictMode><ProfileShell api={m.api} goToLogin={vi.fn()} /></StrictMode>);
    expect(await screen.findByTestId('cpf-value')).toBeInTheDocument();
    await settle();
    expect(m.session).toHaveBeenCalledTimes(1);
    expect(m.profile.mock.calls.length).toBeLessThanOrEqual(2);
    cleanup();
    const unauth = mockApi({ session: fail({ kind: 'unauthenticated' }) });
    render(<StrictMode><ProfileShell api={unauth.api} /></StrictMode>); // sem goToLogin: o padrão não pode ser recriado a cada render
    await settle();
    expect(unauth.session.mock.calls.length).toBeLessThanOrEqual(2);
  });

  it('logout encerra a sessão e vai à página de saída (não ao login, que entraria de novo sozinho)', async () => {
    const m = mockApi();
    const go = vi.fn();
    render(<ProfileShell api={m.api} goToLogin={go} />);
    await screen.findByLabelText('CPF');
    await userEvent.click(screen.getByRole('button', { name: 'Sair' }));
    await waitFor(() => expect(go).toHaveBeenCalledTimes(1));
    expect(m.logout).toHaveBeenCalledWith(CSRF);
    expect(go).toHaveBeenCalledWith('/saiu');
    expect(m.session).toHaveBeenCalledTimes(1);
  });

  it('tem um único conteúdo principal e um único título de nível 1', async () => {
    const m = mockApi();
    render(<ProfileShell api={m.api} goToLogin={vi.fn()} />);
    await screen.findByLabelText('CPF');
    expect(screen.getAllByRole('main')).toHaveLength(1);
    expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
    expect(screen.getByRole('main')).not.toContainElement(screen.getByRole('button', { name: 'Sair' }));
  });

  it('administrador vê o atalho para a administração; usuário comum não', async () => {
    const admin = mockApi({ session: ok({ ...ME, isAdmin: true }) });
    render(<ProfileShell api={admin.api} goToLogin={vi.fn()} />);
    expect(await screen.findByRole('link', { name: 'Administração' })).toHaveAttribute('href', '/admin/usuarios');
    cleanup();
    const common = mockApi();
    render(<ProfileShell api={common.api} goToLogin={vi.fn()} />);
    await screen.findByLabelText('CPF');
    expect(screen.queryByRole('link', { name: 'Administração' })).not.toBeInTheDocument();
  });
});

describe('Meu Perfil: proteção do CPF no navegador', () => {
  it('o CPF nunca vai para storage, console ou URL', async () => {
    const m = mockApi();
    render(<ProfileShell api={m.api} goToLogin={vi.fn()} />);
    await userEvent.type(await screen.findByLabelText('CPF'), '529.982.247-25');
    await userEvent.click(screen.getByRole('button', { name: 'Salvar CPF' }));
    await screen.findByTestId('cpf-value');
    await userEvent.click(screen.getByRole('button', { name: 'Mostrar CPF' }));
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(window.location.href).not.toContain(CPF);
    expect(window.location.href).not.toContain('529');
    expect(consoleSpies.every((s) => s.mock.calls.length === 0)).toBe(true);
  });
});

describe('Área administrativa com sessão de usuário comum', () => {
  it('sessão sem perfil de administrador: acesso negado com atalho ao Meu Perfil, e nenhuma chamada administrativa', async () => {
    window.history.replaceState(null, '', '/admin/usuarios');
    const m = mockApi();
    render(<AdminShell api={m.api} goToLogin={vi.fn()} />);
    expect(await screen.findByText('Acesso negado')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Ir para o meu perfil' })).toHaveAttribute('href', '/perfil');
    await settle();
    expect(m.list).not.toHaveBeenCalled();
    expect(m.session).toHaveBeenCalledTimes(1);
  });

  it('administrador: o cabeçalho ganha o link Meu perfil', async () => {
    window.history.replaceState(null, '', '/admin/usuarios');
    const m = mockApi({ session: ok({ ...ME, isAdmin: true }) });
    render(<AdminShell api={m.api} goToLogin={vi.fn()} />);
    expect(await screen.findByRole('link', { name: 'Meu perfil' })).toHaveAttribute('href', '/perfil');
  });
});

describe('Rotas e retorno do login', () => {
  it('/perfil abre o Meu Perfil e as demais rotas continuam como antes', async () => {
    const m = mockApi();
    render(<App adminApi={m.api} pathname="/perfil" />);
    expect(await screen.findByText('Meu perfil')).toBeInTheDocument();
    cleanup();
    render(<App adminApi={m.api} pathname="/perfil/outra" />);
    expect(screen.getByText(/Página não encontrada/)).toBeInTheDocument();
  });

  it('o retorno do login só aceita a área administrativa ou /perfil', () => {
    expect(loginUrl('/perfil')).toBe('/bff/login?returnUrl=%2Fperfil');
    expect(loginUrl('/admin/usuarios/abc')).toBe('/bff/login?returnUrl=%2Fadmin%2Fusuarios%2Fabc');
    for (const bad of ['/outra', '/perfil/x', 'https://evil.example.test', '//evil', '']) expect(loginUrl(bad)).toBe('/bff/login?returnUrl=%2Fadmin%2Fusuarios');
  });
});
