import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { StrictMode, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AdminApi, Result, Session } from '../api/admin';
import { AdminShell, loginUrl } from '../admin/AdminShell';

/** Consulta de sessão (/bff/user): 401 é estado não autenticado, sem repetição; uma consulta por montagem ou ação explícita. */

const ME: Session = { isAdmin: true, name: 'Ana Admin', username: 'ana', email: 'ana@example.test', csrfToken: 'csrf-token-XYZ-123456789', publicBaseUrl: null };
const ok = <T,>(data: T): Result<T> => ({ ok: true, data });
const fail = (kind: 'unauthenticated' | 'network' | 'failed'): Result<Session> => ({ ok: false, error: { kind } });

const EMPTY_PAGE = { ok: true, data: { items: [], page: 1, pageSize: 20, totalCount: 0, totalPages: 0 } };

/** Trava de segurança: se o loop voltar, a consulta passa a falhar após 40 chamadas em vez de girar sem fim. */
function mockApi(answer: () => Promise<Result<Session>> | Result<Session>) {
  let n = 0;
  const session = vi.fn<AdminApi['session']>(async () => (++n > 40 ? fail('failed') : answer()));
  const api = {
    session,
    logout: vi.fn<AdminApi['logout']>(async () => {}),
    list: vi.fn(async () => EMPTY_PAGE),
    listInvitations: vi.fn(async () => EMPTY_PAGE),
    listAudit: vi.fn(async () => EMPTY_PAGE),
  };
  return { api: api as unknown as AdminApi, session, logout: api.logout };
}

const settle = () => act(async () => { await new Promise((r) => setTimeout(r, 120)); });

const consoleSpies = ['log', 'info', 'warn', 'error', 'debug'].map((m) => vi.spyOn(console, m as 'log').mockImplementation(() => {}));
beforeEach(() => {
  consoleSpies.forEach((s) => s.mockClear());
  window.history.replaceState(null, '', '/admin/usuarios');
});
afterEach(() => cleanup());

describe('sessão do BFF: sem loop de consultas', () => {
  it('HTTP 401: não autenticado, uma única consulta e um único redirecionamento ao login (sem repetir)', async () => {
    const { api, session } = mockApi(() => fail('unauthenticated'));
    const goToLogin = vi.fn();
    render(<AdminShell api={api} goToLogin={goToLogin} />);
    await waitFor(() => expect(goToLogin).toHaveBeenCalledTimes(1));
    await settle();
    expect(goToLogin).toHaveBeenCalledWith(loginUrl('/admin/usuarios'));
    expect(session).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('status')).toHaveTextContent('Redirecionando para o login');
  });

  it('HTTP 401 com o goToLogin PADRÃO de produção (identidade estável): uma consulta só', async () => {
    const { api, session } = mockApi(() => fail('unauthenticated'));
    render(<AdminShell api={api} />); // sem goToLogin: o padrão não pode ser recriado a cada renderização
    await settle();
    expect(session).toHaveBeenCalledTimes(1);
  });

  it('o pai recriando o goToLogin a cada renderização não reinicia a consulta', async () => {
    const { api, session } = mockApi(() => ok(ME));
    let bump: () => void = () => {};
    function Parent() {
      const [, set] = useState(0);
      bump = () => set((x) => x + 1);
      return <AdminShell api={api} goToLogin={(u) => void u} />;
    }
    render(<Parent />);
    await screen.findByText('Ana Admin');
    for (let i = 0; i < 5; i++) act(() => bump());
    await settle();
    expect(session).toHaveBeenCalledTimes(1);
    expect(screen.getByText('Ana Admin')).toBeInTheDocument();
  });

  it('HTTP 200: usuário autenticado, dados carregados e o token CSRF só em memória', async () => {
    const { api, session } = mockApi(() => ok(ME));
    render(<AdminShell api={api} goToLogin={vi.fn()} />);
    expect(await screen.findByText('Ana Admin')).toBeInTheDocument();
    await settle();
    expect(session).toHaveBeenCalledTimes(1);
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it('erro de rede: estado de erro controlado, sem repetir sozinho; nova consulta só pela ação explícita', async () => {
    const answers = [fail('network'), fail('network'), ok(ME)];
    const { api, session } = mockApi(() => answers.shift()!);
    const goToLogin = vi.fn();
    render(<AdminShell api={api} goToLogin={goToLogin} />);
    expect(await screen.findByText('Portal indisponível')).toBeInTheDocument();
    await settle();
    expect(session).toHaveBeenCalledTimes(1);
    await userEvent.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    expect(await screen.findByText('Portal indisponível')).toBeInTheDocument();
    await settle();
    expect(session).toHaveBeenCalledTimes(2);
    await userEvent.click(screen.getByRole('button', { name: 'Tentar novamente' }));
    expect(await screen.findByText('Ana Admin')).toBeInTheDocument();
    expect(session).toHaveBeenCalledTimes(3);
    expect(goToLogin).not.toHaveBeenCalled();
  });

  it('falha do servidor (5xx): erro controlado, sem repetição e sem ir ao login', async () => {
    const { api, session } = mockApi(() => fail('failed'));
    const goToLogin = vi.fn();
    render(<AdminShell api={api} goToLogin={goToLogin} />);
    expect(await screen.findByText('Portal indisponível')).toBeInTheDocument();
    await settle();
    expect(session).toHaveBeenCalledTimes(1);
    expect(goToLogin).not.toHaveBeenCalled();
  });

  it('mudança de estado e de rota dentro da área autenticada não cria consultas', async () => {
    const { api, session } = mockApi(() => ok(ME));
    render(<AdminShell api={api} goToLogin={vi.fn()} />);
    await screen.findByText('Ana Admin');
    await userEvent.click(screen.getByRole('button', { name: 'Menu' }));
    await userEvent.click(screen.getByRole('link', { name: 'Convites' }));
    await userEvent.click(screen.getByRole('link', { name: 'Auditoria' }));
    await settle();
    expect(session).toHaveBeenCalledTimes(1);
  });

  it('páginas públicas (acesso negado / login falhou) não consultam a sessão', async () => {
    window.history.replaceState(null, '', '/admin/acesso-negado');
    const { api, session } = mockApi(() => ok(ME));
    render(<AdminShell api={api} goToLogin={vi.fn()} />);
    await settle();
    expect(session).not.toHaveBeenCalled();
  });

  it('login por ação controlada: "Entrar novamente" leva ao login e não consulta a sessão', async () => {
    window.history.replaceState(null, '', '/admin/login-falhou');
    const { api, session } = mockApi(() => ok(ME));
    const goToLogin = vi.fn();
    render(<AdminShell api={api} goToLogin={goToLogin} />);
    await userEvent.click(screen.getByRole('button', { name: 'Entrar novamente' }));
    expect(goToLogin).toHaveBeenCalledTimes(1);
    expect(goToLogin).toHaveBeenCalledWith(loginUrl('/admin/usuarios'));
    expect(session).not.toHaveBeenCalled();
  });

  it('logout: encerra no BFF e vai à página de saída uma vez, sem revalidar a sessão', async () => {
    const { api, session, logout } = mockApi(() => ok(ME));
    const goToLogin = vi.fn();
    render(<AdminShell api={api} goToLogin={goToLogin} />);
    await screen.findByText('Ana Admin');
    await userEvent.click(screen.getByRole('button', { name: 'Sair' }));
    await waitFor(() => expect(goToLogin).toHaveBeenCalledTimes(1));
    await settle();
    expect(goToLogin).toHaveBeenCalledWith('/saiu');
    expect(logout).toHaveBeenCalledWith(ME.csrfToken);
    expect(session).toHaveBeenCalledTimes(1);
  });

  it('desmontar antes da resposta: nenhuma atualização de estado nem redirecionamento depois', async () => {
    let release: (r: Result<Session>) => void = () => {};
    const { api, session } = mockApi(() => new Promise<Result<Session>>((res) => { release = res; }));
    const goToLogin = vi.fn();
    const { unmount } = render(<AdminShell api={api} goToLogin={goToLogin} />);
    await waitFor(() => expect(session).toHaveBeenCalledTimes(1));
    unmount();
    await act(async () => { release(fail('unauthenticated')); await Promise.resolve(); });
    await settle();
    expect(goToLogin).not.toHaveBeenCalled();
    expect(consoleSpies.some((s) => s.mock.calls.length > 0)).toBe(false);
  });
});

describe('React StrictMode (permanece ligado): remontagem finita, sem tempestade', () => {
  it('401: uma consulta e um redirecionamento', async () => {
    const { api, session } = mockApi(() => fail('unauthenticated'));
    const goToLogin = vi.fn();
    render(<StrictMode><AdminShell api={api} goToLogin={goToLogin} /></StrictMode>);
    await waitFor(() => expect(goToLogin).toHaveBeenCalled());
    await settle();
    expect(session).toHaveBeenCalledTimes(1);
    expect(goToLogin).toHaveBeenCalledTimes(1);
  });

  it('401 com o goToLogin padrão: finito', async () => {
    const { api, session } = mockApi(() => fail('unauthenticated'));
    render(<StrictMode><AdminShell api={api} /></StrictMode>);
    await settle();
    expect(session.mock.calls.length).toBeLessThanOrEqual(2);
  });

  it('200: carrega o usuário com uma consulta, mesmo com a dupla montagem', async () => {
    const { api, session } = mockApi(() => ok(ME));
    render(<StrictMode><AdminShell api={api} goToLogin={vi.fn()} /></StrictMode>);
    expect(await screen.findByText('Ana Admin')).toBeInTheDocument();
    await settle();
    expect(session).toHaveBeenCalledTimes(1);
  });

  it('erro de rede: erro controlado com uma consulta', async () => {
    const { api, session } = mockApi(() => fail('network'));
    render(<StrictMode><AdminShell api={api} goToLogin={vi.fn()} /></StrictMode>);
    expect(await screen.findByText('Portal indisponível')).toBeInTheDocument();
    await settle();
    expect(session).toHaveBeenCalledTimes(1);
  });
});
