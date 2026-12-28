import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AdminApi, AdminUser, Result, Session } from '../api/admin';
import { AdminShell } from '../admin/AdminShell';
import { App } from '../App';
import { HomePage, SignedOutPage } from '../pages/HomePage';

/** T10.1: página inicial, página de saída e bloqueio da desativação da própria conta. */

const ME: Session = { name: 'Ana Admin', username: 'ana', email: 'ana@example.test', csrfToken: 'csrf-token-XYZ', publicBaseUrl: null, isAdmin: true };
const signedIn = (over: Partial<Session> = {}): Result<Session> => ({ ok: true, data: { ...ME, ...over } });
const failed = (kind: 'unauthenticated' | 'network'): Result<Session> => ({ ok: false, error: { kind } });
const EMPTY = { ok: true, data: { items: [], page: 1, pageSize: 20, totalCount: 0, totalPages: 0 } };

function mockApi(session: Result<Session>, over: Record<string, unknown> = {}) {
  return {
    session: vi.fn(async () => session),
    profile: vi.fn(async () => ({ ok: true, data: { cpfRegistered: false, cpf: null } })),
    list: vi.fn(async () => EMPTY),
    provisioning: vi.fn(async () => ({ ok: false, error: { kind: 'unavailable' } })),
    ...over,
  } as unknown as AdminApi;
}

afterEach(() => cleanup());

describe('página inicial', () => {
  it('sem sessão: oferece entrar, sem redirecionar sozinha', async () => {
    const go = vi.fn();
    render(<HomePage api={mockApi(failed('unauthenticated'))} goToLogin={go} />);
    const enter = await screen.findByRole('button', { name: 'Entrar' });
    expect(go).not.toHaveBeenCalled();
    await userEvent.click(enter);
    expect(go).toHaveBeenCalledWith('/bff/login?returnUrl=%2Fperfil');
  });

  it('administrador vê os dois destinos; usuário comum, só o perfil', async () => {
    render(<HomePage api={mockApi(signedIn())} />);
    expect(await screen.findByRole('link', { name: 'Meu perfil' })).toHaveAttribute('href', '/perfil');
    expect(screen.getByRole('link', { name: 'Administração' })).toHaveAttribute('href', '/admin/usuarios');
    cleanup();
    render(<HomePage api={mockApi(signedIn({ isAdmin: false }))} />);
    await screen.findByRole('link', { name: 'Meu perfil' });
    expect(screen.queryByRole('link', { name: 'Administração' })).not.toBeInTheDocument();
  });

  it('falha de rede não é apresentada como sessão encerrada', async () => {
    render(<HomePage api={mockApi(failed('network'))} />);
    expect(await screen.findByText('Portal indisponível')).toBeInTheDocument();
  });

  it('os links internos trocam de área de verdade: início → perfil → administração', async () => {
    window.history.replaceState(null, '', '/');
    render(<App adminApi={mockApi(signedIn())} />);
    await userEvent.click(await screen.findByRole('link', { name: 'Meu perfil' }));
    expect(await screen.findByLabelText('CPF')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('link', { name: 'Administração' }));
    expect(await screen.findByRole('heading', { name: 'Usuários' })).toBeInTheDocument();
  });
});

describe('página de saída', () => {
  it('sessão encerrada: explica o login único e permite encerrá-lo', async () => {
    render(<SignedOutPage api={mockApi(failed('unauthenticated'))} />);
    expect(await screen.findByRole('heading', { name: 'Você saiu do portal' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Encerrar o login único' })).toHaveAttribute('href', '/bff/logout/authelia');
  });

  it('nunca afirma a saída se a sessão continua ou se não deu para confirmar', async () => {
    render(<SignedOutPage api={mockApi(signedIn())} />);
    expect(await screen.findByText('Você ainda está conectado')).toBeInTheDocument();
    cleanup();
    render(<SignedOutPage api={mockApi(failed('network'))} />);
    expect(await screen.findByText('Portal indisponível')).toBeInTheDocument();
    expect(screen.queryByText('Você saiu do portal')).not.toBeInTheDocument();
  });
});

describe('desativação da própria conta', () => {
  const account = (username: string): AdminUser => ({ personId: '11111111-1111-4111-8111-111111111111', fullName: 'Pessoa Teste', username, email: 'p@example.test', phone: null, status: 'Active', identityVersion: 2 });
  const open = (username: string, over: Record<string, unknown> = {}) => {
    window.history.replaceState(null, '', '/admin/usuarios/11111111-1111-4111-8111-111111111111');
    render(<AdminShell api={mockApi(signedIn(), { get: vi.fn(async () => ({ ok: true, data: account(username) })), ...over })} goToLogin={vi.fn()} />);
  };

  it('não oferece Desativar na própria conta e explica o motivo', async () => {
    open('ana');
    expect(await screen.findByText(/Só outro administrador pode desativá-la/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Desativar' })).not.toBeInTheDocument();
  });

  it('em outra conta continua disponível, e a recusa da API é explicada', async () => {
    open('bruno', { setStatus: vi.fn(async () => ({ ok: false, error: { kind: 'self-disable' } })) });
    await userEvent.click(await screen.findByRole('button', { name: 'Desativar' }));
    await userEvent.click(screen.getByRole('button', { name: 'Confirmar desativação' }));
    expect(await screen.findByText('Você não pode desativar a própria conta.')).toBeInTheDocument();
  });
});
