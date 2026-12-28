import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AcceptOutcome, InvitationsApi, SetPasswordOutcome } from '../api/invitations';
import { App } from '../App';

const INVITE = 'agwi_' + 'A'.repeat(43);
const SETUP = 'agwp_' + 'B'.repeat(43);
const GOOD_PW = 'Senha-Inicial-Lab-9x!Z1';
const VALID_CPF = '52998224725';

const created: AcceptOutcome = { kind: 'created', username: 'maria.silva', passwordSetupToken: SETUP, passwordSetupExpiresAt: '2030-01-02T10:00:00Z' };

function mockApi(accept: AcceptOutcome | (() => Promise<AcceptOutcome>) = created, setPassword: SetPasswordOutcome | (() => Promise<SetPasswordOutcome>) = { kind: 'configured' }) {
  const api = {
    accept: vi.fn<InvitationsApi['accept']>(typeof accept === 'function' ? accept : async () => accept),
    setPassword: vi.fn<InvitationsApi['setPassword']>(typeof setPassword === 'function' ? setPassword : async () => setPassword),
  };
  return api satisfies InvitationsApi;
}

function open(hash = `#t=${INVITE}`) {
  window.history.replaceState(null, '', `/convite${hash}`);
}

async function fillRegister(user: ReturnType<typeof userEvent.setup>, over: Partial<Record<'username' | 'fullName' | 'cpf' | 'phone', string>> = {}) {
  const v = { username: 'Maria.Silva', fullName: ' Maria da Silva ', cpf: '529.982.247-25', phone: '', ...over };
  await user.type(screen.getByLabelText('Nome de usuário'), v.username);
  await user.type(screen.getByLabelText('Nome completo'), v.fullName);
  await user.type(screen.getByLabelText('CPF'), v.cpf);
  if (v.phone) await user.type(screen.getByLabelText(/Telefone/), v.phone);
}

async function reachPassword(api: ReturnType<typeof mockApi>) {
  open();
  const user = userEvent.setup();
  render(<App api={api} pathname="/convite" />);
  await fillRegister(user);
  await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
  await screen.findByRole('heading', { name: 'Defina sua senha' });
  return user;
}

async function typePasswords(user: ReturnType<typeof userEvent.setup>, pw = GOOD_PW, confirm = pw) {
  await user.type(screen.getByLabelText('Nova senha'), pw);
  await user.type(screen.getByLabelText('Confirme a nova senha'), confirm);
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

describe('entrada pelo link do convite', () => {
  it('abre com token válido no fragmento, mostra o cadastro e remove o fragmento da URL', () => {
    open();
    render(<App api={mockApi()} pathname="/convite" />);
    expect(screen.getByRole('heading', { name: 'Cadastro por convite' })).toBeInTheDocument();
    expect(window.location.hash).toBe('');
    expect(window.location.href).not.toContain('agwi_');
    expect(window.location.pathname).toBe('/convite');
  });

  it('aceita também o fragmento sem o prefixo t=', () => {
    open(`#${INVITE}`);
    render(<App api={mockApi()} pathname="/convite" />);
    expect(screen.getByRole('heading', { name: 'Cadastro por convite' })).toBeInTheDocument();
    expect(window.location.hash).toBe('');
  });

  it('sem token orienta a usar um link válido, sem formulário', () => {
    open('');
    render(<App api={mockApi()} pathname="/convite" />);
    expect(screen.getByRole('heading', { name: 'Convite necessário' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cadastrar' })).not.toBeInTheDocument();
  });

  it('token malformado mostra link inválido, também remove o fragmento e nunca chama a API', () => {
    const api = mockApi();
    open('#t=agwi_curto');
    render(<App api={api} pathname="/convite" />);
    expect(screen.getByRole('heading', { name: 'Link de convite inválido' })).toBeInTheDocument();
    expect(window.location.hash).toBe('');
    expect(api.accept).not.toHaveBeenCalled();
  });

  it('rota desconhecida não oferece formulário', () => {
    render(<App api={mockApi()} pathname="/qualquer" />);
    expect(screen.getByText('Página não encontrada.')).toBeInTheDocument();
  });
});

describe('cadastro', () => {
  it('envia dados válidos normalizados, sem e-mail, roles, grupos ou status, e passa à definição de senha', async () => {
    const api = mockApi();
    await reachPassword(api);
    expect(api.accept).toHaveBeenCalledTimes(1);
    const input = api.accept.mock.calls[0]![0];
    expect(input).toEqual({ token: INVITE, username: 'maria.silva', fullName: 'Maria da Silva', cpf: VALID_CPF, phone: undefined });
    expect(Object.keys(input).sort()).toEqual(['cpf', 'fullName', 'phone', 'token', 'username']);
    expect(screen.queryByLabelText(/e-?mail/i)).not.toBeInTheDocument();
    expect(screen.getByText(/Sua conta ainda não está liberada/)).toBeInTheDocument();
  });

  it('valida os campos antes de enviar, foca o primeiro inválido e não chama a API', async () => {
    const api = mockApi();
    open();
    const user = userEvent.setup();
    render(<App api={api} pathname="/convite" />);
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(api.accept).not.toHaveBeenCalled();
    expect(screen.getByLabelText('Nome de usuário')).toHaveFocus();
    expect(screen.getByLabelText('Nome de usuário')).toBeInvalid();
    expect(screen.getByText('Informe um nome de usuário.')).toBeInTheDocument();
    expect(screen.getByText('Informe o nome completo.')).toBeInTheDocument();
    expect(screen.getByText('Informe o CPF.')).toBeInTheDocument();
    await user.type(screen.getByLabelText('Nome de usuário'), '1x');
    await user.type(screen.getByLabelText('Nome completo'), 'Fulano');
    await user.type(screen.getByLabelText('CPF'), '111.111.111-11');
    await user.type(screen.getByLabelText(/Telefone/), '12');
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(screen.getByText(/Use de 2 a 32 caracteres/)).toBeInTheDocument();
    expect(screen.getByText('CPF inválido.')).toBeInTheDocument();
    expect(screen.getByText(/Telefone inválido/)).toBeInTheDocument();
    expect(api.accept).not.toHaveBeenCalled();
  });

  it('envia o telefone quando informado', async () => {
    const api = mockApi();
    open();
    const user = userEvent.setup();
    render(<App api={api} pathname="/convite" />);
    await fillRegister(user, { phone: '(51) 99999-0001' });
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    await waitFor(() => expect(api.accept).toHaveBeenCalled());
    expect(api.accept.mock.calls[0]![0].phone).toBe('(51) 99999-0001');
  });

  it('convite inválido, expirado ou usado mostra a orientação e some o formulário', async () => {
    const api = mockApi({ kind: 'invalid-invitation' });
    open();
    const user = userEvent.setup();
    render(<App api={api} pathname="/convite" />);
    await fillRegister(user);
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByRole('heading', { name: 'Convite inválido ou expirado' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cadastrar' })).not.toBeInTheDocument();
  });

  it('usuário indisponível e erro de validação do servidor ficam no campo, sem eco de valores', async () => {
    const api = mockApi({ kind: 'username-unavailable' });
    open();
    const user = userEvent.setup();
    render(<App api={api} pathname="/convite" />);
    await fillRegister(user);
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByText(/não está disponível/)).toBeInTheDocument();
    expect(screen.getByLabelText('Nome de usuário')).toHaveFocus();
    api.accept.mockResolvedValueOnce({ kind: 'validation', fields: ['cpf'] });
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByText('Confira este campo.')).toBeInTheDocument();
    expect(screen.getByLabelText('CPF')).toBeInvalid();
    expect(document.body.textContent).not.toContain(VALID_CPF);
  });

  it('rate limiting bloqueia o botão pelo Retry-After, sem repetir sozinho', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = mockApi({ kind: 'rate-limited', retryAfterSeconds: 30 });
    open();
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    render(<App api={api} pathname="/convite" />);
    await fillRegister(user);
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByText('Muitas tentativas.')).toBeInTheDocument();
    const btn = screen.getByRole('button', { name: /Aguarde 30s/ });
    expect(btn).toBeDisabled();
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(screen.getByRole('button', { name: /Aguarde 20s/ })).toBeDisabled();
    await act(async () => { await vi.advanceTimersByTimeAsync(20_000); });
    expect(screen.getByRole('button', { name: 'Cadastrar' })).toBeEnabled();
    expect(api.accept).toHaveBeenCalledTimes(1); // nada automático
  });

  it('falha de comunicação e indisponibilidade mostram mensagens simples e permitem tentar de novo', async () => {
    const api = mockApi({ kind: 'network' });
    open();
    const user = userEvent.setup();
    render(<App api={api} pathname="/convite" />);
    await fillRegister(user);
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByText('Não foi possível falar com o servidor.')).toBeInTheDocument();
    api.accept.mockResolvedValueOnce({ kind: 'unavailable' });
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByText('Serviço temporariamente indisponível.')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/Npgsql|LDAP|Exception|stack/i);
  });

  it('resultado desconhecido do cadastro orienta o suporte e não oferece nova tentativa', async () => {
    const api = mockApi({ kind: 'outcome-unknown' });
    open();
    const user = userEvent.setup();
    render(<App api={api} pathname="/convite" />);
    await fillRegister(user);
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    expect(await screen.findByRole('heading', { name: 'Não conseguimos confirmar o cadastro' })).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('clique repetido durante o envio gera uma única requisição', async () => {
    let release!: (o: AcceptOutcome) => void;
    const api = mockApi(() => new Promise<AcceptOutcome>((r) => { release = r; }));
    open();
    const user = userEvent.setup();
    render(<App api={api} pathname="/convite" />);
    await fillRegister(user);
    const btn = screen.getByRole('button', { name: 'Cadastrar' });
    await user.click(btn);
    await user.click(screen.getByRole('button', { name: /Enviando/ }));
    await user.keyboard('{Enter}');
    expect(api.accept).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('button', { name: /Enviando/ })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Enviando/ })).toHaveAttribute('aria-busy', 'true');
    await act(async () => { release(created); });
    expect(await screen.findByRole('heading', { name: 'Defina sua senha' })).toBeInTheDocument();
  });
});

describe('senha inicial', () => {
  it('guarda a credencial só em memória: não aparece na tela, na URL nem em storage, e é enviada apenas ao set-password', async () => {
    const api = mockApi();
    const user = await reachPassword(api);
    expect(document.body.innerHTML).not.toContain(SETUP);
    expect(document.body.innerHTML).not.toContain(INVITE);
    expect(window.location.href).not.toMatch(/agw[ip]_/);
    await typePasswords(user);
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    expect(await screen.findByRole('heading', { name: 'Senha definida' })).toBeInTheDocument();
    expect(api.setPassword).toHaveBeenCalledTimes(1);
    expect(api.setPassword.mock.calls[0]![0]).toEqual({ token: SETUP, password: GOOD_PW });
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(document.cookie).toBe('');
    expect(screen.getByText(/ainda está bloqueada/)).toBeInTheDocument();
    expect(screen.queryByText(/já pode (entrar|autenticar)/i)).not.toBeInTheDocument();
  });

  it('senhas diferentes ou fora da política não chegam à API', async () => {
    const api = mockApi();
    const user = await reachPassword(api);
    await typePasswords(user, GOOD_PW, GOOD_PW + 'x');
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    expect(screen.getByText('As senhas não são iguais.')).toBeInTheDocument();
    expect(screen.getByLabelText('Confirme a nova senha')).toHaveFocus();
    await user.clear(screen.getByLabelText('Nova senha'));
    await user.clear(screen.getByLabelText('Confirme a nova senha'));
    await typePasswords(user, 'curta');
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    expect(screen.getByText(/pelo menos 12 caracteres/)).toBeInTheDocument();
    expect(api.setPassword).not.toHaveBeenCalled();
  });

  it('permite mostrar e ocultar os caracteres', async () => {
    const user = await reachPassword(mockApi());
    const field = screen.getByLabelText('Nova senha');
    expect(field).toHaveAttribute('type', 'password');
    expect(field).toHaveAttribute('autocomplete', 'new-password');
    await user.click(screen.getAllByRole('button', { name: /Mostrar/ })[0]!);
    expect(field).toHaveAttribute('type', 'text');
    await user.click(screen.getAllByRole('button', { name: /Ocultar/ })[0]!);
    expect(field).toHaveAttribute('type', 'password');
  });

  it('provisionamento pendente informa que a conta está sendo preparada, preserva a credencial em memória e só repete manualmente', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = mockApi(created, { kind: 'provisioning-pending', retryAfterSeconds: 60 });
    open();
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    render(<App api={api} pathname="/convite" />);
    await fillRegister(user);
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    await screen.findByRole('heading', { name: 'Defina sua senha' });
    await typePasswords(user);
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    expect(await screen.findByText('Sua conta está sendo preparada.')).toBeInTheDocument();
    expect(screen.queryByText(/já pode (entrar|autenticar)/i)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Tente novamente em 60s/ })).toBeDisabled();
    // nenhuma repetição automática, nem depois de muito tempo
    await act(async () => { await vi.advanceTimersByTimeAsync(10 * 60_000); });
    expect(api.setPassword).toHaveBeenCalledTimes(1);
    const retry = screen.getByRole('button', { name: 'Tentar novamente' });
    expect(retry).toBeEnabled();
    expect(screen.getByLabelText('Nova senha')).toHaveValue(GOOD_PW); // a senha digitada permanece na página
    api.setPassword.mockResolvedValueOnce({ kind: 'configured' });
    await user.click(retry);
    expect(await screen.findByRole('heading', { name: 'Senha definida' })).toBeInTheDocument();
    expect(api.setPassword).toHaveBeenCalledTimes(2);
    expect(api.setPassword.mock.calls[1]![0].token).toBe(SETUP);
  });

  it('credencial inválida ou expirada orienta o suporte', async () => {
    const user = await reachPassword(mockApi(created, { kind: 'invalid-setup' }));
    await typePasswords(user);
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    expect(await screen.findByRole('heading', { name: 'Esta etapa não está mais disponível' })).toBeInTheDocument();
    expect(screen.getByText('Procure o suporte.')).toBeInTheDocument();
    expect(screen.queryByLabelText('Nova senha')).not.toBeInTheDocument();
  });

  it('resultado desconhecido (reconciliação) orienta o suporte, limpa os campos e nunca repete a definição', async () => {
    const api = mockApi(created, { kind: 'outcome-unknown' });
    const user = await reachPassword(api);
    await typePasswords(user);
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    expect(await screen.findByRole('heading', { name: 'Não conseguimos confirmar a senha' })).toBeInTheDocument();
    expect(screen.getByText(/Não tente novamente/)).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Nova senha')).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain(GOOD_PW);
    await new Promise((r) => setTimeout(r, 50));
    expect(api.setPassword).toHaveBeenCalledTimes(1);
  });

  it('política do servidor, senha rejeitada, limite, indisponibilidade e rede viram mensagens sem detalhes técnicos', async () => {
    const api = mockApi(created, { kind: 'invalid-password', minLength: 14, maxLength: 100 });
    const user = await reachPassword(api);
    await typePasswords(user);
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    expect(await screen.findByText(/de 14 a 100 caracteres/)).toBeInTheDocument();
    for (const [outcome, text] of [
      [{ kind: 'password-rejected' }, 'Esta senha não foi aceita. Escolha outra.'],
      [{ kind: 'directory-unavailable' }, 'Serviço temporariamente indisponível.'],
      [{ kind: 'network' }, 'Não foi possível falar com o servidor.'],
      [{ kind: 'failed' }, 'Não foi possível falar com o servidor.'],
    ] as [SetPasswordOutcome, string][]) {
      api.setPassword.mockResolvedValueOnce(outcome);
      await user.clear(screen.getByLabelText('Nova senha'));
      await user.clear(screen.getByLabelText('Confirme a nova senha'));
      await user.type(screen.getByLabelText('Nova senha'), 'x'.repeat(20));
      await user.type(screen.getByLabelText('Confirme a nova senha'), 'x'.repeat(20));
      await user.click(screen.getByRole('button', { name: 'Definir senha' }));
      expect(await screen.findByText(text)).toBeInTheDocument();
    }

    expect(document.body.textContent).not.toMatch(/ldap|npgsql|exception|stack|uid=/i);
  }, 40_000);

  it('rate limiting da senha bloqueia o botão e respeita o Retry-After', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = mockApi(created, { kind: 'rate-limited', retryAfterSeconds: 5 });
    open();
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    render(<App api={api} pathname="/convite" />);
    await fillRegister(user);
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    await screen.findByRole('heading', { name: 'Defina sua senha' });
    await typePasswords(user);
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    expect(await screen.findByText('Muitas tentativas.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Tente novamente em 5s/ })).toBeDisabled();
    await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
    expect(screen.getByRole('button', { name: 'Tentar novamente' })).toBeEnabled();
    expect(api.setPassword).toHaveBeenCalledTimes(1);
  });

  it('clique repetido no envio da senha gera uma única requisição', async () => {
    let release!: (o: SetPasswordOutcome) => void;
    const api = mockApi(created, () => new Promise<SetPasswordOutcome>((r) => { release = r; }));
    const user = await reachPassword(api);
    await typePasswords(user);
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    await user.click(screen.getByRole('button', { name: /Enviando/ }));
    await user.keyboard('{Enter}');
    expect(api.setPassword).toHaveBeenCalledTimes(1);
    await act(async () => { release({ kind: 'configured' }); });
    expect(await screen.findByRole('heading', { name: 'Senha definida' })).toBeInTheDocument();
  });
});

describe('dados sensíveis e acessibilidade', () => {
  it('não escreve em console nem em armazenamento durante toda a jornada', async () => {
    const api = mockApi(created, { kind: 'outcome-unknown' });
    const user = await reachPassword(api);
    await typePasswords(user);
    await user.click(screen.getByRole('button', { name: 'Definir senha' }));
    await screen.findByRole('heading', { name: 'Não conseguimos confirmar a senha' });
    for (const spy of consoleSpies) expect(spy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    expect(document.cookie).toBe('');
    expect(window.location.href).not.toMatch(/agw[ip]_|529|Senha/);
  });

  it('segue a ordem natural do teclado e envia com Enter', async () => {
    const api = mockApi();
    open();
    const user = userEvent.setup();
    render(<App api={api} pathname="/convite" />);
    await user.tab();
    expect(screen.getByLabelText('Nome de usuário')).toHaveFocus();
    await user.tab();
    expect(screen.getByLabelText('Nome completo')).toHaveFocus();
    await user.tab();
    expect(screen.getByLabelText('CPF')).toHaveFocus();
    await user.tab();
    expect(screen.getByLabelText(/Telefone/)).toHaveFocus();
    await user.tab();
    expect(screen.getByRole('button', { name: 'Cadastrar' })).toHaveFocus();
    await user.click(screen.getByLabelText('Nome de usuário'));
    await user.type(screen.getByLabelText('Nome de usuário'), 'maria.silva');
    await user.type(screen.getByLabelText('Nome completo'), 'Maria da Silva');
    await user.type(screen.getByLabelText('CPF'), `${VALID_CPF}{Enter}`);
    await waitFor(() => expect(api.accept).toHaveBeenCalledTimes(1));
  });

  it('usa rótulos associados, papéis de alerta e leva o foco ao título da nova etapa', async () => {
    const api = mockApi();
    open();
    const user = userEvent.setup();
    render(<App api={api} pathname="/convite" />);
    for (const label of ['Nome de usuário', 'Nome completo', 'CPF', /Telefone/]) expect(screen.getByLabelText(label)).toBeInTheDocument();
    expect(screen.getByLabelText('Nome de usuário')).toHaveAttribute('autocomplete', 'username');
    expect(screen.getByLabelText('Nome completo')).toHaveAttribute('autocomplete', 'name');
    expect(screen.getByLabelText('CPF')).toHaveAttribute('autocomplete', 'off');
    expect(screen.getByLabelText(/Telefone/)).toHaveAttribute('autocomplete', 'tel');
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    const alertFree = screen.getByLabelText('Nome de usuário');
    expect(alertFree).toHaveAccessibleDescription(/Informe um nome de usuário\./);
    await fillRegister(user, { username: 'maria.silva' });
    await user.click(screen.getByRole('button', { name: 'Cadastrar' }));
    const heading = await screen.findByRole('heading', { name: 'Defina sua senha' });
    await waitFor(() => expect(heading).toHaveFocus());
    expect(within(screen.getByRole('main')).getByRole('status')).toBeInTheDocument();
  });
});
