import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { AdminApi, AdminError, Profile, Session } from '../api/admin';
import { defaultGoToLogin, loginUrl, useSession } from '../admin/useSession';
import { Alert, Button, Card, Field } from '../components/ui';
import { Link } from '../lib/router';
import { onlyDigits, validCpf } from '../lib/validation';

/** 52998224725 → 529.982.247-25 (a API sempre devolve os 11 dígitos). */
export function formatCpf(digits: string): string {
  return digits.length === 11 ? `${digits.slice(0, 3)}.${digits.slice(3, 6)}.${digits.slice(6, 9)}-${digits.slice(9)}` : digits;
}

function maskCpf(digits: string): string {
  return digits.length === 11 ? `***.***.***-${digits.slice(9)}` : '***';
}

type Loaded = { state: 'loading' } | { state: 'ready'; profile: Profile } | { state: 'error' } | { state: 'denied' };

/**
 * Meu Perfil (T09.10.8): o usuário autenticado vê e cadastra o PRÓPRIO CPF. A sessão é o cookie HttpOnly do BFF (nada de token no navegador); o token CSRF fica só em memória.
 * O CPF é pedido uma única vez e não é alterado por aqui (a correção é administrativa). Nada é guardado em armazenamento do navegador nem registrado em log do navegador.
 */
export function ProfileShell({ api, goToLogin = defaultGoToLogin }: { api: AdminApi; goToLogin?: (url: string) => void }) {
  const { boot, setBoot, start } = useSession(api, goToLogin, true);

  if (boot.state === 'loading' || boot.state === 'redirecting')
    return (
      <main className="agw-page"><p role="status" className="agw-loading">{boot.state === 'loading' ? 'Carregando…' : 'Redirecionando para o login…'}</p></main>
    );
  if (boot.state === 'error')
    return (
      <Card title="Portal indisponível" subtitle="Não foi possível verificar a sua sessão.">
        <Alert tone="error">Verifique a conexão e tente novamente.</Alert>
        <Button type="button" onClick={start}>Tentar novamente</Button>
      </Card>
    );

  const { session } = boot;
  const sessionLost = () => {
    setBoot({ state: 'redirecting' });
    goToLogin(loginUrl('/perfil'));
  };

  return <ProfilePage api={api} session={session} sessionLost={sessionLost} onLogout={async () => { await api.logout(session.csrfToken); setBoot({ state: 'loading' }); goToLogin('/saiu'); }} />;
}

function describe(error: AdminError): string {
  switch (error.kind) {
    case 'validation': return 'CPF inválido. Confira os 11 dígitos.';
    case 'cpf-in-use': return 'Não foi possível usar este CPF nesta conta. Confira o número ou procure o administrador.';
    case 'cpf-already-registered': return 'Esta conta já tem um CPF cadastrado. Para alterá-lo, procure o administrador.';
    case 'rate-limited': return `Muitas tentativas. Tente de novo em ${error.retryAfterSeconds} s.`;
    case 'csrf': return 'A sessão mudou. Recarregue a página e tente de novo.';
    case 'forbidden': return 'Esta conta não pode cadastrar o CPF por aqui.';
    case 'outcome-unknown': return 'Não foi possível confirmar o cadastro. Recarregue a página para ver o estado atual antes de tentar de novo.';
    default: return 'Serviço indisponível. Tente novamente em instantes.';
  }
}

function ProfilePage({ api, session, sessionLost, onLogout }: { api: AdminApi; session: Session; sessionLost: () => void; onLogout: () => Promise<void> }) {
  const [loaded, setLoaded] = useState<Loaded>({ state: 'loading' });
  const [value, setValue] = useState('');
  const [fieldError, setFieldError] = useState<string | undefined>();
  const [formError, setFormError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [reveal, setReveal] = useState(false);
  const alive = useRef(true);
  const lost = useRef(sessionLost);
  lost.current = sessionLost;
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    alive.current = true;
    const ctl = new AbortController();
    void api.profile(ctl.signal).then((r) => {
      if (ctl.signal.aborted || !alive.current) return;
      if (r.ok) setLoaded({ state: 'ready', profile: r.data });
      else if (r.error.kind === 'unauthenticated') lost.current();
      else if (r.error.kind === 'forbidden') setLoaded({ state: 'denied' });
      else setLoaded({ state: 'error' });
    });
    return () => {
      alive.current = false;
      ctl.abort();
    };
  }, [api]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setFormError(undefined);
    const problem = validCpf(value);
    if (problem) {
      setFieldError(problem);
      input.current?.focus();
      return;
    }

    setFieldError(undefined);
    setBusy(true);
    const digits = onlyDigits(value);
    const r = await api.registerCpf(digits, session.csrfToken);
    if (!alive.current) return;
    setBusy(false);
    if (r.ok) {
      setValue(''); // o que foi digitado não fica no campo
      setLoaded({ state: 'ready', profile: { cpfRegistered: true, cpf: digits } });
      return;
    }

    if (r.error.kind === 'unauthenticated') return lost.current();
    if (r.error.kind === 'validation') setFieldError(describe(r.error));
    else setFormError(describe(r.error));
    if (r.error.kind === 'cpf-already-registered') {
      // o estado mudou fora desta tela: mostra o perfil como ele está agora
      const p = await api.profile();
      if (alive.current) setLoaded(p.ok ? { state: 'ready', profile: p.data } : { state: 'error' });
    }
  }

  const display = session.name ?? session.username ?? session.email ?? 'Usuário';
  return (
    <div className="agw-profile">
      <header className="agw-topbar">
        <span className="agw-brand-name">Access Gateway</span>
        <span className="agw-identity" title={session.email ?? undefined}>{display}</span>
        {session.isAdmin && <Link to="/admin/usuarios" className="agw-link">Administração</Link>}
        <button type="button" className="agw-btn agw-btn-secondary agw-btn-small" onClick={() => void onLogout()}>Sair</button>
      </header>
      <main className="agw-content">
        <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Meu perfil</h1>
        {loaded.state === 'loading' && <p role="status" className="agw-loading">Carregando…</p>}
        {loaded.state === 'denied' && <Alert tone="error">Esta conta não tem acesso ao perfil. Procure o administrador.</Alert>}
        {loaded.state === 'error' && <Alert tone="error">Não foi possível carregar o seu perfil. Recarregue a página.</Alert>}
        {loaded.state === 'ready' && (
          <section className="agw-panel agw-form" aria-labelledby="p-cpf">
            <h2 id="p-cpf" className="agw-h2">Seu CPF</h2>
            <p className="agw-subtitle">Usado pelos aplicativos do Access Gateway que precisam identificar você.</p>
            {loaded.profile.cpfRegistered && loaded.profile.cpf ? (
              <>
                <p data-testid="cpf-value">{reveal ? formatCpf(loaded.profile.cpf) : maskCpf(loaded.profile.cpf)}</p>
                <Button type="button" variant="secondary" aria-pressed={reveal} onClick={() => setReveal((v) => !v)}>{reveal ? 'Ocultar CPF' : 'Mostrar CPF'}</Button>
                <Alert tone="info">Para alterar o CPF cadastrado, procure o administrador.</Alert>
              </>
            ) : loaded.profile.cpfRegistered ? (
              <Alert tone="info">Há um CPF cadastrado, mas este acesso não pode exibi-lo.</Alert>
            ) : (
              <form onSubmit={(e) => void submit(e)} noValidate>
                <Field ref={input} label="CPF" name="cpf" value={value} onChange={(e) => setValue(e.target.value)} error={fieldError} inputMode="numeric" autoComplete="off" maxLength={14} hint="Informe os 11 dígitos. O cadastro é feito uma única vez." />
                {formError && <Alert tone="error">{formError}</Alert>}
                <Button type="submit" busy={busy}>Salvar CPF</Button>
              </form>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
