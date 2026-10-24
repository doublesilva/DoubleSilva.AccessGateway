import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import type { AdminApi, Session } from '../api/admin';
import { Alert, Button, Card } from '../components/ui';
import { Link, navigate, usePath } from '../lib/router';
import { AuditPage } from './AuditPage';
import { CreateInvitationPage } from './CreateInvitationPage';
import { CreateUserPage } from './CreateUserPage';
import { InvitationsPage } from './InvitationsPage';
import { UserDetailPage } from './UserDetailPage';
import { UsersPage } from './UsersPage';

type Ctx = { api: AdminApi; session: Session; sessionLost: () => void };

const AdminContext = createContext<Ctx | null>(null);

export function useAdmin(): Ctx {
  const c = useContext(AdminContext);
  if (!c) throw new Error('fora da área administrativa');
  return c;
}

/** Endereço do login no BFF; o retorno é sempre um caminho local da área administrativa. */
export function loginUrl(returnTo: string): string {
  return `/bff/login?returnUrl=${encodeURIComponent(returnTo.startsWith('/admin') ? returnTo : '/admin/usuarios')}`;
}

/** Identidade ESTÁVEL (nível de módulo): um valor padrão inline mudaria a cada renderização e, sendo dependência de `start`, reiniciaria a consulta de sessão sem parar. */
function defaultGoToLogin(url: string) {
  window.location.assign(url);
}

type Boot = { state: 'loading' } | { state: 'ready'; session: Session } | { state: 'redirecting' } | { state: 'error' };

/**
 * Área administrativa protegida. A sessão é um cookie HttpOnly do BFF: aqui só se pergunta "quem sou eu?" (/bff/user) e se guarda o token CSRF EM MEMÓRIA.
 * Sem sessão ⇒ o navegador é levado ao login do Authelia pelo BFF. A autorização real continua sendo da API: esta tela é só conveniência.
 */
export function AdminShell({ api, goToLogin = defaultGoToLogin }: { api: AdminApi; goToLogin?: (url: string) => void }) {
  const path = usePath();
  const [boot, setBoot] = useState<Boot>({ state: 'loading' });
  const [menuOpen, setMenuOpen] = useState(false);
  // A navegação até o login é lida por ref: trocar o callback NUNCA reinicia a consulta de sessão (só `api` e a ação explícita de tentar novamente).
  const goRef = useRef(goToLogin);
  goRef.current = goToLogin;
  const alive = useRef(true);
  const inflight = useRef(false);

  useEffect(() => {
    alive.current = true; // StrictMode simula desmontar/montar: a consulta em andamento continua valendo para a montagem seguinte
    return () => {
      alive.current = false;
    };
  }, []);

  /** Uma única consulta de /bff/user por vez. 401 = não autenticado (leva ao login UMA vez, sem repetir); falha de rede/5xx = erro controlado, nova consulta só pelo botão. */
  const start = useCallback(() => {
    if (inflight.current) return;
    inflight.current = true;
    setBoot((b) => (b.state === 'loading' ? b : { state: 'loading' }));
    void api
      .session()
      .catch((): Awaited<ReturnType<AdminApi['session']>> => ({ ok: false, error: { kind: 'network' } }))
      .then((r) => {
        inflight.current = false;
        if (!alive.current) return;
        if (r.ok) setBoot({ state: 'ready', session: r.data });
        else if (r.error.kind === 'unauthenticated') {
          setBoot({ state: 'redirecting' });
          goRef.current(loginUrl(window.location.pathname));
        } else setBoot({ state: 'error' });
      });
  }, [api]);

  const publicPage = path === '/admin/acesso-negado' || path === '/admin/login-falhou';
  useEffect(() => {
    if (!publicPage) start();
  }, [publicPage, start]);

  useEffect(() => {
    document.getElementById('agw-main-title')?.focus();
  }, [path]);

  if (path === '/admin/acesso-negado')
    return (
      <Card title="Acesso negado" subtitle="Você entrou, mas esta conta não é de administrador.">
        <Alert tone="error">Para usar o portal administrativo é preciso pertencer ao grupo de administradores do Access Gateway. Procure quem administra o sistema.</Alert>
        <Link to="/admin/usuarios" className="agw-link">Tentar com outra conta</Link>
      </Card>
    );
  if (path === '/admin/login-falhou')
    return (
      <Card title="Não foi possível entrar" subtitle="A autenticação não foi concluída.">
        <Alert tone="error">O login foi cancelado ou expirou. Tente novamente.</Alert>
        <Button type="button" onClick={() => goToLogin(loginUrl('/admin/usuarios'))}>Entrar novamente</Button>
      </Card>
    );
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
  const display = session.name ?? session.username ?? session.email ?? 'Administrador';

  async function logout() {
    await api.logout(session.csrfToken);
    setBoot({ state: 'loading' });
    goToLogin(loginUrl('/admin/usuarios'));
  }

  const ctx: Ctx = { api, session, sessionLost: () => { setBoot({ state: 'redirecting' }); goToLogin(loginUrl(window.location.pathname)); } };
  const segs = path.replace(/\/+$/, '').split('/').filter(Boolean); // admin, usuarios, ...
  let page: ReactNode;
  if (segs[0] !== 'admin') page = null;
  else if (segs[1] === 'usuarios' && segs.length === 2) page = <UsersPage />;
  else if (segs[1] === 'usuarios' && segs[2] === 'novo' && segs.length === 3) page = <CreateUserPage />;
  else if (segs[1] === 'usuarios' && segs.length === 3) page = <UserDetailPage id={segs[2]!} />;
  else if (segs[1] === 'convites' && segs.length === 2) page = <InvitationsPage />;
  else if (segs[1] === 'convites' && segs[2] === 'novo' && segs.length === 3) page = <CreateInvitationPage />;
  else if (segs[1] === 'auditoria' && segs.length === 2) page = <AuditPage />;
  else if (segs.length === 1) page = <Redirect to="/admin/usuarios" />;
  else page = <NotFoundAdmin />;

  return (
    <AdminContext.Provider value={ctx}>
      <div className="agw-admin">
        <header className="agw-topbar">
          <button type="button" className="agw-menu-btn" aria-expanded={menuOpen} aria-controls="agw-nav" onClick={() => setMenuOpen((o) => !o)}>Menu</button>
          <span className="agw-brand-name">Access Gateway</span>
          <span className="agw-identity" title={session.email ?? undefined}>{display}</span>
          <button type="button" className="agw-btn agw-btn-secondary agw-btn-small" onClick={() => void logout()}>Sair</button>
        </header>
        <nav id="agw-nav" className={`agw-nav${menuOpen ? ' agw-nav-open' : ''}`} aria-label="Principal">
          <Link to="/admin/usuarios" className="agw-nav-link" aria-current={segs[1] === 'usuarios' ? 'page' : undefined} onClick={() => setMenuOpen(false)}>Usuários</Link>
          <Link to="/admin/convites" className="agw-nav-link" aria-current={segs[1] === 'convites' ? 'page' : undefined} onClick={() => setMenuOpen(false)}>Convites</Link>
          <Link to="/admin/auditoria" className="agw-nav-link" aria-current={segs[1] === 'auditoria' ? 'page' : undefined} onClick={() => setMenuOpen(false)}>Auditoria</Link>
        </nav>
        <main className="agw-content">{page}</main>
      </div>
    </AdminContext.Provider>
  );
}

function Redirect({ to }: { to: string }) {
  useEffect(() => navigate(to, true), [to]);
  return null;
}

function NotFoundAdmin() {
  return (
    <>
      <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Página não encontrada</h1>
      <Link to="/admin/usuarios" className="agw-link">Voltar para usuários</Link>
    </>
  );
}
