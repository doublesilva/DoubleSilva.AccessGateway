import { useEffect, useState } from 'react';
import type { AdminApi, Session } from '../api/admin';
import { Alert, Button, Card } from '../components/ui';
import { defaultGoToLogin, loginUrl } from '../admin/useSession';
import { Link } from '../lib/router';

type View = { state: 'loading' } | { state: 'in'; session: Session } | { state: 'out' } | { state: 'error' };

/** Consulta a sessão sem levar ao login: estas páginas também servem a quem não entrou. */
function useOptionalSession(api: AdminApi): View {
  const [view, setView] = useState<View>({ state: 'loading' });
  useEffect(() => {
    let alive = true;
    void api.session().then((r) => {
      if (!alive) return;
      if (r.ok) setView({ state: 'in', session: r.data });
      else setView({ state: r.error.kind === 'unauthenticated' ? 'out' : 'error' });
    });
    return () => { alive = false; };
  }, [api]);
  return view;
}

function Loading() {
  return <main className="agw-page"><p role="status" className="agw-loading">Carregando…</p></main>;
}

function Unavailable() {
  return (
    <Card title="Portal indisponível" subtitle="Não foi possível verificar a sua sessão.">
      <Alert tone="error">Verifique a conexão e recarregue a página.</Alert>
    </Card>
  );
}

type Props = { api: AdminApi; goToLogin?: (url: string) => void };

/** Página inicial (/): os destinos do usuário conectado, ou o botão de entrar. */
export function HomePage({ api, goToLogin = defaultGoToLogin }: Props) {
  const view = useOptionalSession(api);
  if (view.state === 'loading') return <Loading />;
  if (view.state === 'error') return <Unavailable />;
  if (view.state === 'out')
    return (
      <Card title="Bem-vindo" subtitle="Entre para ver o seu perfil e os recursos da sua conta.">
        <Button type="button" onClick={() => goToLogin(loginUrl('/perfil'))}>Entrar</Button>
        <p className="agw-hint">Recebeu um convite? Abra o link completo que o administrador enviou.</p>
      </Card>
    );
  const { session } = view;
  return (
    <Card title={`Olá, ${session.name ?? session.username ?? 'usuário'}`} subtitle="Escolha para onde ir.">
      <nav aria-label="Destinos" className="agw-destinations">
        <Link to="/perfil" className="agw-btn agw-btn-primary agw-btn-link">Meu perfil</Link>
        {session.isAdmin && <Link to="/admin/usuarios" className="agw-btn agw-btn-secondary agw-btn-link">Administração</Link>}
      </nav>
    </Card>
  );
}

/** Depois do "Sair" (/saiu). Só afirma que a sessão terminou depois de confirmar com o BFF. */
export function SignedOutPage({ api, goToLogin = defaultGoToLogin }: Props) {
  const view = useOptionalSession(api);
  if (view.state === 'loading') return <Loading />;
  if (view.state === 'error') return <Unavailable />;
  if (view.state === 'in')
    return (
      <Card title="Você ainda está conectado" subtitle="A saída não foi concluída.">
        <Alert tone="warning">Volte ao portal e use o botão Sair novamente.</Alert>
        <Link to="/perfil" className="agw-link">Voltar ao meu perfil</Link>
      </Card>
    );
  return (
    <Card title="Você saiu do portal">
      <Alert tone="info">O login único (Authelia) pode continuar ativo neste navegador e permitir uma nova entrada sem senha. Em um computador compartilhado, encerre-o também.</Alert>
      <div className="agw-destinations">
        <a href="/bff/logout/authelia" className="agw-btn agw-btn-primary agw-btn-link">Encerrar o login único</a>
        <Button type="button" variant="secondary" onClick={() => goToLogin(loginUrl('/perfil'))}>Entrar novamente</Button>
      </div>
      <p className="agw-hint">Aplicativos já abertos podem continuar conectados até a sessão deles terminar.</p>
    </Card>
  );
}
