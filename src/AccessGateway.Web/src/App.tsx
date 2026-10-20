import { createInvitationsApi } from './api/invitations';
import type { InvitationsApi } from './api/invitations';
import { Alert, Card } from './components/ui';
import { InvitePage } from './pages/InvitePage';

const defaultApi = createInvitationsApi();

/** Roteamento mínimo (sem dependência): hoje só existe a rota pública do convite. */
export function App({ api = defaultApi, pathname = window.location.pathname }: { api?: InvitationsApi; pathname?: string }) {
  const path = pathname.replace(/\/+$/, '') || '/';
  if (path === '/convite') return <InvitePage api={api} />;
  return (
    <Card title="Access Gateway" subtitle="Página não encontrada.">
      <Alert tone="info">Se você recebeu um convite, abra o link completo que o administrador enviou.</Alert>
    </Card>
  );
}
