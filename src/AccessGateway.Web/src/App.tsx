import { createInvitationsApi } from './api/invitations';
import type { InvitationsApi } from './api/invitations';
import { Alert, Card } from './components/ui';
import { createAdminApi } from './api/admin';
import type { AdminApi } from './api/admin';
import { AdminShell } from './admin/AdminShell';
import { ProfileShell } from './profile/ProfileShell';
import { InvitePage } from './pages/InvitePage';

const defaultApi = createInvitationsApi();
const defaultAdminApi = createAdminApi();

/** Roteamento por prefixo: /convite é público e independe de sessão; /admin/* é a área administrativa e /perfil o Meu Perfil (sessão do BFF). */
export function App({ api = defaultApi, adminApi = defaultAdminApi, pathname = window.location.pathname }: { api?: InvitationsApi; adminApi?: AdminApi; pathname?: string }) {
  const path = pathname.replace(/\/+$/, '') || '/';
  if (path === '/convite') return <InvitePage api={api} />;
  if (path === '/admin' || path.startsWith('/admin/')) return <AdminShell api={adminApi} />;
  if (path === '/perfil') return <ProfileShell api={adminApi} />; // Meu Perfil (T09.10.8): a sessão e o CPF do próprio usuário
  return (
    <Card title="Access Gateway" subtitle="Página não encontrada.">
      <Alert tone="info">Se você recebeu um convite, abra o link completo que o administrador enviou.</Alert>
    </Card>
  );
}
