import { useEffect, useRef, useState } from 'react';
import type { InvitationsApi } from '../api/invitations';
import { Alert, Card } from '../components/ui';
import { readInviteToken, scrubFragment } from '../lib/inviteLink';
import { PasswordForm } from './PasswordForm';
import { RegisterForm } from './RegisterForm';

type Phase = 'no-token' | 'bad-link' | 'register' | 'invalid-invitation' | 'unknown-accept' | 'password' | 'invalid-setup' | 'unknown-password' | 'done';

const expiryFormat = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' });

/**
 * Jornada pública do convidado. O token do convite e a credencial de senha existem SÓ em memória (refs/estado deste componente): nada vai a storage, cookie, URL ou log.
 * O fragmento da URL é lido uma vez e imediatamente removido da barra de endereço.
 */
export function InvitePage({ api }: { api: InvitationsApi }) {
  const inviteToken = useRef<string | null>(null);
  const setupToken = useRef<string | null>(null);
  const [phase, setPhase] = useState<Phase>(() => {
    const capture = readInviteToken(window.location.hash);
    if (capture.status === 'ok') inviteToken.current = capture.token;
    if (window.location.hash.length > 0) scrubFragment();
    return capture.status === 'ok' ? 'register' : capture.status === 'missing' ? 'no-token' : 'bad-link';
  });
  const [username, setUsername] = useState('');
  const [expiresAt, setExpiresAt] = useState<string | null>(null);

  useEffect(() => {
    document.getElementById('agw-title')?.focus(); // anuncia a nova etapa a leitores de tela e leva o teclado ao começo
  }, [phase]);

  useEffect(() => {
    if (phase !== 'password') return;
    const warn = (e: BeforeUnloadEvent) => { e.preventDefault(); };
    window.addEventListener('beforeunload', warn); // a credencial só existe nesta página
    return () => window.removeEventListener('beforeunload', warn);
  }, [phase]);

  const forget = () => { inviteToken.current = null; setupToken.current = null; };

  switch (phase) {
    case 'no-token':
      return (
        <Card title="Convite necessário" subtitle="Este endereço precisa do link de convite completo.">
          <Alert tone="info">Abra o link que você recebeu do administrador. Se ele não funcionar ou você o perdeu, peça um novo convite.</Alert>
        </Card>
      );
    case 'bad-link':
      return (
        <Card title="Link de convite inválido" subtitle="Não reconhecemos este link.">
          <Alert tone="error">Confira se o link foi copiado por inteiro. Se continuar assim, peça um novo convite ao administrador.</Alert>
        </Card>
      );
    case 'invalid-invitation':
      return (
        <Card title="Convite inválido ou expirado" subtitle="Não foi possível usar este convite.">
          <Alert tone="error">O convite pode ter expirado, sido revogado ou já ter sido utilizado. Peça um novo convite ao administrador.</Alert>
        </Card>
      );
    case 'unknown-accept':
      return (
        <Card title="Não conseguimos confirmar o cadastro" subtitle="O resultado é desconhecido.">
          <Alert tone="warning" title="Procure o suporte.">Não foi possível saber se o seu cadastro foi concluído. Não tente de novo com este link: procure o suporte ou o administrador para verificar.</Alert>
        </Card>
      );
    case 'register':
      return (
        <Card title="Cadastro por convite" subtitle="Preencha seus dados. O e-mail já está associado ao seu convite.">
          <RegisterForm
            api={api}
            getToken={() => inviteToken.current ?? ''}
            onInvalidInvitation={() => { forget(); setPhase('invalid-invitation'); }}
            onUnknown={() => { forget(); setPhase('unknown-accept'); }}
            onCreated={(r) => {
              inviteToken.current = null; // o convite já foi usado
              setupToken.current = r.setupToken;
              setUsername(r.username);
              setExpiresAt(r.expiresAt);
              setPhase('password');
            }}
          />
        </Card>
      );
    case 'password': {
      const when = expiresAt && !Number.isNaN(Date.parse(expiresAt)) ? expiryFormat.format(new Date(expiresAt)) : null;
      return (
        <Card title="Defina sua senha" subtitle={`Cadastro recebido para ${username}. Falta definir a senha inicial.`}>
          <Alert tone="info" title="Sua conta ainda não está liberada.">
            Depois de definir a senha, um administrador precisa ativar sua conta. Esta etapa vale por até 24 horas{when ? ` (até ${when})` : ''} e só existe nesta página: não a feche
            nem a recarregue. Se não conseguir concluir, procure o suporte.
          </Alert>
          <PasswordForm
            api={api}
            getSetupToken={() => setupToken.current ?? ''}
            onConfigured={() => { forget(); setPhase('done'); }}
            onInvalidSetup={() => { forget(); setPhase('invalid-setup'); }}
            onUnknown={() => { forget(); setPhase('unknown-password'); }}
          />
        </Card>
      );
    }
    case 'invalid-setup':
      return (
        <Card title="Esta etapa não está mais disponível" subtitle="Não foi possível definir a senha.">
          <Alert tone="error" title="Procure o suporte.">A autorização para definir a senha expirou, já foi usada ou não pode mais ser usada. Procure o suporte ou o administrador.</Alert>
        </Card>
      );
    case 'unknown-password':
      return (
        <Card title="Não conseguimos confirmar a senha" subtitle="O resultado é desconhecido.">
          <Alert tone="warning" title="Procure o suporte.">Não foi possível saber se a sua senha foi definida. Não tente novamente: procure o suporte para concluir a configuração.</Alert>
        </Card>
      );
    default:
      return (
        <Card title="Senha definida" subtitle="Seu cadastro está quase pronto.">
          <Alert tone="success" title="Tudo certo por aqui.">
            Sua senha inicial foi configurada. Sua conta ainda está bloqueada: um administrador precisa ativá-la. Você poderá entrar depois que a ativação for concluída.
          </Alert>
        </Card>
      );
  }
}
