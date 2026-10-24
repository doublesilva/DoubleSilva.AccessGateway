import { useCallback, useEffect, useRef, useState } from 'react';
import type { AdminApi, Session } from '../api/admin';

/** Endereço do login no BFF; o retorno é sempre um caminho local (a área administrativa ou o Meu Perfil). */
export function loginUrl(returnTo: string): string {
  const safe = returnTo === '/perfil' || returnTo.startsWith('/admin') ? returnTo : '/admin/usuarios';
  return `/bff/login?returnUrl=${encodeURIComponent(safe)}`;
}

/** Identidade ESTÁVEL (nível de módulo): um valor padrão inline mudaria a cada renderização e, sendo dependência de `start`, reiniciaria a consulta de sessão sem parar. */
export function defaultGoToLogin(url: string) {
  window.location.assign(url);
}

export type Boot = { state: 'loading' } | { state: 'ready'; session: Session } | { state: 'redirecting' } | { state: 'error' };

/**
 * Consulta de sessão (/bff/user) das áreas protegidas. UMA consulta por montagem ou por ação explícita (\`start\`); HTTP 401 é "não autenticado" (leva ao login uma vez, sem repetir);
 * falha de rede/5xx é um erro controlado. A navegação até o login é lida por ref: trocar o callback NUNCA reinicia a consulta (só \`api\` e a ação explícita).
 * Há no máximo uma consulta em andamento, o que mantém a montagem dupla do StrictMode em uma única requisição; nada é atualizado depois de desmontar.
 */
export function useSession(api: AdminApi, goToLogin: (url: string) => void, enabled: boolean): { boot: Boot; setBoot: (b: Boot) => void; start: () => void } {
  const [boot, setBoot] = useState<Boot>({ state: 'loading' });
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

  useEffect(() => {
    if (enabled) start();
  }, [enabled, start]);

  return { boot, setBoot, start };
}
