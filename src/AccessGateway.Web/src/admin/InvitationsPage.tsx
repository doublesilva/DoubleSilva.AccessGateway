import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { AdminError, Invitation, InvitationPage, InvitationQuery, InvitationStatus } from '../api/admin';
import { Badge, ConfirmDialog, SelectField } from '../components/admin';
import { Alert, Button, Field } from '../components/ui';
import { Link, navigate } from '../lib/router';
import { useCountdown } from '../lib/useCountdown';
import { useAdmin } from './AdminShell';
import { setInviteDraft } from './inviteDraft';
import { INVITATION_LABEL, errorText } from './messages';

export const INVITATION_PAGE_SIZE = 20;

const TONE: Record<InvitationStatus, 'warning' | 'success' | 'neutral' | 'danger'> = { Pending: 'warning', Consumed: 'success', Expired: 'neutral', Revoked: 'danger' };

const fmt = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' });

export function formatDate(iso: string | null): string {
  return iso && !Number.isNaN(Date.parse(iso)) ? fmt.format(new Date(iso)) : '—';
}

export const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

type State = { phase: 'loading' } | { phase: 'ready'; data: InvitationPage } | { phase: 'error'; error: AdminError };

type Notice = { tone: 'success' | 'info' | 'warning' | 'error'; title: string; text?: string };

export function InvitationsPage() {
  const { api, session, sessionLost } = useAdmin();
  const [emailText, setEmailText] = useState('');
  const [emailError, setEmailError] = useState<string | null>(null);
  const [query, setQuery] = useState<InvitationQuery>({ email: '', status: '', page: 1, pageSize: INVITATION_PAGE_SIZE });
  const [state, setState] = useState<State>({ phase: 'loading' });
  const [reload, setReload] = useState(0);
  const [wait, setWait] = useState<{ seconds: number } | null>(null);
  const left = useCountdown(wait);
  const [target, setTarget] = useState<Invitation | null>(null);
  const [acting, setActing] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const inFlight = useRef(false);

  useEffect(() => {
    const ctl = new AbortController();
    setState({ phase: 'loading' });
    void api.listInvitations(query, ctl.signal).then((r) => {
      if (ctl.signal.aborted) return;
      if (r.ok) setState({ phase: 'ready', data: r.data });
      else if (r.error.kind === 'unauthenticated') sessionLost();
      else {
        if (r.error.kind === 'rate-limited') setWait({ seconds: r.error.retryAfterSeconds });
        setState({ phase: 'error', error: r.error });
      }
    });
    return () => ctl.abort();
  }, [api, query, reload, sessionLost]);

  const apply = (patch: Partial<InvitationQuery>) => setQuery((q) => ({ ...q, ...patch, page: patch.page ?? 1 }));

  function submitSearch(e: FormEvent) {
    e.preventDefault();
    const v = emailText.trim();
    if (v && (v.length > 254 || !EMAIL_PATTERN.test(v))) { setEmailError('Informe o e-mail completo do destinatário.'); return; }
    setEmailError(null);
    apply({ email: v });
  }

  async function revoke() {
    if (!target || inFlight.current) return;
    inFlight.current = true;
    setActing(true);
    const r = await api.revokeInvitation(target.invitationId, session.csrfToken);
    inFlight.current = false;
    setActing(false);
    const done = target;
    setTarget(null);
    if (r.ok) {
      setState((s) => (s.phase === 'ready' ? { phase: 'ready', data: { ...s.data, items: s.data.items.map((i) => (i.invitationId === done.invitationId ? { ...i, status: 'Revoked', revokedAt: r.data.revokedAt } : i)) } } : s));
      setNotice(r.data.changed
        ? { tone: 'success', title: 'Convite revogado.', text: 'O link deste convite não pode mais ser usado. Você pode emitir um novo convite para o mesmo e-mail.' }
        : { tone: 'info', title: 'Nenhuma alteração.', text: 'O convite já estava revogado.' });
      return;
    }

    if (r.error.kind === 'unauthenticated') { sessionLost(); return; }
    const t = errorText(r.error);
    setNotice({ tone: r.error.kind === 'rate-limited' || r.error.kind === 'outcome-unknown' || r.error.kind === 'network' ? 'warning' : 'error', title: t.title, text: t.text });
    if (r.error.kind === 'invitation-expired' || r.error.kind === 'invitation-consumed') setReload((n) => n + 1); // a linha exibida estava desatualizada
  }

  function reissue(i: Invitation) {
    setInviteDraft(i.email);
    navigate('/admin/convites/novo');
  }

  return (
    <section aria-labelledby="agw-main-title">
      <div className="agw-pagehead">
        <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Convites</h1>
        <Link to="/admin/convites/novo" className="agw-btn agw-btn-primary agw-btn-link">Novo convite</Link>
      </div>

      {notice ? <Alert tone={notice.tone} title={notice.title}>{notice.text}</Alert> : null}

      <form className="agw-filters" role="search" onSubmit={submitSearch} noValidate>
        <Field label="E-mail do destinatário" name="email" type="search" value={emailText} onChange={(e) => setEmailText(e.target.value)} error={emailError} autoComplete="off" maxLength={254} hint="Informe o e-mail completo para filtrar." />
        <SelectField label="Status" value={query.status} onChange={(e) => apply({ status: e.target.value as InvitationStatus | '' })}>
          <option value="">Todos</option>
          {(['Pending', 'Consumed', 'Expired', 'Revoked'] as InvitationStatus[]).map((s) => <option key={s} value={s}>{INVITATION_LABEL[s]}</option>)}
        </SelectField>
        <Button type="submit">Filtrar</Button>
      </form>

      <div aria-live="polite" aria-busy={state.phase === 'loading'}>
        {state.phase === 'loading' ? <p role="status" className="agw-loading">Carregando…</p> : null}
        {state.phase === 'error' ? (
          <>
            <Alert tone="error" title={errorText(state.error).title}>{errorText(state.error).text}</Alert>
            <Button type="button" variant="secondary" disabled={left > 0} onClick={() => setReload((n) => n + 1)}>{left > 0 ? `Tente novamente em ${left}s` : 'Tentar novamente'}</Button>
          </>
        ) : null}
        {state.phase === 'ready' && state.data.items.length === 0 ? <Alert tone="info">Nenhum convite encontrado com estes filtros.</Alert> : null}
        {state.phase === 'ready' && state.data.items.length > 0 ? (
          <>
            <table className="agw-table">
              <caption className="agw-sr">Convites emitidos</caption>
              <thead>
                <tr><th scope="col">E-mail</th><th scope="col">Criado em</th><th scope="col">Expira em</th><th scope="col">Status</th><th scope="col">Ações</th></tr>
              </thead>
              <tbody>
                {state.data.items.map((i) => (
                  <tr key={i.invitationId}>
                    <td data-label="E-mail">{i.email}</td>
                    <td data-label="Criado em">{formatDate(i.createdAt)}</td>
                    <td data-label="Expira em">{formatDate(i.expiresAt)}</td>
                    <td data-label="Status"><Badge tone={TONE[i.status]} label={`Status do convite: ${INVITATION_LABEL[i.status]}`}>{INVITATION_LABEL[i.status]}</Badge></td>
                    <td data-label="Ações">
                      {i.status === 'Pending' ? <button type="button" className="agw-btn agw-btn-secondary agw-btn-small" onClick={() => { setNotice(null); setTarget(i); }}>Revogar<span className="agw-sr"> convite de {i.email}</span></button> : null}
                      {i.status === 'Revoked' || i.status === 'Expired' ? <button type="button" className="agw-btn agw-btn-secondary agw-btn-small" onClick={() => reissue(i)}>Reemitir<span className="agw-sr"> convite para {i.email}</span></button> : null}
                      {i.status === 'Consumed' ? <span className="agw-hint">—</span> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <nav className="agw-pager" aria-label="Paginação">
              <Button type="button" variant="secondary" disabled={state.data.page <= 1} onClick={() => apply({ page: state.data.page - 1 })}>Anterior</Button>
              <span>Página {state.data.page} de {Math.max(state.data.totalPages, 1)} · {state.data.totalCount} {state.data.totalCount === 1 ? 'convite' : 'convites'}</span>
              <Button type="button" variant="secondary" disabled={state.data.page >= state.data.totalPages} onClick={() => apply({ page: state.data.page + 1 })}>Próxima</Button>
            </nav>
          </>
        ) : null}
      </div>

      {target ? (
        <ConfirmDialog title="Revogar este convite?" confirmLabel="Confirmar revogação" busy={acting} onConfirm={() => void revoke()} onCancel={() => setTarget(null)}>
          <p>O link enviado ao destinatário deixará de funcionar. Esta ação não pode ser desfeita, mas você poderá emitir um novo convite.</p>
          <p className="agw-hint">Destinatário: {target.email}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}
