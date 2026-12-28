import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { AdminError, ListQuery, UserPage, UserStatus } from '../api/admin';
import { Badge, SelectField } from '../components/admin';
import { Alert, Button, Field } from '../components/ui';
import { Link } from '../lib/router';
import { useCountdown } from '../lib/useCountdown';
import { useAdmin } from './AdminShell';
import { STATUS_LABEL, errorText } from './messages';

export const PAGE_SIZE = 20;

const TONE: Record<UserStatus, 'warning' | 'success' | 'neutral'> = { Pending: 'warning', Active: 'success', Disabled: 'neutral' };

export function StatusBadge({ status }: { status: UserStatus }) {
  return <Badge tone={TONE[status]} label={`Status do cadastro: ${STATUS_LABEL[status]}`}>{STATUS_LABEL[status]}</Badge>;
}

type State = { phase: 'loading' } | { phase: 'ready'; data: UserPage } | { phase: 'error'; error: AdminError };

export function UsersPage() {
  const { api, sessionLost } = useAdmin();
  const [searchText, setSearchText] = useState('');
  const [query, setQuery] = useState<ListQuery>({ search: '', status: '', sortBy: 'username', sortDirection: 'asc', page: 1, pageSize: PAGE_SIZE });
  const [state, setState] = useState<State>({ phase: 'loading' });
  const [reload, setReload] = useState(0);
  const [wait, setWait] = useState<{ seconds: number } | null>(null);
  const left = useCountdown(wait);
  const first = useRef(true);

  useEffect(() => {
    const ctl = new AbortController();
    setState({ phase: 'loading' });
    void api.list(query, ctl.signal).then((r) => {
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

  useEffect(() => {
    if (first.current) { first.current = false; document.getElementById('agw-main-title')?.focus(); }
  }, []);

  const apply = useCallback((patch: Partial<ListQuery>) => setQuery((q) => ({ ...q, ...patch, page: patch.page ?? 1 })), []);

  function submitSearch(e: FormEvent) {
    e.preventDefault();
    apply({ search: searchText });
  }

  return (
    <section aria-labelledby="agw-main-title">
      <div className="agw-pagehead">
        <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Usuários</h1>
        <Link to="/admin/usuarios/novo" className="agw-btn agw-btn-primary agw-btn-link">Novo usuário</Link>
      </div>

      <form className="agw-filters" role="search" onSubmit={submitSearch}>
        <Field label="Pesquisar" name="search" value={searchText} onChange={(e) => setSearchText(e.target.value)} type="search" autoComplete="off" maxLength={100} hint="Nome, nome de usuário ou e-mail." />
        <SelectField label="Status" value={query.status} onChange={(e) => apply({ status: e.target.value as UserStatus | '' })}>
          <option value="">Todos</option>
          <option value="Pending">{STATUS_LABEL.Pending}</option>
          <option value="Active">{STATUS_LABEL.Active}</option>
          <option value="Disabled">{STATUS_LABEL.Disabled}</option>
        </SelectField>
        <SelectField label="Ordenar por" value={query.sortBy} onChange={(e) => apply({ sortBy: e.target.value as ListQuery['sortBy'] })}>
          <option value="username">Nome de usuário</option>
          <option value="fullName">Nome completo</option>
          <option value="email">E-mail</option>
        </SelectField>
        <SelectField label="Ordem" value={query.sortDirection} onChange={(e) => apply({ sortDirection: e.target.value as ListQuery['sortDirection'] })}>
          <option value="asc">Crescente</option>
          <option value="desc">Decrescente</option>
        </SelectField>
        <Button type="submit">Pesquisar</Button>
      </form>

      <div aria-live="polite" aria-busy={state.phase === 'loading'}>
        {state.phase === 'loading' ? <p role="status" className="agw-loading">Carregando…</p> : null}
        {state.phase === 'error' ? (
          <>
            <Alert tone="error" title={errorText(state.error).title}>{errorText(state.error).text}</Alert>
            <Button type="button" variant="secondary" disabled={left > 0} onClick={() => setReload((n) => n + 1)}>{left > 0 ? `Tente novamente em ${left}s` : 'Tentar novamente'}</Button>
          </>
        ) : null}
        {state.phase === 'ready' && state.data.items.length === 0 ? <Alert tone="info">Nenhum usuário encontrado com estes filtros.</Alert> : null}
        {state.phase === 'ready' && state.data.items.length > 0 ? (
          <>
            <table className="agw-table">
              <caption className="agw-sr">Usuários cadastrados</caption>
              <thead>
                <tr><th scope="col">Nome</th><th scope="col">Usuário</th><th scope="col">E-mail</th><th scope="col">Status</th></tr>
              </thead>
              <tbody>
                {state.data.items.map((u) => (
                  <tr key={u.personId}>
                    <td data-label="Nome"><Link to={`/admin/usuarios/${u.personId}`} className="agw-link">{u.fullName}</Link></td>
                    <td data-label="Usuário">{u.username}</td>
                    <td data-label="E-mail">{u.email}</td>
                    <td data-label="Status"><StatusBadge status={u.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            <nav className="agw-pager" aria-label="Paginação">
              <Button type="button" variant="secondary" disabled={state.data.page <= 1} onClick={() => apply({ page: state.data.page - 1 })}>Anterior</Button>
              <span>Página {state.data.page} de {Math.max(state.data.totalPages, 1)} · {state.data.totalCount} {state.data.totalCount === 1 ? 'usuário' : 'usuários'}</span>
              <Button type="button" variant="secondary" disabled={state.data.page >= state.data.totalPages} onClick={() => apply({ page: state.data.page + 1 })}>Próxima</Button>
            </nav>
          </>
        ) : null}
      </div>
    </section>
  );
}
