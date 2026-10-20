import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { AdminError, AuditEvent, AuditPage as AuditPageData, AuditQuery } from '../api/admin';
import { Badge, DetailDialog, SelectField } from '../components/admin';
import { Alert, Button, Field } from '../components/ui';
import { Link } from '../lib/router';
import { useCountdown } from '../lib/useCountdown';
import { useAdmin } from './AdminShell';
import { AUDIT_OPERATION, AUDIT_RESULT, auditOperationLabel, auditResultLabel, errorText } from './messages';

export const AUDIT_DEFAULT_PAGE_SIZE = 20;
export const AUDIT_MAX_PAGE_SIZE = 100;
export const AUDIT_MIN_DATE = '2020-01-01';
const MAX_SPAN_MS = 366 * 24 * 60 * 60 * 1000;
const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const PRINTABLE = /^[\x21-\x7E]{1,256}$/;

const utc = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'medium', timeZone: 'UTC' });

export function formatUtc(iso: string): string {
  return Number.isNaN(Date.parse(iso)) ? iso : `${utc.format(new Date(iso))} UTC`;
}

export type AuditFilters = { personId: string; actorIssuer: string; actorSubject: string; operation: string; result: string; from: string; through: string };

export const EMPTY_FILTERS: AuditFilters = { personId: '', actorIssuer: '', actorSubject: '', operation: '', result: '', from: '', through: '' };

export type FilterErrors = Partial<Record<keyof AuditFilters, string>>;

/** Validação de interface dos filtros (o backend continua autoridade). Datas são DIAS em UTC: início 00:00:00Z, fim 23:59:59Z. */
export function validateFilters(f: AuditFilters): { errors: FilterErrors; query: Omit<AuditQuery, 'page' | 'pageSize'> } {
  const errors: FilterErrors = {};
  const person = f.personId.trim();
  if (person && !UUID.test(person)) errors.personId = 'Informe um identificador de identidade válido (UUID).';
  const issuer = f.actorIssuer.trim();
  const subject = f.actorSubject.trim();
  if (!!issuer !== !!subject) errors[issuer ? 'actorSubject' : 'actorIssuer'] = 'Informe o emissor e o subject juntos.';
  else if (issuer && (!PRINTABLE.test(issuer) || !PRINTABLE.test(subject))) errors[PRINTABLE.test(issuer) ? 'actorSubject' : 'actorIssuer'] = 'Use apenas caracteres ASCII visíveis, sem espaços (até 256).';
  const day = /^\d{4}-\d{2}-\d{2}$/;
  const real = (d: string) => day.test(d) && new Date(`${d}T00:00:00Z`).toISOString().startsWith(d); // recusa 30/02 e afins (o parser do navegador é leniente)
  const from = f.from ? Date.parse(`${f.from}T00:00:00Z`) : NaN;
  const through = f.through ? Date.parse(`${f.through}T23:59:59Z`) : NaN;
  const min = Date.parse(`${AUDIT_MIN_DATE}T00:00:00Z`);
  if (f.from && (!real(f.from) || Number.isNaN(from))) errors.from = 'Data inicial inválida.';
  else if (f.from && from < min) errors.from = 'A data inicial não pode ser anterior a 01/01/2020.';
  if (f.through && (!real(f.through) || Number.isNaN(through))) errors.through = 'Data final inválida.';
  else if (f.through && through < min) errors.through = 'A data final não pode ser anterior a 01/01/2020.';
  if (!errors.from && !errors.through && f.from && f.through) {
    if (through < from) errors.through = 'A data final deve ser igual ou posterior à inicial.';
    else if (through - from > MAX_SPAN_MS) errors.through = 'O período pode ter no máximo 366 dias.';
  }

  return {
    errors,
    query: {
      personId: person || undefined,
      actorIssuer: issuer || undefined,
      actorSubject: subject || undefined,
      operation: f.operation || undefined,
      result: f.result || undefined,
      from: f.from && !errors.from ? `${f.from}T00:00:00Z` : undefined,
      through: f.through && !errors.through ? `${f.through}T23:59:59Z` : undefined,
    },
  };
}

type State = { phase: 'loading' } | { phase: 'ready'; data: AuditPageData } | { phase: 'error'; error: AdminError };

export function AuditPage() {
  const { api, sessionLost } = useAdmin();
  const [form, setForm] = useState<AuditFilters>(EMPTY_FILTERS);
  const [errors, setErrors] = useState<FilterErrors>({});
  const [applied, setApplied] = useState<Omit<AuditQuery, 'page' | 'pageSize'>>({});
  const [filtered, setFiltered] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(AUDIT_DEFAULT_PAGE_SIZE);
  const [state, setState] = useState<State>({ phase: 'loading' });
  const [reload, setReload] = useState(0);
  const [wait, setWait] = useState<{ seconds: number } | null>(null);
  const left = useCountdown(wait);
  const [detail, setDetail] = useState<AuditEvent | null>(null);
  const refs = { personId: useRef<HTMLInputElement>(null), actorIssuer: useRef<HTMLInputElement>(null), actorSubject: useRef<HTMLInputElement>(null), from: useRef<HTMLInputElement>(null), through: useRef<HTMLInputElement>(null) };

  useEffect(() => {
    const ctl = new AbortController();
    setState({ phase: 'loading' });
    void api.listAudit({ ...applied, page, pageSize }, ctl.signal).then((r) => {
      if (ctl.signal.aborted) return;
      if (r.ok) setState({ phase: 'ready', data: r.data });
      else if (r.error.kind === 'unauthenticated') sessionLost();
      else {
        if (r.error.kind === 'rate-limited') setWait({ seconds: r.error.retryAfterSeconds });
        setState({ phase: 'error', error: r.error }); // erro NUNCA vira "histórico vazio"
      }
    });
    return () => ctl.abort();
  }, [api, applied, page, pageSize, reload, sessionLost]);

  const set = (k: keyof AuditFilters) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setForm((f) => ({ ...f, [k]: e.target.value }));

  function submit(e: FormEvent) {
    e.preventDefault();
    const v = validateFilters(form);
    setErrors(v.errors);
    const bad = (['personId', 'actorIssuer', 'actorSubject', 'from', 'through'] as const).find((k) => v.errors[k]);
    if (bad) { refs[bad].current?.focus(); return; }
    setApplied(v.query);
    setFiltered(Object.values(v.query).some(Boolean));
    setPage(1);
  }

  function clear() {
    setForm(EMPTY_FILTERS);
    setErrors({});
    setApplied({});
    setFiltered(false);
    setPage(1);
  }

  const errText = state.phase === 'error' ? errorText(state.error) : null;
  return (
    <section aria-labelledby="agw-main-title">
      <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Auditoria</h1>
      <p className="agw-hint">Histórico das operações administrativas. Somente consulta; os identificadores não são trocados por nomes.</p>

      <form className="agw-filters agw-filters-audit" role="search" onSubmit={submit} noValidate>
        <Field ref={refs.personId} label="Identidade afetada (ID)" name="personId" value={form.personId} onChange={set('personId')} error={errors.personId} autoComplete="off" spellCheck={false} maxLength={36} />
        <Field ref={refs.actorIssuer} label="Emissor do administrador" name="actorIssuer" value={form.actorIssuer} onChange={set('actorIssuer')} error={errors.actorIssuer} autoComplete="off" spellCheck={false} maxLength={256} hint="Informe emissor e subject juntos." />
        <Field ref={refs.actorSubject} label="Subject do administrador" name="actorSubject" value={form.actorSubject} onChange={set('actorSubject')} error={errors.actorSubject} autoComplete="off" spellCheck={false} maxLength={256} />
        <SelectField label="Operação" value={form.operation} onChange={set('operation')}>
          <option value="">Todas</option>
          {Object.entries(AUDIT_OPERATION).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </SelectField>
        <SelectField label="Resultado" value={form.result} onChange={set('result')}>
          <option value="">Todos</option>
          {Object.entries(AUDIT_RESULT).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </SelectField>
        <Field ref={refs.from} label="De (data, UTC)" name="from" type="date" min={AUDIT_MIN_DATE} value={form.from} onChange={set('from')} error={errors.from} />
        <Field ref={refs.through} label="Até (data, UTC)" name="through" type="date" min={AUDIT_MIN_DATE} value={form.through} onChange={set('through')} error={errors.through} hint="Período de até 366 dias." />
        <SelectField label="Itens por página" value={String(pageSize)} onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }}>
          {[AUDIT_DEFAULT_PAGE_SIZE, 50, AUDIT_MAX_PAGE_SIZE].map((n) => <option key={n} value={n}>{n}</option>)}
        </SelectField>
        <div className="agw-actions">
          <Button type="submit">Filtrar</Button>
          <Button type="button" variant="secondary" onClick={clear}>Limpar filtros</Button>
        </div>
      </form>

      <div aria-live="polite" aria-busy={state.phase === 'loading'}>
        {state.phase === 'loading' ? <p role="status" className="agw-loading">Carregando…</p> : null}
        {state.phase === 'error' && errText ? (
          <>
            <Alert tone={state.error.kind === 'rate-limited' ? 'warning' : 'error'} title={state.error.kind === 'validation' ? 'Filtros recusados.' : state.error.kind === 'forbidden' ? 'Acesso negado.' : errText.title}>
              {state.error.kind === 'validation' ? 'O servidor não aceitou os filtros informados. Revise-os e tente novamente.' : state.error.kind === 'forbidden' ? 'Sua conta não tem permissão para consultar a auditoria.' : errText.text}
            </Alert>
            {state.error.kind !== 'forbidden' ? <Button type="button" variant="secondary" disabled={left > 0} onClick={() => setReload((n) => n + 1)}>{left > 0 ? `Tente novamente em ${left}s` : 'Tentar novamente'}</Button> : null}
          </>
        ) : null}
        {state.phase === 'ready' && state.data.items.length === 0 ? (
          <Alert tone="info">{filtered ? 'Nenhum evento encontrado com estes filtros.' : 'Ainda não há eventos de auditoria registrados.'}</Alert>
        ) : null}
        {state.phase === 'ready' && state.data.items.length > 0 ? (
          <>
            <table className="agw-table">
              <caption className="agw-sr">Eventos de auditoria</caption>
              <thead>
                <tr><th scope="col">Data e hora</th><th scope="col">Operação</th><th scope="col">Resultado</th><th scope="col">Administrador</th><th scope="col">Identidade</th><th scope="col">Correlação</th><th scope="col">Detalhes</th></tr>
              </thead>
              <tbody>
                {state.data.items.map((ev) => {
                  const res = AUDIT_RESULT[ev.result];
                  return (
                    <tr key={ev.eventId}>
                      <td data-label="Data e hora">{formatUtc(ev.occurredAt)}</td>
                      <td data-label="Operação">{auditOperationLabel(ev.operation)}</td>
                      <td data-label="Resultado"><Badge tone={res?.tone ?? 'neutral'} label={`Resultado: ${auditResultLabel(ev.result)}`}>{auditResultLabel(ev.result)}</Badge></td>
                      <td data-label="Administrador"><span className="agw-mono">{ev.actorSubject}</span><br /><span className="agw-hint agw-mono">{ev.actorIssuer}</span></td>
                      <td data-label="Identidade">{ev.personId ? <Link to={`/admin/usuarios/${ev.personId}`} className="agw-link agw-mono">{ev.personId}</Link> : '—'}</td>
                      <td data-label="Correlação"><span className="agw-mono">{ev.correlationId}</span></td>
                      <td data-label="Detalhes"><button type="button" className="agw-btn agw-btn-secondary agw-btn-small" onClick={() => setDetail(ev)}>Ver<span className="agw-sr"> detalhes do evento {ev.eventId}</span></button></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <nav className="agw-pager" aria-label="Paginação">
              <Button type="button" variant="secondary" disabled={state.data.page <= 1} onClick={() => setPage(state.data.page - 1)}>Anterior</Button>
              <span>Página {state.data.page} de {Math.max(state.data.totalPages, 1)} · {state.data.totalCount} {state.data.totalCount === 1 ? 'evento' : 'eventos'}</span>
              <Button type="button" variant="secondary" disabled={state.data.page >= state.data.totalPages} onClick={() => setPage(state.data.page + 1)}>Próxima</Button>
            </nav>
          </>
        ) : null}
      </div>

      {detail ? (
        <DetailDialog title="Detalhes do evento" onClose={() => setDetail(null)}>
          <dl className="agw-dl">
            <dt>Data e hora</dt><dd>{formatUtc(detail.occurredAt)}</dd>
            <dt>Operação</dt><dd>{auditOperationLabel(detail.operation)}{AUDIT_OPERATION[detail.operation] ? <span className="agw-hint"> ({detail.operation})</span> : null}</dd>
            <dt>Resultado</dt><dd>{auditResultLabel(detail.result)}{AUDIT_RESULT[detail.result] ? <span className="agw-hint"> ({detail.result})</span> : null}</dd>
            <dt>Alteração confirmada</dt><dd>{detail.confirmedChange ? 'Sim' : 'Não'}</dd>
            <dt>Emissor do administrador</dt><dd className="agw-mono">{detail.actorIssuer}</dd>
            <dt>Subject do administrador</dt><dd className="agw-mono">{detail.actorSubject}</dd>
            <dt>Identidade afetada</dt><dd className="agw-mono">{detail.personId ?? '—'}</dd>
            <dt>Correlação</dt><dd className="agw-mono">{detail.correlationId}</dd>
            <dt>Código de erro</dt><dd className="agw-mono">{detail.errorCode ?? '—'}</dd>
            <dt>ID do evento</dt><dd className="agw-mono">{detail.eventId}</dd>
          </dl>
        </DetailDialog>
      ) : null}
    </section>
  );
}
