import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { AdminError, AdminUser, Provisioning } from '../api/admin';
import { Badge, ConfirmDialog } from '../components/admin';
import { Alert, Button, Field } from '../components/ui';
import { Link } from '../lib/router';
import { useCountdown } from '../lib/useCountdown';
import { onlyDigits, validCpf, validFullName, validPhone } from '../lib/validation';
import { useAdmin } from './AdminShell';
import { StatusBadge } from './UsersPage';
import { STATUS_HELP, SYNC_HELP, SYNC_LABEL, errorText, pendingStepText } from './messages';

type Load = { phase: 'loading' } | { phase: 'ready'; user: AdminUser } | { phase: 'error'; error: AdminError };

const SYNC_TONE = { NotProvisioned: 'neutral', Pending: 'info', Processing: 'info', Synchronized: 'success', OutOfSync: 'warning', Failed: 'danger', ReconciliationRequired: 'danger' } as const;

const fmt = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' });

function when(iso: string | null): string | null {
  return iso && !Number.isNaN(Date.parse(iso)) ? fmt.format(new Date(iso)) : null;
}

type Notice = { tone: 'success' | 'info' | 'warning' | 'error'; title: string; text?: string; steps?: string[]; canReload?: boolean };

export function UserDetailPage({ id }: { id: string }) {
  const { api, session, sessionLost } = useAdmin();
  const [load, setLoad] = useState<Load>({ phase: 'loading' });
  const [prov, setProv] = useState<{ phase: 'loading' } | { phase: 'ready'; data: Provisioning } | { phase: 'error' }>({ phase: 'loading' });
  const [notice, setNotice] = useState<Notice | null>(null);
  const [confirm, setConfirm] = useState<'activate' | 'disable' | null>(null);
  const [acting, setActing] = useState(false);
  const inFlight = useRef(false);
  const [reloadTick, setReloadTick] = useState(0);

  const fetchProvisioning = useCallback(async () => {
    const r = await api.provisioning(id);
    if (r.ok) setProv({ phase: 'ready', data: r.data });
    else if (r.error.kind === 'unauthenticated') sessionLost();
    else setProv({ phase: 'error' });
  }, [api, id, sessionLost]);

  useEffect(() => {
    const ctl = new AbortController();
    setLoad({ phase: 'loading' });
    setProv({ phase: 'loading' });
    void api.get(id, ctl.signal).then((r) => {
      if (ctl.signal.aborted) return;
      if (r.ok) setLoad({ phase: 'ready', user: r.data });
      else if (r.error.kind === 'unauthenticated') sessionLost();
      else setLoad({ phase: 'error', error: r.error });
    });
    void fetchProvisioning();
    return () => ctl.abort();
  }, [api, id, reloadTick, sessionLost, fetchProvisioning]);

  useEffect(() => { document.getElementById('agw-main-title')?.focus(); }, [load.phase]);

  function onError(e: AdminError, fallback: Notice['title']) {
    if (e.kind === 'unauthenticated') { sessionLost(); return; }
    if (e.kind === 'activation-not-ready') {
      setNotice({ tone: 'warning', title: errorText(e).title, text: 'Conclua as etapas abaixo e tente ativar de novo. Nada foi alterado.', steps: e.pendingSteps.map(pendingStepText) });
      return;
    }

    const t = errorText(e);
    setNotice({ tone: e.kind === 'outcome-unknown' || e.kind === 'rate-limited' || e.kind === 'network' ? 'warning' : 'error', title: t.title || fallback, text: t.text, canReload: e.kind === 'version-conflict' || e.kind === 'outcome-unknown' || e.kind === 'network' });
  }

  async function runStatus() {
    if (!confirm || load.phase !== 'ready' || inFlight.current) return;
    inFlight.current = true;
    setActing(true);
    const action = confirm;
    const r = await api.setStatus(id, action, load.user.identityVersion, session.csrfToken);
    inFlight.current = false;
    setActing(false);
    setConfirm(null);
    if (r.ok) {
      setLoad({ phase: 'ready', user: r.data.user });
      setNotice(r.data.changed
        ? { tone: 'success', title: action === 'activate' ? 'Ativação registrada.' : 'Desativação registrada.', text: 'O acesso no diretório será alterado quando a operação for processada; isso não é imediato. Acompanhe o estado de sincronização abaixo.' }
        : { tone: 'info', title: 'Nenhuma alteração.', text: 'O cadastro já estava neste status. Nada foi enfileirado.' });
      void fetchProvisioning();
      return;
    }

    onError(r.error, 'Não foi possível concluir.');
  }

  if (load.phase === 'loading') return <p role="status" className="agw-loading">Carregando…</p>;
  if (load.phase === 'error') {
    const t = errorText(load.error);
    return (
      <section aria-labelledby="agw-main-title">
        <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Usuário</h1>
        <Alert tone="error" title={t.title}>{t.text}</Alert>
        <div className="agw-actions">
          {load.error.kind !== 'not-found' ? <Button type="button" variant="secondary" onClick={() => setReloadTick((n) => n + 1)}>Tentar novamente</Button> : null}
          <Link to="/admin/usuarios" className="agw-link">Voltar para usuários</Link>
        </div>
      </section>
    );
  }

  const user = load.user;
  const self = user.username === session.username; // a API também recusa, quando a conta tem vínculo OIDC
  return (
    <section aria-labelledby="agw-main-title">
      <p><Link to="/admin/usuarios" className="agw-link">← Usuários</Link></p>
      <h1 id="agw-main-title" tabIndex={-1} className="agw-title">{user.fullName}</h1>

      {notice ? (
        <Alert tone={notice.tone} title={notice.title}>
          {notice.text}
          {notice.steps ? <ul className="agw-steps">{notice.steps.map((s) => <li key={s}>{s}</li>)}</ul> : null}
          {notice.canReload ? <div><Button type="button" variant="secondary" onClick={() => { setNotice(null); setReloadTick((n) => n + 1); }}>Recarregar dados atuais</Button></div> : null}
        </Alert>
      ) : null}

      <div className="agw-grid">
        <section className="agw-panel" aria-labelledby="p-cad">
          <h2 id="p-cad" className="agw-h2">Cadastro</h2>
          <p className="agw-statusline"><span className="agw-statuslabel">Status do cadastro</span> <StatusBadge status={user.status} /></p>
          <p className="agw-hint">{STATUS_HELP[user.status]}</p>
          <dl className="agw-dl">
            <dt>Nome de usuário</dt><dd>{user.username}</dd>
            <dt>E-mail</dt><dd>{user.email}</dd>
            <dt>Telefone</dt><dd>{user.phone ?? '—'}</dd>
            <dt>Versão</dt><dd>{user.identityVersion}</dd>
          </dl>
          <div className="agw-actions">
            {user.status !== 'Active' ? <Button type="button" onClick={() => { setNotice(null); setConfirm('activate'); }}>Ativar</Button> : null}
            {user.status !== 'Disabled' && !self ? <Button type="button" variant="secondary" onClick={() => { setNotice(null); setConfirm('disable'); }}>Desativar</Button> : null}
          </div>
          {self && user.status !== 'Disabled' ? <p className="agw-hint">Esta é a sua conta. Só outro administrador pode desativá-la.</p> : null}
        </section>

        <section className="agw-panel" aria-labelledby="p-sync">
          <h2 id="p-sync" className="agw-h2">Sincronização com o diretório</h2>
          {prov.phase === 'loading' ? <p role="status" className="agw-loading">Carregando…</p> : null}
          {prov.phase === 'error' ? (
            <>
              <Alert tone="error" title="Não foi possível consultar a sincronização.">O estado do cadastro acima continua válido.</Alert>
              <Button type="button" variant="secondary" onClick={() => void fetchProvisioning()}>Tentar novamente</Button>
            </>
          ) : null}
          {prov.phase === 'ready' ? <ProvisioningView data={prov.data} /> : null}
        </section>
      </div>

      <EditForm key={`${user.personId}:${user.identityVersion}`} user={user} onSaved={(u, changed) => {
        setLoad({ phase: 'ready', user: u });
        setNotice(changed
          ? { tone: 'success', title: 'Dados atualizados.', text: 'Alterações que exigem projeção no diretório dependem do processamento da fila.' }
          : { tone: 'info', title: 'Nenhuma alteração.', text: 'Os valores informados já estavam gravados.' });
        void fetchProvisioning();
      }} onError={onError} />

      {confirm ? (
        <ConfirmDialog
          title={confirm === 'activate' ? 'Ativar este cadastro?' : 'Desativar este cadastro?'}
          confirmLabel={confirm === 'activate' ? 'Confirmar ativação' : 'Confirmar desativação'}
          busy={acting}
          onConfirm={() => void runStatus()}
          onCancel={() => setConfirm(null)}
        >
          <p>
            {confirm === 'activate'
              ? 'A ativação registra a liberação deste cadastro. O acesso no diretório só muda quando a operação for processada; não é imediato.'
              : 'A desativação registra o bloqueio deste cadastro. O acesso no diretório só muda quando a operação for processada; não é imediato.'}
          </p>
          <p className="agw-hint">Cadastro: {user.fullName} ({user.username})</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

function ProvisioningView({ data }: { data: Provisioning }) {
  const state = SYNC_LABEL[data.overallStatus] ? data.overallStatus : 'NotProvisioned';
  const at = when(data.lastOperationAt);
  return (
    <>
      <p className="agw-statusline"><span className="agw-statuslabel">Estado de sincronização</span> <Badge tone={SYNC_TONE[state]} label={`Sincronização: ${SYNC_LABEL[state]}`}>{SYNC_LABEL[state]}</Badge></p>
      <p className="agw-hint">{SYNC_HELP[state]}</p>
      <dl className="agw-dl">
        <dt>Versão do cadastro</dt><dd>{data.identityVersion}</dd>
        <dt>Última versão sincronizada</dt><dd>{data.lastSucceededIdentityVersion ?? '—'}</dd>
        <dt>Última operação</dt><dd>{data.lastOperationType ? `${data.lastOperationType}${data.lastOperationStatus ? ` — ${data.lastOperationStatus}` : ''}${at ? ` (${at})` : ''}` : '—'}</dd>
        <dt>Na fila / em processamento</dt><dd>{data.pendingCount} / {data.processingCount}</dd>
        <dt>Falhas / reconciliação</dt><dd>{data.failedCount} / {data.reconciliationRequiredCount}</dd>
      </dl>
    </>
  );
}

function EditForm({ user, onSaved, onError }: { user: AdminUser; onSaved: (u: AdminUser, changed: boolean) => void; onError: (e: AdminError, title: string) => void }) {
  const { api, session } = useAdmin();
  const [v, setV] = useState({ fullName: user.fullName, email: user.email, phone: user.phone ?? '', cpf: '' });
  const [errors, setErrors] = useState<Partial<Record<keyof typeof v, string>>>({});
  const [busy, setBusy] = useState(false);
  const [wait, setWait] = useState<{ seconds: number } | null>(null);
  const left = useCountdown(wait);
  const inFlight = useRef(false);
  const set = (k: keyof typeof v) => (e: React.ChangeEvent<HTMLInputElement>) => setV((x) => ({ ...x, [k]: e.target.value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (inFlight.current || left > 0) return;
    const found: Partial<Record<keyof typeof v, string>> = {};
    const name = validFullName(v.fullName);
    if (name) found.fullName = name;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.email.trim()) || v.email.trim().length > 254) found.email = 'E-mail inválido.';
    const phone = validPhone(v.phone);
    if (phone) found.phone = phone;
    if (v.cpf.trim()) { const c = validCpf(v.cpf); if (c) found.cpf = c; }
    setErrors(found);
    if (Object.keys(found).length) return;

    const input: Parameters<typeof api.update>[1] = { expectedVersion: user.identityVersion };
    if (v.fullName.trim() !== user.fullName) input.fullName = v.fullName.trim();
    if (v.email.trim() !== user.email) input.email = v.email.trim();
    if (v.phone.trim() !== (user.phone ?? '')) input.phone = v.phone.trim() || null;
    if (v.cpf.trim()) input.cpf = onlyDigits(v.cpf);
    inFlight.current = true;
    setBusy(true);
    const r = await api.update(user.personId, input, session.csrfToken);
    inFlight.current = false;
    setBusy(false);
    if (r.ok) { setV((x) => ({ ...x, cpf: '' })); onSaved(r.data.user, r.data.changed); return; }
    if (r.error.kind === 'rate-limited') setWait({ seconds: r.error.retryAfterSeconds });
    if (r.error.kind === 'conflict') setErrors({ ...(r.error.fields.includes('Email') ? { email: 'Já está em uso.' } : {}), ...(r.error.fields.includes('Cpf') ? { cpf: 'Já está em uso.' } : {}) });
    onError(r.error, 'Não foi possível salvar.');
  }

  return (
    <section className="agw-panel" aria-labelledby="p-edit">
      <h2 id="p-edit" className="agw-h2">Editar dados</h2>
      <form onSubmit={submit} noValidate className="agw-form">
        <Field label="Nome de usuário" value={user.username} readOnly aria-readonly="true" hint="O nome de usuário não pode ser alterado." />
        <Field label="Nome completo" name="fullName" value={v.fullName} onChange={set('fullName')} error={errors.fullName} autoComplete="off" maxLength={120} />
        <Field label="E-mail" name="email" type="email" value={v.email} onChange={set('email')} error={errors.email} autoComplete="off" maxLength={254} />
        <Field label="Telefone" optional name="phone" type="tel" value={v.phone} onChange={set('phone')} error={errors.phone} autoComplete="off" maxLength={20} hint="Deixe em branco para remover o telefone." />
        <Field label="CPF" optional name="cpf" value={v.cpf} onChange={set('cpf')} error={errors.cpf} inputMode="numeric" autoComplete="off" maxLength={14} hint="O CPF atual não é exibido. Informe um novo valor somente para substituí-lo." />
        <Button type="submit" busy={busy} disabled={left > 0}>{left > 0 ? `Aguarde ${left}s` : busy ? 'Salvando…' : 'Salvar alterações'}</Button>
      </form>
    </section>
  );
}
