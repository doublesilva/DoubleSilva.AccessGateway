import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { AdminError, AdminUser } from '../api/admin';
import { Alert, Button, Field } from '../components/ui';
import { Link } from '../lib/router';
import { useCountdown } from '../lib/useCountdown';
import { onlyDigits, validCpf, validFullName, validPhone, validUsername } from '../lib/validation';
import { useAdmin } from './AdminShell';
import { errorText } from './messages';

type Values = { username: string; fullName: string; email: string; cpf: string; phone: string };
type Field5 = keyof Values;

const EMPTY: Values = { username: '', fullName: '', email: '', cpf: '', phone: '' };

function validEmail(v: string): string | null {
  const e = v.trim();
  if (!e) return 'Informe o e-mail.';
  if (e.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) return 'E-mail inválido.';
  return null;
}

const newKey = () => crypto.randomUUID();

/**
 * Cadastro administrativo. Uma Idempotency-Key (UUID) por tentativa LÓGICA de cadastro, só em memória: falha de comunicação ou resultado desconhecido reenvia com a MESMA
 * chave (o servidor devolve o resultado já confirmado em vez de duplicar); a chave só muda quando o cadastro foi concluído e o administrador inicia outro.
 */
export function CreateUserPage() {
  const { api, session, sessionLost } = useAdmin();
  const [values, setValues] = useState<Values>(EMPTY);
  const [errors, setErrors] = useState<Partial<Record<Field5, string>>>({});
  const [error, setError] = useState<AdminError | null>(null);
  const [created, setCreated] = useState<{ user: AdminUser; replayed: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [wait, setWait] = useState<{ seconds: number } | null>(null);
  const left = useCountdown(wait);
  const key = useRef<string>(newKey());
  const inFlight = useRef(false);
  const refs: Record<Field5, React.RefObject<HTMLInputElement | null>> = { username: useRef(null), fullName: useRef(null), email: useRef(null), cpf: useRef(null), phone: useRef(null) };

  useEffect(() => { document.getElementById('agw-main-title')?.focus(); }, [created]);

  const set = (k: Field5) => (e: React.ChangeEvent<HTMLInputElement>) => setValues((v) => ({ ...v, [k]: e.target.value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (inFlight.current || left > 0) return;
    const found: Partial<Record<Field5, string>> = {};
    const checks: [Field5, string | null][] = [['username', validUsername(values.username)], ['fullName', validFullName(values.fullName)], ['email', validEmail(values.email)], ['cpf', validCpf(values.cpf)], ['phone', validPhone(values.phone)]];
    for (const [k, m] of checks) if (m) found[k] = m;
    setErrors(found);
    setError(null);
    const firstBad = (['username', 'fullName', 'email', 'cpf', 'phone'] as Field5[]).find((k) => found[k]);
    if (firstBad) { refs[firstBad].current?.focus(); return; }

    inFlight.current = true;
    setBusy(true);
    const r = await api.create(
      { username: values.username.trim().toLowerCase(), fullName: values.fullName.trim(), email: values.email.trim(), cpf: onlyDigits(values.cpf), phone: values.phone.trim() || undefined },
      key.current,
      session.csrfToken,
    );
    inFlight.current = false;
    setBusy(false);
    if (r.ok) {
      setCreated(r.data);
      setValues((v) => ({ ...v, cpf: '' })); // o CPF não fica na tela depois de enviado
      return;
    }

    if (r.error.kind === 'unauthenticated') { sessionLost(); return; }
    if (r.error.kind === 'rate-limited') setWait({ seconds: r.error.retryAfterSeconds });
    if (r.error.kind === 'conflict' && r.error.fields.length) {
      const f: Partial<Record<Field5, string>> = {};
      for (const name of r.error.fields) {
        const k = ({ Username: 'username', Email: 'email', Cpf: 'cpf' } as Record<string, Field5>)[name];
        if (k) f[k] = 'Já está em uso.';
      }
      setErrors(f);
    }

    if (r.error.kind === 'validation') {
      const f: Partial<Record<Field5, string>> = {};
      for (const name of r.error.fields) {
        const k = ({ Username: 'username', FullName: 'fullName', Email: 'email', Cpf: 'cpf', Phone: 'phone' } as Record<string, Field5>)[name];
        if (k) f[k] = 'Confira este campo.';
      }
      setErrors(f);
    }

    setError(r.error);
  }

  function another() {
    key.current = newKey(); // novo cadastro lógico ⇒ nova chave
    setValues(EMPTY);
    setErrors({});
    setError(null);
    setCreated(null);
  }

  if (created)
    return (
      <section aria-labelledby="agw-main-title">
        <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Identidade cadastrada</h1>
        <Alert tone="success" title={created.replayed ? 'Cadastro já existente.' : 'Cadastro criado.'}>
          {created.replayed
            ? 'Esta tentativa já tinha sido concluída antes; nada foi criado de novo. '
            : ''}
          A identidade foi criada com status Pendente e aguarda o provisionamento no diretório. O usuário ainda não está ativo nem apto a autenticar.
        </Alert>
        <div className="agw-actions">
          <Link to={`/admin/usuarios/${created.user.personId}`} className="agw-btn agw-btn-primary agw-btn-link">Ver cadastro</Link>
          <Button type="button" variant="secondary" onClick={another}>Cadastrar outro</Button>
        </div>
      </section>
    );

  const text = error ? errorText(error) : null;
  return (
    <section aria-labelledby="agw-main-title">
      <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Novo usuário</h1>
      <form onSubmit={submit} noValidate className="agw-form">
        {error && text ? (
          <Alert tone={error.kind === 'rate-limited' || error.kind === 'outcome-unknown' || error.kind === 'network' ? 'warning' : 'error'} title={text.title}>
            {text.text}
            {error.kind === 'outcome-unknown' || error.kind === 'network' ? ' Reenviar usa a mesma chave de idempotência: não duplica o cadastro.' : ''}
          </Alert>
        ) : null}
        {error?.kind === 'idempotency-key-conflict' ? (
          <div className="agw-actions"><Button type="button" variant="secondary" onClick={() => { key.current = newKey(); setError(null); }}>Iniciar um novo cadastro</Button></div>
        ) : null}
        <Field ref={refs.username} label="Nome de usuário" name="username" value={values.username} onChange={set('username')} error={errors.username} hint="Não pode ser alterado depois." autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={40} />
        <Field ref={refs.fullName} label="Nome completo" name="fullName" value={values.fullName} onChange={set('fullName')} error={errors.fullName} autoComplete="off" maxLength={120} />
        <Field ref={refs.email} label="E-mail" name="email" type="email" value={values.email} onChange={set('email')} error={errors.email} autoComplete="off" maxLength={254} />
        <Field ref={refs.cpf} label="CPF" name="cpf" value={values.cpf} onChange={set('cpf')} error={errors.cpf} inputMode="numeric" autoComplete="off" maxLength={14} />
        <Field ref={refs.phone} label="Telefone" optional name="phone" type="tel" value={values.phone} onChange={set('phone')} error={errors.phone} autoComplete="off" maxLength={20} />
        <div className="agw-actions">
          <Button type="submit" busy={busy} disabled={left > 0}>{left > 0 ? `Aguarde ${left}s` : busy ? 'Enviando…' : error?.kind === 'outcome-unknown' || error?.kind === 'network' ? 'Tentar novamente' : 'Cadastrar'}</Button>
          <Link to="/admin/usuarios" className="agw-link">Cancelar</Link>
        </div>
      </form>
    </section>
  );
}
