import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { AdminError, CreatedInvitation } from '../api/admin';
import { Alert, Button, Field } from '../components/ui';
import { Link } from '../lib/router';
import { useCountdown } from '../lib/useCountdown';
import { useAdmin } from './AdminShell';
import { EMAIL_PATTERN, formatDate } from './InvitationsPage';
import { takeInviteDraft } from './inviteDraft';
import { errorText } from './messages';

export const DEFAULT_VALIDITY_HOURS = 72;
export const MIN_VALIDITY_HOURS = 1;
export const MAX_VALIDITY_HOURS = 168;

/** Link público do convite. A origem é a CONFIGURADA no BFF (nunca deduzida de cabeçalhos); o token vai no fragmento, que o navegador não envia ao servidor. */
export function buildInviteLink(publicBaseUrl: string, token: string): string {
  return `${publicBaseUrl.replace(/\/+$/, '')}/convite#t=${token}`;
}

type Copy = 'idle' | 'copied' | 'failed';

/**
 * Criação de convite. O token existe SÓ no estado deste componente (memória): sai da tela ao navegar, recarregar ou emitir outro. Nada vai a storage, URL, log ou ao backend de novo.
 * Se a resposta se perder (rede/desconhecido) NADA é reenviado sozinho: o administrador confere a lista; reenviar só cria outro se o primeiro não existir (o backend recusa convite ativo duplicado).
 */
export function CreateInvitationPage() {
  const { api, session, sessionLost } = useAdmin();
  const [email, setEmail] = useState(() => takeInviteDraft());
  const [hours, setHours] = useState(String(DEFAULT_VALIDITY_HOURS));
  const [errors, setErrors] = useState<{ email?: string; hours?: string }>({});
  const [error, setError] = useState<AdminError | null>(null);
  const [created, setCreated] = useState<CreatedInvitation | null>(null);
  const [copy, setCopy] = useState<Copy>('idle');
  const [busy, setBusy] = useState(false);
  const [wait, setWait] = useState<{ seconds: number } | null>(null);
  const left = useCountdown(wait);
  const inFlight = useRef(false);
  const emailRef = useRef<HTMLInputElement>(null);
  const hoursRef = useRef<HTMLInputElement>(null);
  const linkRef = useRef<HTMLInputElement>(null);

  useEffect(() => { document.getElementById('agw-main-title')?.focus(); }, [created]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (inFlight.current || left > 0) return;
    const found: { email?: string; hours?: string } = {};
    const em = email.trim();
    if (!em) found.email = 'Informe o e-mail do destinatário.';
    else if (em.length > 254 || !EMAIL_PATTERN.test(em)) found.email = 'E-mail inválido.';
    const n = Number(hours);
    if (!/^\d{1,3}$/.test(hours.trim()) || n < MIN_VALIDITY_HOURS || n > MAX_VALIDITY_HOURS) found.hours = `Informe de ${MIN_VALIDITY_HOURS} a ${MAX_VALIDITY_HOURS} horas.`;
    setErrors(found);
    setError(null);
    if (found.email) { emailRef.current?.focus(); return; }
    if (found.hours) { hoursRef.current?.focus(); return; }

    inFlight.current = true;
    setBusy(true);
    const r = await api.createInvitation({ email: em, validityHours: n }, session.csrfToken);
    inFlight.current = false;
    setBusy(false);
    if (r.ok) { setCreated(r.data); setCopy('idle'); return; }
    if (r.error.kind === 'unauthenticated') { sessionLost(); return; }
    if (r.error.kind === 'rate-limited') setWait({ seconds: r.error.retryAfterSeconds });
    if (r.error.kind === 'invalid-validity') setErrors({ hours: `Informe de ${MIN_VALIDITY_HOURS} a ${MAX_VALIDITY_HOURS} horas.` });
    if (r.error.kind === 'validation') setErrors({ email: 'E-mail inválido.' });
    setError(r.error);
  }

  async function copyLink(link: string) {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('indisponível');
      await navigator.clipboard.writeText(link);
      setCopy('copied');
    } catch {
      setCopy('failed');
      linkRef.current?.select(); // o administrador copia à mão
    }
  }

  function another() {
    setCreated(null); // descarta o token da memória
    setEmail('');
    setHours(String(DEFAULT_VALIDITY_HOURS));
    setCopy('idle');
    setError(null);
  }

  if (created) {
    const link = session.publicBaseUrl ? buildInviteLink(session.publicBaseUrl, created.token) : null;
    return (
      <section aria-labelledby="agw-main-title">
        <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Convite criado</h1>
        <Alert tone="success" title="Convite criado.">Destinatário: {created.email}. Válido até {formatDate(created.expiresAt)}.</Alert>
        <Alert tone="warning" title="Este link contém uma credencial temporária.">
          Ele é exibido <strong>somente agora</strong>: o token não pode ser recuperado depois (o servidor guarda apenas um resumo). Compartilhe-o por um canal apropriado, só com o destinatário. O link deixa de funcionar em {formatDate(created.expiresAt)} ou se o convite for revogado. Ao sair desta tela ele será perdido; se precisar, revogue e emita outro.
        </Alert>
        {link ? (
          <div className="agw-linkbox">
            <Field ref={linkRef} label="Link do convite" value={link} readOnly onFocus={(e) => e.currentTarget.select()} autoComplete="off" spellCheck={false} />
            <div className="agw-actions">
              <Button type="button" onClick={() => void copyLink(link)}>Copiar link</Button>
              <span role="status" className="agw-copystatus">{copy === 'copied' ? 'Link copiado.' : copy === 'failed' ? 'Não foi possível copiar automaticamente. O link está selecionado: copie manualmente.' : ''}</span>
            </div>
          </div>
        ) : (
          <Alert tone="error" title="Origem pública não configurada.">Não é possível montar o link. Revogue este convite e peça à equipe técnica para configurar a origem pública do portal.</Alert>
        )}
        <div className="agw-actions">
          <Link to="/admin/convites" className="agw-btn agw-btn-secondary agw-btn-link">Voltar para convites</Link>
          <Button type="button" variant="secondary" onClick={another}>Emitir outro convite</Button>
        </div>
      </section>
    );
  }

  const text = error ? errorText(error) : null;
  const uncertain = error?.kind === 'outcome-unknown' || error?.kind === 'network';
  return (
    <section aria-labelledby="agw-main-title">
      <h1 id="agw-main-title" tabIndex={-1} className="agw-title">Novo convite</h1>
      <form onSubmit={submit} noValidate className="agw-form">
        {error && text ? (
          <Alert tone={error.kind === 'rate-limited' || uncertain ? 'warning' : 'error'} title={text.title}>
            {text.text}
            {uncertain ? ' O convite pode ter sido criado e, nesse caso, o link se perdeu. Confira a lista de convites antes de tentar novamente: nada é reenviado automaticamente.' : ''}
          </Alert>
        ) : null}
        <Field ref={emailRef} label="E-mail do destinatário" name="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} error={errors.email} autoComplete="off" maxLength={254} />
        <Field ref={hoursRef} label="Validade (horas)" name="validityHours" inputMode="numeric" value={hours} onChange={(e) => setHours(e.target.value)} error={errors.hours} autoComplete="off" maxLength={3}
          hint={`Padrão ${DEFAULT_VALIDITY_HOURS} horas; de ${MIN_VALIDITY_HOURS} a ${MAX_VALIDITY_HOURS}.`} />
        <div className="agw-actions">
          <Button type="submit" busy={busy} disabled={left > 0}>{left > 0 ? `Aguarde ${left}s` : busy ? 'Criando…' : uncertain ? 'Tentar novamente' : 'Criar convite'}</Button>
          <Link to="/admin/convites" className="agw-link">Cancelar</Link>
        </div>
      </form>
    </section>
  );
}
