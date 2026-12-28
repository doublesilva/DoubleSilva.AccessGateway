import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { FieldCode, InvitationsApi } from '../api/invitations';
import { Alert, Button, Field } from '../components/ui';
import { onlyDigits, validCpf, validFullName, validPhone, validUsername } from '../lib/validation';
import type { FieldErrors } from '../lib/validation';
import { useCountdown } from '../lib/useCountdown';

type Props = {
  api: InvitationsApi;
  /** Lê o token do convite (guardado só em memória pelo pai) no momento do envio. */
  getToken: () => string;
  onCreated: (r: { username: string; setupToken: string; expiresAt: string | null }) => void;
  onInvalidInvitation: () => void;
  onUnknown: () => void;
};

type Banner = { tone: 'error' | 'warning' | 'info'; title: string; text: string } | null;

export function RegisterForm({ api, getToken, onCreated, onInvalidInvitation, onUnknown }: Props) {
  const [values, setValues] = useState({ username: '', fullName: '', cpf: '', phone: '' });
  const [errors, setErrors] = useState<FieldErrors<FieldCode>>({});
  const [banner, setBanner] = useState<Banner>(null);
  const [busy, setBusy] = useState(false);
  const [wait, setWait] = useState<{ seconds: number } | null>(null);
  const left = useCountdown(wait);
  const inFlight = useRef(false); // trava síncrona: dois cliques/Enter no mesmo tick não geram duas requisições
  const refs = { username: useRef<HTMLInputElement>(null), fullName: useRef<HTMLInputElement>(null), cpf: useRef<HTMLInputElement>(null), phone: useRef<HTMLInputElement>(null) };
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);

  const set = (k: FieldCode) => (e: React.ChangeEvent<HTMLInputElement>) => setValues((v) => ({ ...v, [k]: e.target.value }));

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (inFlight.current || left > 0) return;
    const found: FieldErrors<FieldCode> = {};
    const checks: [FieldCode, string | null][] = [['username', validUsername(values.username)], ['fullName', validFullName(values.fullName)], ['cpf', validCpf(values.cpf)], ['phone', validPhone(values.phone)]];
    for (const [k, msg] of checks) if (msg) found[k] = msg;
    setErrors(found);
    setBanner(null);
    const first = (['username', 'fullName', 'cpf', 'phone'] as FieldCode[]).find((k) => found[k]);
    if (first) {
      refs[first].current?.focus();
      return;
    }

    inFlight.current = true;
    setBusy(true);
    const out = await api.accept({ token: getToken(), username: values.username.trim().toLowerCase(), fullName: values.fullName.trim(), cpf: onlyDigits(values.cpf), phone: values.phone.trim() || undefined });
    inFlight.current = false;
    if (!mounted.current) return;
    setBusy(false);
    switch (out.kind) {
      case 'created':
        onCreated({ username: out.username, setupToken: out.passwordSetupToken, expiresAt: out.passwordSetupExpiresAt });
        return;
      case 'invalid-invitation':
        onInvalidInvitation();
        return;
      case 'outcome-unknown':
        onUnknown();
        return;
      case 'validation': {
        const f: FieldErrors<FieldCode> = {};
        for (const k of out.fields) f[k] = 'Confira este campo.';
        setErrors(f);
        setBanner({ tone: 'error', title: 'Confira os dados informados.', text: 'Alguns campos não foram aceitos. Corrija e tente novamente; o convite continua válido.' });
        return;
      }
      case 'username-unavailable':
        setErrors({ username: 'Este nome de usuário não está disponível. Escolha outro.' });
        refs.username.current?.focus();
        return;
      case 'registration-conflict':
        setBanner({ tone: 'error', title: 'Não foi possível concluir o cadastro.', text: 'Não conseguimos concluir o cadastro com os dados informados. Revise-os ou procure o administrador.' });
        return;
      case 'rate-limited':
        setWait({ seconds: out.retryAfterSeconds });
        setBanner({ tone: 'warning', title: 'Muitas tentativas.', text: 'Aguarde um pouco antes de tentar novamente.' });
        return;
      case 'unavailable':
        setBanner({ tone: 'error', title: 'Serviço temporariamente indisponível.', text: 'Nada foi gravado e o convite não foi usado. Tente novamente em instantes.' });
        return;
      default:
        setBanner({ tone: 'error', title: 'Não foi possível falar com o servidor.', text: 'Verifique sua conexão e tente novamente. Se persistir, procure o suporte.' });
    }
  }

  return (
    <form onSubmit={submit} noValidate>
      {banner ? <Alert tone={banner.tone} title={banner.title}>{banner.text}</Alert> : null}
      <Field ref={refs.username} label="Nome de usuário" name="username" value={values.username} onChange={set('username')} error={errors.username} hint="Letras minúsculas, números, ponto, hífen ou sublinhado."
        autoComplete="username" autoCapitalize="none" autoCorrect="off" spellCheck={false} maxLength={40} />
      <Field ref={refs.fullName} label="Nome completo" name="fullName" value={values.fullName} onChange={set('fullName')} error={errors.fullName} autoComplete="name" maxLength={120} />
      <Field ref={refs.cpf} label="CPF" name="cpf" value={values.cpf} onChange={set('cpf')} error={errors.cpf} inputMode="numeric" autoComplete="off" maxLength={14} hint="Somente números; os pontos e o traço são opcionais." />
      <Field ref={refs.phone} label="Telefone" optional name="phone" value={values.phone} onChange={set('phone')} error={errors.phone} type="tel" inputMode="tel" autoComplete="tel" maxLength={20} />
      <Button type="submit" busy={busy} disabled={left > 0}>{left > 0 ? `Aguarde ${left}s` : busy ? 'Enviando…' : 'Cadastrar'}</Button>
    </form>
  );
}
