import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { InvitationsApi } from '../api/invitations';
import { Alert, Button } from '../components/ui';
import { PasswordField } from '../components/PasswordField';
import { PASSWORD_MAX, PASSWORD_MIN, validConfirmation, validPassword } from '../lib/validation';
import { useCountdown } from '../lib/useCountdown';

type Props = {
  api: InvitationsApi;
  /** A credencial agwp_ vive só em memória (ref do pai); é lida no envio. */
  getSetupToken: () => string;
  onConfigured: () => void;
  onInvalidSetup: () => void;
  onUnknown: () => void;
};

type Banner = { tone: 'error' | 'warning' | 'info'; title: string; text: string } | null;

export function PasswordForm({ api, getSetupToken, onConfigured, onInvalidSetup, onUnknown }: Props) {
  const [password, setPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [errors, setErrors] = useState<{ password?: string; confirmation?: string }>({});
  const [banner, setBanner] = useState<Banner>(null);
  const [busy, setBusy] = useState(false);
  const [wait, setWait] = useState<{ seconds: number } | null>(null);
  const [limits, setLimits] = useState({ min: PASSWORD_MIN, max: PASSWORD_MAX });
  const left = useCountdown(wait);
  const inFlight = useRef(false);
  const pwRef = useRef<HTMLInputElement>(null);
  const confRef = useRef<HTMLInputElement>(null);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (inFlight.current || left > 0) return;
    const found = { password: validPassword(password, limits.min, limits.max) ?? undefined, confirmation: validConfirmation(password, confirmation) ?? undefined };
    setErrors(found);
    setBanner(null);
    if (found.password) { pwRef.current?.focus(); return; }
    if (found.confirmation) { confRef.current?.focus(); return; }

    inFlight.current = true;
    setBusy(true);
    const out = await api.setPassword({ token: getSetupToken(), password });
    inFlight.current = false;
    if (!mounted.current) return;
    setBusy(false);
    switch (out.kind) {
      case 'configured':
        setPassword('');
        setConfirmation('');
        onConfigured();
        return;
      case 'invalid-setup':
        onInvalidSetup();
        return;
      case 'outcome-unknown':
        setPassword('');
        setConfirmation('');
        onUnknown();
        return;
      case 'provisioning-pending':
        setWait({ seconds: out.retryAfterSeconds });
        setBanner({ tone: 'info', title: 'Sua conta está sendo preparada.', text: 'Ainda não foi possível definir a senha. Mantenha esta página aberta e tente novamente em alguns minutos, usando o botão. Sua senha não foi alterada.' });
        return;
      case 'invalid-password': {
        const min = out.minLength ?? limits.min;
        const max = out.maxLength ?? limits.max;
        setLimits({ min, max });
        setErrors({ password: `A senha não atende à política (de ${min} a ${max} caracteres, sem espaços nas pontas).` });
        pwRef.current?.focus();
        return;
      }
      case 'password-rejected':
        setErrors({ password: 'Esta senha não foi aceita. Escolha outra.' });
        pwRef.current?.focus();
        return;
      case 'rate-limited':
        setWait({ seconds: out.retryAfterSeconds });
        setBanner({ tone: 'warning', title: 'Muitas tentativas.', text: 'Aguarde um pouco antes de tentar novamente.' });
        return;
      case 'directory-unavailable':
      case 'unavailable':
        setBanner({ tone: 'error', title: 'Serviço temporariamente indisponível.', text: 'A senha não foi definida. Tente novamente mais tarde, nesta mesma página.' });
        return;
      default:
        setBanner({ tone: 'error', title: 'Não foi possível falar com o servidor.', text: 'Verifique sua conexão e tente novamente. Se persistir, procure o suporte.' });
    }
  }

  return (
    <form onSubmit={submit} noValidate>
      {banner ? <Alert tone={banner.tone} title={banner.title}>{banner.text}</Alert> : null}
      <PasswordField ref={pwRef} label="Nova senha" name="new-password" value={password} onChange={(e) => setPassword(e.target.value)} error={errors.password}
        hint={`De ${limits.min} a ${limits.max} caracteres, sem espaço no começo ou no fim.`} maxLength={256} />
      <PasswordField ref={confRef} label="Confirme a nova senha" name="confirm-password" value={confirmation} onChange={(e) => setConfirmation(e.target.value)} error={errors.confirmation} maxLength={256} />
      <Button type="submit" busy={busy} disabled={left > 0}>{left > 0 ? `Tente novamente em ${left}s` : busy ? 'Enviando…' : wait ? 'Tentar novamente' : 'Definir senha'}</Button>
    </form>
  );
}
