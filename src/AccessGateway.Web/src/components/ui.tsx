import { forwardRef, useId } from 'react';
import type { InputHTMLAttributes, ReactNode } from 'react';

/** Componentes de apresentação reutilizáveis (sem regra de negócio): servirão também ao futuro portal administrativo. */

export function Card({ title, subtitle, children }: { title: string; subtitle?: string; children: ReactNode }) {
  return (
    <main className="agw-page">
      <section className="agw-card" aria-labelledby="agw-title">
        <header className="agw-brand">
          <span className="agw-mark" aria-hidden="true">AG</span>
          <span className="agw-brand-name">Access Gateway</span>
        </header>
        <h1 id="agw-title" tabIndex={-1} className="agw-title">{title}</h1>
        {subtitle ? <p className="agw-subtitle">{subtitle}</p> : null}
        {children}
      </section>
    </main>
  );
}

type Tone = 'info' | 'success' | 'warning' | 'error';

export function Alert({ tone, title, children }: { tone: Tone; title?: string; children?: ReactNode }) {
  // erros e avisos são anunciados na hora; informação e sucesso, com educação
  return (
    <div className={`agw-alert agw-alert-${tone}`} role={tone === 'error' || tone === 'warning' ? 'alert' : 'status'}>
      {title ? <strong className="agw-alert-title">{title}</strong> : null}
      {children ? <div>{children}</div> : null}
    </div>
  );
}

export function Button({ busy, children, variant = 'primary', ...rest }: { busy?: boolean; variant?: 'primary' | 'secondary' } & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button {...rest} className={`agw-btn agw-btn-${variant}`} aria-busy={busy || undefined} disabled={rest.disabled || busy}>
      {busy ? <span className="agw-spinner" aria-hidden="true" /> : null}
      <span>{children}</span>
    </button>
  );
}

type FieldProps = { label: string; error?: string | null; hint?: string; optional?: boolean; trailing?: ReactNode } & Omit<InputHTMLAttributes<HTMLInputElement>, 'id'>;

export const Field = forwardRef<HTMLInputElement, FieldProps>(function Field({ label, error, hint, optional, trailing, ...input }, ref) {
  const id = useId();
  const describedBy = [error ? `${id}-err` : null, hint ? `${id}-hint` : null].filter(Boolean).join(' ') || undefined;
  return (
    <div className={`agw-field${error ? ' agw-field-invalid' : ''}`}>
      <label htmlFor={id} className="agw-label">
        {label}
        {optional ? <span className="agw-optional"> (opcional)</span> : null}
      </label>
      <div className="agw-input-row">
        <input {...input} ref={ref} id={id} className="agw-input" aria-invalid={error ? true : undefined} aria-describedby={describedBy} />
        {trailing}
      </div>
      {hint ? <p id={`${id}-hint`} className="agw-hint">{hint}</p> : null}
      {error ? <p id={`${id}-err`} className="agw-error">{error}</p> : null}
    </div>
  );
});
