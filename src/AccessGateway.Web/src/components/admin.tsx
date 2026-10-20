import { useEffect, useId, useRef } from 'react';
import type { ReactNode, SelectHTMLAttributes } from 'react';
import { Button } from './ui';

/** Componentes de apresentação da área administrativa (sem regra de negócio). */

export function Badge({ tone, children, label }: { tone: 'neutral' | 'success' | 'warning' | 'danger' | 'info'; children: ReactNode; label?: string }) {
  return <span className={`agw-badge agw-badge-${tone}`} aria-label={label}>{children}</span>;
}

export function SelectField({ label, children, ...rest }: { label: string; children: ReactNode } & Omit<SelectHTMLAttributes<HTMLSelectElement>, 'id'>) {
  const id = useId();
  return (
    <div className="agw-field agw-field-inline">
      <label htmlFor={id} className="agw-label">{label}</label>
      <select {...rest} id={id} className="agw-input agw-select">{children}</select>
    </div>
  );
}

/** Diálogo informativo (somente leitura): role=dialog, foco preso, Esc fecha, foco volta ao disparador. */
export function DetailDialog({ title, children, onClose }: { title: string; children: ReactNode; onClose: () => void }) {
  const titleId = useId();
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    return () => previous?.focus();
  }, []);

  return (
    <div className="agw-overlay">
      <div className="agw-dialog" role="dialog" aria-modal="true" aria-labelledby={titleId} onKeyDown={(e) => { if (e.key === 'Escape') { e.stopPropagation(); onClose(); } else if (e.key === 'Tab') { e.preventDefault(); closeRef.current?.focus(); } }}>
        <h2 id={titleId} className="agw-dialog-title">{title}</h2>
        <div className="agw-dialog-body">{children}</div>
        <div className="agw-dialog-actions"><button ref={closeRef} type="button" className="agw-btn agw-btn-primary" onClick={onClose}>Fechar</button></div>
      </div>
    </div>
  );
}

/** Diálogo de confirmação acessível (role=dialog, foco preso no diálogo, Esc cancela, foco volta ao disparador). */
export function ConfirmDialog({ title, children, confirmLabel, busy, onConfirm, onCancel }: { title: string; children: ReactNode; confirmLabel: string; busy?: boolean; onConfirm: () => void; onCancel: () => void }) {
  const titleId = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    cancelRef.current?.focus();
    return () => previous?.focus();
  }, []);

  function onKeyDown(e: React.KeyboardEvent) {
    if (e.key === 'Escape' && !busy) { e.stopPropagation(); onCancel(); return; }
    if (e.key !== 'Tab') return;
    const focusable = [...(boxRef.current?.querySelectorAll<HTMLElement>('button:not(:disabled)') ?? [])];
    if (focusable.length === 0) return;
    const first = focusable[0]!;
    const last = focusable[focusable.length - 1]!;
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }

  return (
    <div className="agw-overlay">
      <div ref={boxRef} className="agw-dialog" role="dialog" aria-modal="true" aria-labelledby={titleId} onKeyDown={onKeyDown}>
        <h2 id={titleId} className="agw-dialog-title">{title}</h2>
        <div className="agw-dialog-body">{children}</div>
        <div className="agw-dialog-actions">
          <button ref={cancelRef} type="button" className="agw-btn agw-btn-secondary" onClick={onCancel} disabled={busy}>Cancelar</button>
          <Button type="button" busy={busy} onClick={onConfirm}>{confirmLabel}</Button>
        </div>
      </div>
    </div>
  );
}
