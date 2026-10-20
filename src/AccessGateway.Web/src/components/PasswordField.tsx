import { forwardRef, useState } from 'react';
import type { InputHTMLAttributes } from 'react';
import { Field } from './ui';

type Props = { label: string; error?: string | null; hint?: string } & Omit<InputHTMLAttributes<HTMLInputElement>, 'id' | 'type'>;

/** Campo de senha com opção de mostrar/ocultar. Oculta por padrão; o estado de visibilidade não sai do componente. */
export const PasswordField = forwardRef<HTMLInputElement, Props>(function PasswordField(props, ref) {
  const [visible, setVisible] = useState(false);
  return (
    <Field
      {...props}
      ref={ref}
      type={visible ? 'text' : 'password'}
      autoComplete="new-password"
      autoCapitalize="none"
      autoCorrect="off"
      spellCheck={false}
      trailing={
        <button type="button" className="agw-toggle" aria-pressed={visible} onClick={() => setVisible((v) => !v)}>
          {visible ? 'Ocultar' : 'Mostrar'}
          <span className="agw-sr"> {props.label.toLowerCase()}</span>
        </button>
      }
    />
  );
});
