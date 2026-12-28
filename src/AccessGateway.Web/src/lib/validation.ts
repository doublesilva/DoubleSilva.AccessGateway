// Validações de interface (conveniência). O backend continua sendo a autoridade: qualquer regra aqui pode ser mais branda, nunca mais rígida que a dele.

export const USERNAME_PATTERN = /^[a-z][a-z0-9._-]{1,31}$/;

export type FieldErrors<K extends string> = Partial<Record<K, string>>;

export function validUsername(value: string): string | null {
  const v = value.trim().toLowerCase();
  if (v.length === 0) return 'Informe um nome de usuário.';
  if (!USERNAME_PATTERN.test(v)) return 'Use de 2 a 32 caracteres: letras minúsculas, números, ponto, hífen ou sublinhado, começando por letra.';
  return null;
}

export function validFullName(value: string): string | null {
  const v = value.trim();
  if (v.length === 0) return 'Informe o nome completo.';
  if (v.length > 100) return 'O nome pode ter no máximo 100 caracteres.';
  return null;
}

export function onlyDigits(value: string): string {
  return value.replace(/\D/g, '');
}

function cpfDigit(digits: number[], weightStart: number): number {
  const sum = digits.reduce((acc, d, i) => acc + d * (weightStart - i), 0);
  const rest = (sum * 10) % 11;
  return rest === 10 ? 0 : rest;
}

export function validCpf(value: string): string | null {
  const d = onlyDigits(value);
  if (d.length === 0) return 'Informe o CPF.';
  const digits = [...d].map(Number);
  if (d.length !== 11 || /^(\d)\1{10}$/.test(d)) return 'CPF inválido.';
  if (cpfDigit(digits.slice(0, 9), 10) !== digits[9] || cpfDigit(digits.slice(0, 10), 11) !== digits[10]) return 'CPF inválido.';
  return null;
}

export function validPhone(value: string): string | null {
  const v = value.trim();
  if (v.length === 0) return null; // opcional
  const d = onlyDigits(v);
  if (d.length < 10 || d.length > 13 || !/^[\d\s()+-]+$/.test(v)) return 'Telefone inválido. Informe o DDD e o número.';
  return null;
}

export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 128;

export function validPassword(value: string, min = PASSWORD_MIN, max = PASSWORD_MAX): string | null {
  if (value.length === 0) return 'Informe a nova senha.';
  if (value.length < min) return `A senha deve ter pelo menos ${min} caracteres.`;
  if (value.length > max) return `A senha deve ter no máximo ${max} caracteres.`;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f-\u009f]/.test(value)) return 'A senha não pode conter caracteres de controle.';
  if (value !== value.trim()) return 'A senha não pode começar nem terminar com espaço.';
  return null;
}

export function validConfirmation(password: string, confirmation: string): string | null {
  if (confirmation.length === 0) return 'Repita a senha.';
  return password === confirmation ? null : 'As senhas não são iguais.';
}
