import { useEffect, useState } from 'react';

/** Contagem regressiva em segundos (para respeitar Retry-After). A identidade do objeto reinicia a contagem. Só libera o botão para uma ação MANUAL; nunca age sozinha. */
export function useCountdown(wait: { seconds: number } | null): number {
  const [left, setLeft] = useState(wait?.seconds ?? 0);
  useEffect(() => {
    setLeft(wait?.seconds ?? 0);
    if (!wait || wait.seconds <= 0) return;
    const id = setInterval(() => setLeft((s) => (s <= 1 ? (clearInterval(id), 0) : s - 1)), 1000);
    return () => clearInterval(id);
  }, [wait]);
  return left;
}
