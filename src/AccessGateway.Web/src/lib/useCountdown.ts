import { useEffect, useState } from 'react';

type Wait = { seconds: number } | null;

/**
 * Contagem regressiva em segundos (para respeitar Retry-After). A identidade do objeto reinicia a contagem. Só libera o botão para uma ação MANUAL; nunca age sozinha.
 *
 * O valor inicial de cada contagem é calculado DURANTE a renderização que recebe o novo `wait` (padrão "estado derivado": React descarta esse render e refaz com o
 * valor certo antes de pintar). Antes, a contagem só começava num efeito, depois do primeiro render do erro: havia um render com `wait` definido e contagem 0, e o botão de
 * nova tentativa aparecia HABILITADO por um instante apesar do Retry-After (visível em máquinas lentas, como os runners do GitHub Actions).
 */
export function useCountdown(wait: Wait): number {
  const [state, setState] = useState<{ wait: Wait; left: number }>({ wait, left: wait?.seconds ?? 0 });
  let current = state;
  if (state.wait !== wait) {
    current = { wait, left: wait?.seconds ?? 0 };
    setState(current);
  }
  useEffect(() => {
    if (!wait || wait.seconds <= 0) return;
    const id = setInterval(() => setState((s) => (s.wait !== wait ? s : s.left <= 1 ? (clearInterval(id), { wait, left: 0 }) : { wait, left: s.left - 1 })), 1000);
    return () => clearInterval(id);
  }, [wait]);
  return current.left;
}
