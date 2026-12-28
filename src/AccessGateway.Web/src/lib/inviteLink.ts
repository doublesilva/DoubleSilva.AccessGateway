// O token do convite viaja no FRAGMENTO da URL (nunca enviado ao servidor, nem em Referer ou histórico de servidor).
export const INVITE_TOKEN_PATTERN = /^agwi_[A-Za-z0-9_-]{43}$/;

export type TokenCapture = { status: 'missing' } | { status: 'malformed' } | { status: 'ok'; token: string };

/** Lê o token do fragmento (`#t=agwi_…` ou `#agwi_…`). Não toca em storage. */
export function readInviteToken(hash: string): TokenCapture {
  const raw = hash.startsWith('#') ? hash.slice(1) : hash;
  if (raw.length === 0) return { status: 'missing' };
  const candidate = raw.startsWith('t=') ? raw.slice(2) : raw;
  return INVITE_TOKEN_PATTERN.test(candidate) ? { status: 'ok', token: candidate } : { status: 'malformed' };
}

/** Remove o fragmento da URL visível (e do histórico da sessão corrente) sem recarregar a página. */
export function scrubFragment(win: Pick<Window, 'location' | 'history'> = window): void {
  const { pathname, search } = win.location;
  win.history.replaceState(null, '', pathname + search);
}
