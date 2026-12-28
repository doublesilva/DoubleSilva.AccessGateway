// Rascunho em memória do e-mail a reemitir (passa da lista ao formulário sem usar URL, storage nem histórico). Lido uma única vez.
let draft = '';

export function setInviteDraft(email: string): void {
  draft = email;
}

export function takeInviteDraft(): string {
  const v = draft;
  draft = '';
  return v;
}
