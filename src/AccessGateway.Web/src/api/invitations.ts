// Cliente das duas rotas públicas. Mesma origem (/api), sem cookies, sem cache, token e senha SOMENTE no corpo (nunca em URL). Nada é registrado no console do navegador.

export type AcceptInput = { token: string; username: string; fullName: string; cpf: string; phone?: string };

export type FieldCode = 'username' | 'fullName' | 'cpf' | 'phone';

export type AcceptOutcome =
  | { kind: 'created'; username: string; passwordSetupToken: string; passwordSetupExpiresAt: string | null }
  | { kind: 'invalid-invitation' }
  | { kind: 'validation'; fields: FieldCode[] }
  | { kind: 'username-unavailable' }
  | { kind: 'registration-conflict' }
  | { kind: 'rate-limited'; retryAfterSeconds: number }
  | { kind: 'unavailable' } // 503 com nada gravado: pode tentar de novo
  | { kind: 'outcome-unknown' } // não se sabe se o convite foi consumido
  | { kind: 'network' }
  | { kind: 'failed' };

export type SetPasswordOutcome =
  | { kind: 'configured' }
  | { kind: 'provisioning-pending'; retryAfterSeconds: number }
  | { kind: 'invalid-setup' } // credencial inválida, expirada, já usada ou em reconciliação (resposta uniforme do backend)
  | { kind: 'invalid-password'; minLength: number | null; maxLength: number | null }
  | { kind: 'password-rejected' }
  | { kind: 'rate-limited'; retryAfterSeconds: number }
  | { kind: 'directory-unavailable' }
  | { kind: 'unavailable' }
  | { kind: 'outcome-unknown' }
  | { kind: 'network' }
  | { kind: 'failed' };

export interface InvitationsApi {
  accept(input: AcceptInput, signal?: AbortSignal): Promise<AcceptOutcome>;
  setPassword(input: { token: string; password: string }, signal?: AbortSignal): Promise<SetPasswordOutcome>;
}

const DEFAULT_RETRY = 60;

function problemCode(body: unknown): string {
  const type = typeof body === 'object' && body !== null ? (body as { type?: unknown }).type : undefined;
  return typeof type === 'string' ? type.replace('urn:accessgateway:problem:', '') : '';
}

function retryAfter(res: Response, fallback = DEFAULT_RETRY): number {
  const raw = res.headers.get('Retry-After');
  const n = raw !== null && /^\d{1,6}$/.test(raw.trim()) ? Number(raw.trim()) : NaN;
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

async function post(fetchImpl: typeof fetch, path: string, body: unknown, signal?: AbortSignal): Promise<{ res: Response; json: unknown } | 'network'> {
  try {
    const res = await fetchImpl(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(body),
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      signal,
    });
    let json: unknown = null;
    try {
      json = await res.json();
    } catch {
      json = null;
    }

    return { res, json };
  } catch {
    return 'network';
  }
}

const FIELD_NAMES: Record<string, FieldCode> = { Username: 'username', FullName: 'fullName', Cpf: 'cpf', Phone: 'phone' };

export function createInvitationsApi(fetchImpl: typeof fetch = (...a) => fetch(...a)): InvitationsApi {
  return {
    async accept(input, signal) {
      const r = await post(fetchImpl, '/api/invitations/accept', { token: input.token, username: input.username, fullName: input.fullName, cpf: input.cpf, ...(input.phone ? { phone: input.phone } : {}) }, signal);
      if (r === 'network') return { kind: 'network' };
      const { res, json } = r;
      const code = problemCode(json);
      if (res.status === 201 && typeof json === 'object' && json !== null) {
        const j = json as { username?: unknown; passwordSetupToken?: unknown; passwordSetupExpiresAt?: unknown };
        if (typeof j.passwordSetupToken === 'string' && typeof j.username === 'string')
          return { kind: 'created', username: j.username, passwordSetupToken: j.passwordSetupToken, passwordSetupExpiresAt: typeof j.passwordSetupExpiresAt === 'string' ? j.passwordSetupExpiresAt : null };
        return { kind: 'failed' };
      }

      if (res.status === 429) return { kind: 'rate-limited', retryAfterSeconds: retryAfter(res) };
      if (res.status === 400 && code === 'invalid-invitation') return { kind: 'invalid-invitation' };
      if (res.status === 400 && code === 'validation') {
        const errors = (json as { errors?: { field?: string }[] }).errors ?? [];
        const fields = [...new Set(errors.map((e) => FIELD_NAMES[e.field ?? '']).filter((f): f is FieldCode => f !== undefined))];
        return { kind: 'validation', fields };
      }

      if (res.status === 409 && code === 'username-unavailable') return { kind: 'username-unavailable' };
      if (res.status === 409) return { kind: 'registration-conflict' };
      if (res.status === 503 && code === 'outcome-unknown') return { kind: 'outcome-unknown' };
      if (res.status === 503) return { kind: 'unavailable' };
      return { kind: 'failed' };
    },

    async setPassword(input, signal) {
      const r = await post(fetchImpl, '/api/invitations/set-password', { token: input.token, password: input.password }, signal);
      if (r === 'network') return { kind: 'network' };
      const { res, json } = r;
      const code = problemCode(json);
      if (res.status === 200) return { kind: 'configured' };
      if (res.status === 429) return { kind: 'rate-limited', retryAfterSeconds: retryAfter(res) };
      if (res.status === 409 && code === 'provisioning-pending') return { kind: 'provisioning-pending', retryAfterSeconds: retryAfter(res) };
      if (res.status === 400 && code === 'invalid-password-setup') return { kind: 'invalid-setup' };
      if (res.status === 400 && code === 'invalid-password') {
        const j = json as { minLength?: unknown; maxLength?: unknown };
        return { kind: 'invalid-password', minLength: typeof j.minLength === 'number' ? j.minLength : null, maxLength: typeof j.maxLength === 'number' ? j.maxLength : null };
      }

      if (res.status === 400 && code === 'password-rejected') return { kind: 'password-rejected' };
      if (res.status === 503 && code === 'outcome-unknown') return { kind: 'outcome-unknown' };
      if (res.status === 503 && code === 'directory-unavailable') return { kind: 'directory-unavailable' };
      if (res.status === 503) return { kind: 'unavailable' };
      return { kind: 'failed' };
    },
  };
}
