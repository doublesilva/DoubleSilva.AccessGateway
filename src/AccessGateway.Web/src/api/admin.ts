// Cliente da área administrativa. SEMPRE de mesma origem e SEMPRE pelo BFF: a sessão é um cookie HttpOnly que o JavaScript não enxerga e o token da API nunca chega aqui.
// Comandos (POST/PUT) levam o token CSRF da sessão no cabeçalho X-CSRF-Token. Nada é guardado em armazenamento do navegador; nada é registrado no console do navegador.

export type UserStatus = 'Pending' | 'Active' | 'Disabled';

export type AdminUser = { personId: string; fullName: string; username: string; email: string; phone: string | null; status: UserStatus; identityVersion: number };

export type UserPage = { items: AdminUser[]; page: number; pageSize: number; totalCount: number; totalPages: number };

export type ListQuery = { search?: string; status?: UserStatus | ''; sortBy: 'username' | 'fullName' | 'email'; sortDirection: 'asc' | 'desc'; page: number; pageSize: number };

export type ProvisioningState = 'NotProvisioned' | 'Pending' | 'Processing' | 'Synchronized' | 'OutOfSync' | 'Failed' | 'ReconciliationRequired';

export type Provisioning = {
  overallStatus: ProvisioningState;
  identityVersion: number;
  lastOperationType: string | null;
  lastOperationStatus: string | null;
  lastOperationAt: string | null;
  pendingCount: number;
  processingCount: number;
  failedCount: number;
  reconciliationRequiredCount: number;
  lastSucceededIdentityVersion: number | null;
};

export type Session = { name: string | null; username: string | null; email: string | null; csrfToken: string; publicBaseUrl: string | null; isAdmin: boolean };

/** Perfil do próprio usuário (GET /api/me). O CPF vem em 11 dígitos, só em memória; `cpf` é nulo quando ainda não foi cadastrado. */
export type Profile = { cpfRegistered: boolean; cpf: string | null };

export type InvitationStatus = 'Pending' | 'Consumed' | 'Expired' | 'Revoked';

export type Invitation = { invitationId: string; email: string; status: InvitationStatus; createdAt: string; expiresAt: string; consumedAt: string | null; revokedAt: string | null };

export type InvitationPage = { items: Invitation[]; page: number; pageSize: number; totalCount: number; totalPages: number };

export type InvitationQuery = { email?: string; status?: InvitationStatus | ''; page: number; pageSize: number };

/** O token só existe nesta resposta (o servidor guarda apenas o hash). Quem a recebe deve mantê-lo somente em memória. */
export type CreatedInvitation = { invitationId: string; email: string; createdAt: string; expiresAt: string; token: string };

export type RevokeResult = { invitationId: string; changed: boolean; revokedAt: string | null };

export type CreateInput = { username: string; fullName: string; email: string; cpf: string; phone?: string };

export type UpdateInput = { expectedVersion: number; fullName?: string; email?: string; cpf?: string; phone?: string | null };

export type AuditEvent = {
  eventId: string;
  occurredAt: string;
  actorIssuer: string;
  actorSubject: string;
  personId: string | null;
  operation: string;
  result: string;
  correlationId: string;
  errorCode: string | null;
  confirmedChange: boolean;
};

export type AuditPage = { items: AuditEvent[]; page: number; pageSize: number; totalCount: number; totalPages: number };

/** Filtros suportados pela API. `from`/`through` já em ISO 8601 com UTC explícito (Z). Emissor e subject sempre juntos. */
export type AuditQuery = { personId?: string; actorIssuer?: string; actorSubject?: string; operation?: string; result?: string; from?: string; through?: string; page: number; pageSize: number };

export type StatusResult = { user: AdminUser; changed: boolean };

export type AdminError =
  | { kind: 'unauthenticated' }
  | { kind: 'forbidden' }
  | { kind: 'not-found' }
  | { kind: 'csrf' }
  | { kind: 'validation'; fields: string[] }
  | { kind: 'conflict'; fields: string[] } // CPF/e-mail/username já em uso
  | { kind: 'cpf-already-registered' } // o perfil já tem outro CPF: a troca é administrativa
  | { kind: 'cpf-in-use' } // o CPF pertence a outra pessoa (não se informa a quem)
  | { kind: 'version-conflict' }
  | { kind: 'invalid-transition' }
  | { kind: 'self-disable' } // o administrador não desativa a própria conta
  | { kind: 'activation-not-ready'; pendingSteps: string[] }
  | { kind: 'idempotency-key-conflict' }
  | { kind: 'invalid-validity' }
  | { kind: 'invitation-already-pending' }
  | { kind: 'invitation-limit-reached' }
  | { kind: 'invitation-expired' }
  | { kind: 'invitation-consumed' }
  | { kind: 'rate-limited'; retryAfterSeconds: number }
  | { kind: 'outcome-unknown' }
  | { kind: 'unavailable' }
  | { kind: 'network' }
  | { kind: 'failed' };

export type Result<T> = { ok: true; data: T } | { ok: false; error: AdminError };

export interface AdminApi {
  session(signal?: AbortSignal): Promise<Result<Session>>;
  logout(csrf: string): Promise<void>;
  list(q: ListQuery, signal?: AbortSignal): Promise<Result<UserPage>>;
  get(id: string, signal?: AbortSignal): Promise<Result<AdminUser>>;
  provisioning(id: string, signal?: AbortSignal): Promise<Result<Provisioning>>;
  create(input: CreateInput, idempotencyKey: string, csrf: string): Promise<Result<{ user: AdminUser; replayed: boolean }>>;
  update(id: string, input: UpdateInput, csrf: string): Promise<Result<StatusResult>>;
  setStatus(id: string, action: 'activate' | 'disable', expectedVersion: number, csrf: string): Promise<Result<StatusResult>>;
  listAudit(q: AuditQuery, signal?: AbortSignal): Promise<Result<AuditPage>>;
  listInvitations(q: InvitationQuery, signal?: AbortSignal): Promise<Result<InvitationPage>>;
  createInvitation(input: { email: string; validityHours: number }, csrf: string): Promise<Result<CreatedInvitation>>;
  revokeInvitation(id: string, csrf: string): Promise<Result<RevokeResult>>;
  profile(signal?: AbortSignal): Promise<Result<Profile>>;
  registerCpf(cpf: string, csrf: string): Promise<Result<Profile>>;
}

const DEFAULT_RETRY = 60;

type Raw = { res: Response; json: Record<string, unknown> };

function code(json: Record<string, unknown>): string {
  const t = json.type;
  return typeof t === 'string' ? t.replace('urn:accessgateway:problem:', '') : '';
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

function retryAfter(res: Response): number {
  const raw = res.headers.get('Retry-After');
  const n = raw !== null && /^\d{1,6}$/.test(raw.trim()) ? Number(raw.trim()) : NaN;
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_RETRY;
}

function toUser(j: Record<string, unknown>): AdminUser | null {
  if (typeof j.personId !== 'string' || typeof j.username !== 'string' || typeof j.fullName !== 'string' || typeof j.email !== 'string' || typeof j.identityVersion !== 'number') return null;
  const status = j.status;
  if (status !== 'Pending' && status !== 'Active' && status !== 'Disabled') return null;
  return { personId: j.personId, fullName: j.fullName, username: j.username, email: j.email, phone: typeof j.phone === 'string' ? j.phone : null, status, identityVersion: j.identityVersion };
}

function toAuditEvent(j: Record<string, unknown>): AuditEvent | null {
  const s = (k: string) => (typeof j[k] === 'string' ? (j[k] as string) : null);
  const eventId = s('eventId'), occurredAt = s('occurredAt'), actorIssuer = s('actorIssuer'), actorSubject = s('actorSubject'), operation = s('operation'), result = s('result'), correlationId = s('correlationId');
  if (!eventId || !occurredAt || !actorIssuer || !actorSubject || !operation || !result || !correlationId) return null;
  return { eventId, occurredAt, actorIssuer, actorSubject, personId: s('personId'), operation, result, correlationId, errorCode: s('errorCode'), confirmedChange: j.confirmedChange === true };
}

function toInvitation(j: Record<string, unknown>): Invitation | null {
  const s = j.status;
  if (typeof j.invitationId !== 'string' || typeof j.email !== 'string' || typeof j.createdAt !== 'string' || typeof j.expiresAt !== 'string') return null;
  if (s !== 'Pending' && s !== 'Consumed' && s !== 'Expired' && s !== 'Revoked') return null;
  return { invitationId: j.invitationId, email: j.email, status: s, createdAt: j.createdAt, expiresAt: j.expiresAt, consumedAt: typeof j.consumedAt === 'string' ? j.consumedAt : null, revokedAt: typeof j.revokedAt === 'string' ? j.revokedAt : null };
}

function failure(res: Response, json: Record<string, unknown>): AdminError {
  const c = code(json);
  switch (res.status) {
    case 401: return { kind: 'unauthenticated' };
    case 403: return c === 'csrf-failed' ? { kind: 'csrf' } : { kind: 'forbidden' };
    case 404: return { kind: 'not-found' };
    case 429: return { kind: 'rate-limited', retryAfterSeconds: retryAfter(res) };
    case 400: {
      if (c === 'invalid-validity') return { kind: 'invalid-validity' };
      const errors = Array.isArray(json.errors) ? (json.errors as { field?: unknown }[]).map((e) => (typeof e.field === 'string' ? e.field : '')).filter(Boolean) : [];
      return { kind: 'validation', fields: [...new Set(errors)] };
    }
    case 409:
      if (c === 'version-conflict') return { kind: 'version-conflict' };
      if (c === 'invalid-transition') return { kind: 'invalid-transition' };
      if (c === 'self-disable') return { kind: 'self-disable' };
      if (c === 'activation-not-ready') return { kind: 'activation-not-ready', pendingSteps: strings(json.pendingSteps) };
      if (c === 'idempotency-key-conflict') return { kind: 'idempotency-key-conflict' };
      if (c === 'invitation-already-pending') return { kind: 'invitation-already-pending' };
      if (c === 'invitation-limit-reached') return { kind: 'invitation-limit-reached' };
      if (c === 'invitation-expired') return { kind: 'invitation-expired' };
      if (c === 'invitation-consumed') return { kind: 'invitation-consumed' };
      if (c === 'cpf-already-registered') return { kind: 'cpf-already-registered' };
      if (c === 'cpf-in-use') return { kind: 'cpf-in-use' };
      return { kind: 'conflict', fields: strings(json.fields) };
    case 503: return c === 'outcome-unknown' ? { kind: 'outcome-unknown' } : { kind: 'unavailable' };
    default: return { kind: 'failed' };
  }
}

export function createAdminApi(fetchImpl: typeof fetch = (...a) => fetch(...a)): AdminApi {
  async function call(method: string, path: string, opts: { csrf?: string; body?: unknown; headers?: Record<string, string>; signal?: AbortSignal } = {}): Promise<Raw | 'network'> {
    const headers: Record<string, string> = { Accept: 'application/json', ...opts.headers };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (opts.csrf) headers['X-CSRF-Token'] = opts.csrf;
    try {
      const res = await fetchImpl(path, {
        method,
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        credentials: 'same-origin',
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
        signal: opts.signal,
      });
      let json: Record<string, unknown> = {};
      try {
        const parsed: unknown = await res.json();
        if (typeof parsed === 'object' && parsed !== null) json = parsed as Record<string, unknown>;
      } catch {
        json = {};
      }

      return { res, json };
    } catch {
      return 'network';
    }
  }

  const fail = <T>(error: AdminError): Result<T> => ({ ok: false, error });

  return {
    async session(signal) {
      const r = await call('GET', '/bff/user', { signal });
      if (r === 'network') return fail({ kind: 'network' });
      if (r.res.status === 200 && typeof r.json.csrfToken === 'string')
        return { ok: true, data: { name: typeof r.json.name === 'string' ? r.json.name : null, username: typeof r.json.username === 'string' ? r.json.username : null, email: typeof r.json.email === 'string' ? r.json.email : null, csrfToken: r.json.csrfToken, publicBaseUrl: typeof r.json.publicBaseUrl === 'string' ? r.json.publicBaseUrl : null, isAdmin: r.json.isAdmin !== false } };
      return fail(r.res.status === 401 ? { kind: 'unauthenticated' } : { kind: 'failed' });
    },

    async profile(signal) {
      const r = await call('GET', '/api/me', { signal });
      if (r === 'network') return fail({ kind: 'network' });
      if (r.res.status !== 200) return fail(failure(r.res, r.json));
      if (typeof r.json.cpfRegistered !== 'boolean') return fail({ kind: 'failed' });
      return { ok: true, data: { cpfRegistered: r.json.cpfRegistered, cpf: typeof r.json.cpf === 'string' ? r.json.cpf : null } };
    },

    async registerCpf(cpf, csrf) {
      const r = await call('PUT', '/api/me/cpf', { csrf, body: { cpf } }); // o CPF vai SÓ no corpo (nunca na URL)
      if (r === 'network') return fail({ kind: 'network' });
      if (r.res.status !== 200 && r.res.status !== 201) return fail(failure(r.res, r.json));
      return { ok: true, data: { cpfRegistered: true, cpf: null } };
    },

    async logout(csrf) {
      await call('POST', '/bff/logout', { csrf });
    },

    async list(q, signal) {
      const p = new URLSearchParams();
      if (q.search?.trim()) p.set('search', q.search.trim());
      if (q.status) p.set('status', q.status);
      p.set('sortBy', q.sortBy);
      p.set('sortDirection', q.sortDirection);
      p.set('page', String(q.page));
      p.set('pageSize', String(q.pageSize));
      const r = await call('GET', `/api/admin/users?${p.toString()}`, { signal });
      if (r === 'network') return fail({ kind: 'network' });
      if (r.res.status !== 200) return fail(failure(r.res, r.json));
      const items = Array.isArray(r.json.items) ? (r.json.items as Record<string, unknown>[]).map(toUser) : null;
      if (!items || items.some((i) => i === null) || typeof r.json.totalCount !== 'number' || typeof r.json.totalPages !== 'number') return fail({ kind: 'failed' });
      return { ok: true, data: { items: items as AdminUser[], page: Number(r.json.page), pageSize: Number(r.json.pageSize), totalCount: r.json.totalCount, totalPages: r.json.totalPages } };
    },

    async get(id, signal) {
      const r = await call('GET', `/api/admin/users/${encodeURIComponent(id)}`, { signal });
      if (r === 'network') return fail({ kind: 'network' });
      const user = r.res.status === 200 ? toUser(r.json) : null;
      return user ? { ok: true, data: user } : fail(r.res.status === 200 ? { kind: 'failed' } : failure(r.res, r.json));
    },

    async provisioning(id, signal) {
      const r = await call('GET', `/api/admin/users/${encodeURIComponent(id)}/provisioning`, { signal });
      if (r === 'network') return fail({ kind: 'network' });
      if (r.res.status !== 200) return fail(failure(r.res, r.json));
      const j = r.json;
      if (typeof j.overallStatus !== 'string') return fail({ kind: 'failed' });
      const num = (v: unknown) => (typeof v === 'number' ? v : 0);
      return {
        ok: true,
        data: {
          overallStatus: j.overallStatus as ProvisioningState,
          identityVersion: num(j.identityVersion),
          lastOperationType: typeof j.lastOperationType === 'string' ? j.lastOperationType : null,
          lastOperationStatus: typeof j.lastOperationStatus === 'string' ? j.lastOperationStatus : null,
          lastOperationAt: typeof j.lastOperationAt === 'string' ? j.lastOperationAt : null,
          pendingCount: num(j.pendingCount),
          processingCount: num(j.processingCount),
          failedCount: num(j.failedCount),
          reconciliationRequiredCount: num(j.reconciliationRequiredCount),
          lastSucceededIdentityVersion: typeof j.lastSucceededIdentityVersion === 'number' ? j.lastSucceededIdentityVersion : null,
        },
      };
    },

    async create(input, idempotencyKey, csrf) {
      const body: Record<string, string> = { username: input.username, fullName: input.fullName, email: input.email, cpf: input.cpf };
      if (input.phone) body.phone = input.phone;
      const r = await call('POST', '/api/admin/users', { csrf, body, headers: { 'Idempotency-Key': idempotencyKey } });
      if (r === 'network') return fail({ kind: 'network' });
      const user = r.res.status === 201 ? toUser(r.json) : null;
      return user ? { ok: true, data: { user, replayed: r.json.idempotentReplay === true } } : fail(r.res.status === 201 ? { kind: 'failed' } : failure(r.res, r.json));
    },

    async update(id, input, csrf) {
      const body: Record<string, unknown> = { expectedVersion: input.expectedVersion };
      if (input.fullName !== undefined) body.fullName = input.fullName;
      if (input.email !== undefined) body.email = input.email;
      if (input.cpf) body.cpf = input.cpf;
      if (input.phone !== undefined) body.phone = input.phone;
      const r = await call('PUT', `/api/admin/users/${encodeURIComponent(id)}`, { csrf, body });
      if (r === 'network') return fail({ kind: 'network' });
      const user = r.res.status === 200 ? toUser(r.json) : null;
      return user ? { ok: true, data: { user, changed: r.json.changed === true } } : fail(r.res.status === 200 ? { kind: 'failed' } : failure(r.res, r.json));
    },

    async listAudit(q, signal) {
      const p = new URLSearchParams();
      if (q.personId) p.set('personId', q.personId);
      if (q.actorIssuer && q.actorSubject) { p.set('actorIssuer', q.actorIssuer); p.set('actorSubject', q.actorSubject); }
      if (q.operation) p.set('operation', q.operation);
      if (q.result) p.set('result', q.result);
      if (q.from) p.set('from', q.from);
      if (q.through) p.set('through', q.through);
      p.set('page', String(q.page));
      p.set('pageSize', String(q.pageSize));
      const r = await call('GET', `/api/admin/audit-events?${p.toString()}`, { signal });
      if (r === 'network') return fail({ kind: 'network' });
      if (r.res.status !== 200) return fail(failure(r.res, r.json));
      const raw = Array.isArray(r.json.items) ? (r.json.items as Record<string, unknown>[]) : null;
      const items = raw?.map(toAuditEvent);
      if (!items || items.some((i) => i === null) || typeof r.json.totalCount !== 'number' || typeof r.json.totalPages !== 'number') return fail({ kind: 'failed' });
      return { ok: true, data: { items: items as AuditEvent[], page: Number(r.json.page), pageSize: Number(r.json.pageSize), totalCount: r.json.totalCount, totalPages: r.json.totalPages } };
    },

    async listInvitations(q, signal) {
      const p = new URLSearchParams();
      if (q.email?.trim()) p.set('email', q.email.trim());
      if (q.status) p.set('status', q.status);
      p.set('page', String(q.page));
      p.set('pageSize', String(q.pageSize));
      const r = await call('GET', `/api/admin/invitations?${p.toString()}`, { signal });
      if (r === 'network') return fail({ kind: 'network' });
      if (r.res.status !== 200) return fail(failure(r.res, r.json));
      const raw = Array.isArray(r.json.items) ? (r.json.items as Record<string, unknown>[]) : null;
      const items = raw?.map(toInvitation);
      if (!items || items.some((i) => i === null) || typeof r.json.totalCount !== 'number' || typeof r.json.totalPages !== 'number') return fail({ kind: 'failed' });
      return { ok: true, data: { items: items as Invitation[], page: Number(r.json.page), pageSize: Number(r.json.pageSize), totalCount: r.json.totalCount, totalPages: r.json.totalPages } };
    },

    async createInvitation(input, csrf) {
      const r = await call('POST', '/api/admin/invitations', { csrf, body: { email: input.email, validityHours: input.validityHours } });
      if (r === 'network') return fail({ kind: 'network' });
      if (r.res.status !== 201) return fail(failure(r.res, r.json));
      const j = r.json;
      if (typeof j.invitationId !== 'string' || typeof j.token !== 'string' || typeof j.email !== 'string' || typeof j.createdAt !== 'string' || typeof j.expiresAt !== 'string') return fail({ kind: 'failed' });
      return { ok: true, data: { invitationId: j.invitationId, email: j.email, createdAt: j.createdAt, expiresAt: j.expiresAt, token: j.token } };
    },

    async revokeInvitation(id, csrf) {
      const r = await call('POST', `/api/admin/invitations/${encodeURIComponent(id)}/revoke`, { csrf });
      if (r === 'network') return fail({ kind: 'network' });
      if (r.res.status !== 200) return fail(failure(r.res, r.json));
      if (typeof r.json.invitationId !== 'string') return fail({ kind: 'failed' });
      return { ok: true, data: { invitationId: r.json.invitationId, changed: r.json.changed === true, revokedAt: typeof r.json.revokedAt === 'string' ? r.json.revokedAt : null } };
    },

    async setStatus(id, action, expectedVersion, csrf) {
      const r = await call('POST', `/api/admin/users/${encodeURIComponent(id)}/${action}`, { csrf, body: { expectedVersion } });
      if (r === 'network') return fail({ kind: 'network' });
      const user = r.res.status === 200 ? toUser(r.json) : null;
      return user ? { ok: true, data: { user, changed: r.json.changed === true } } : fail(r.res.status === 200 ? { kind: 'failed' } : failure(r.res, r.json));
    },
  };
}
