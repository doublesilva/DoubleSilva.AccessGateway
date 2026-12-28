-- Sinais da fila de provisionamento (T09.5.15). SOMENTE LEITURA; devolve UMA linha. Sem dados pessoais (nem person_id). Executar como agw_monitor:
--   psql -At -v ON_ERROR_STOP=1 -v pending_warn_s=300 -v pending_crit_s=1800 -v rr_crit_s=3600 -v backlog_warn=5 -v stall_s=900 -f provisioning-monitor.sql
-- Limiares (segundos): pending_*: idade da operação Pending JÁ VENCIDA (conta a partir de next_attempt_at, então o backoff não alarma); rr_crit_s: idade da
-- ReconciliationRequired; backlog_warn: operações abertas de uma mesma identidade; stall_s: sem nenhuma transição enquanto há trabalho vencido.
-- severity: CRIT > WARN > OK. reasons: códigos curtos separados por vírgula. Mapeamento Kuma: CRIT = down; WARN/OK = up (a mensagem leva os códigos).
WITH base AS (
  SELECT state, person_id, attempts, created_at, updated_at, next_attempt_at, lease_expires_at
    FROM identity.provisioning_operations
),
m AS (
  SELECT
    count(*) FILTER (WHERE state = 'Pending') AS pending,
    count(*) FILTER (WHERE state = 'Pending' AND next_attempt_at <= now()) AS pending_due,
    COALESCE(max(extract(epoch FROM now() - GREATEST(created_at, next_attempt_at))) FILTER (WHERE state = 'Pending' AND next_attempt_at <= now()), 0)::bigint AS pending_due_oldest_s,
    count(*) FILTER (WHERE state = 'Processing') AS processing,
    count(*) FILTER (WHERE state = 'Processing' AND lease_expires_at < now()) AS processing_expired,
    count(*) FILTER (WHERE state = 'Failed') AS failed,
    count(*) FILTER (WHERE state = 'ReconciliationRequired') AS reconciliation_required,
    COALESCE(max(extract(epoch FROM now() - updated_at)) FILTER (WHERE state = 'ReconciliationRequired'), 0)::bigint AS rr_oldest_s,
    COALESCE(extract(epoch FROM now() - max(updated_at)), 0)::bigint AS last_activity_age_s
  FROM base
),
per AS (
  SELECT COALESCE(max(c), 0) AS max_open_per_person FROM (SELECT count(*) AS c FROM base WHERE state <> 'Succeeded' GROUP BY person_id) x
)
SELECT m.pending, m.pending_due, m.pending_due_oldest_s, m.processing, m.processing_expired, m.failed, m.reconciliation_required, m.rr_oldest_s,
       per.max_open_per_person, m.last_activity_age_s,
       CASE WHEN m.processing_expired > 0 OR m.failed > 0 OR (m.pending_due > 0 AND m.pending_due_oldest_s >= :pending_crit_s) OR (m.reconciliation_required > 0 AND m.rr_oldest_s >= :rr_crit_s)
              OR (m.pending_due > 0 AND m.processing = 0 AND m.last_activity_age_s >= :stall_s) THEN 'CRIT'
            WHEN m.reconciliation_required > 0 OR (m.pending_due > 0 AND m.pending_due_oldest_s >= :pending_warn_s) OR per.max_open_per_person >= :backlog_warn THEN 'WARN'
            ELSE 'OK' END AS severity,
       concat_ws(',',
         CASE WHEN m.processing_expired > 0 THEN 'lease_expired' END,
         CASE WHEN m.failed > 0 THEN 'failed' END,
         CASE WHEN m.reconciliation_required > 0 THEN 'reconciliation_required' END,
         CASE WHEN m.rr_oldest_s >= :rr_crit_s AND m.reconciliation_required > 0 THEN 'reconciliation_old' END,
         CASE WHEN m.pending_due > 0 AND m.pending_due_oldest_s >= :pending_warn_s THEN 'pending_old' END,
         CASE WHEN m.pending_due > 0 AND m.processing = 0 AND m.last_activity_age_s >= :stall_s THEN 'no_progress' END,
         CASE WHEN per.max_open_per_person >= :backlog_warn THEN 'backlog_per_identity' END) AS reasons
FROM m, per;
