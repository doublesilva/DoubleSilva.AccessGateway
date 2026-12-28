-- Papéis de MENOR PRIVILÉGIO do módulo de identidades no PostgreSQL EXCLUSIVO do AccessGateway (T09.5.15). PREPARADO — não aplicado em produção.
-- Executar como DONO do banco (o papel das migrations), DEPOIS das migrations, com:  psql -v ON_ERROR_STOP=1 -f identity-roles.sql <banco>
-- Idempotente. Cria os papéis SEM login e SEM senha: o operador habilita cada um depois, com a senha vinda de arquivo de secret
--   ALTER ROLE agw_api LOGIN PASSWORD '...';   (por \password ou por arquivo; nunca em linha de comando nem em log)
-- Papéis (nenhum é superusuário, nem cria banco/papel, nem herda):
--   agw_api      API administrativa: cria/edita identidades e REGISTRA intenções (INSERT em provisioning_operations). Não altera nem apaga operações.
--   agw_worker   executor/reconciliador: LÊ identidades só pela visão sem CPF; adquire/conclui operações (UPDATE só das colunas de estado). Nunca lê CPF.
--   agw_monitor  monitoramento: somente leitura dos metadados da fila (sem lease_token, sem identidades).
-- Ninguém recebe DELETE/TRUNCATE (os gatilhos já os proíbem). PUBLIC não tem acesso ao banco nem ao esquema.

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_api')     THEN CREATE ROLE agw_api     NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_worker')  THEN CREATE ROLE agw_worker  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_monitor') THEN CREATE ROLE agw_monitor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT; END IF;
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO agw_api, agw_worker, agw_monitor', current_database());
END $$;

REVOKE ALL ON SCHEMA identity FROM PUBLIC;
GRANT USAGE ON SCHEMA identity TO agw_api, agw_worker, agw_monitor;

-- A visão identity.identities_for_directory (sem nenhuma coluna de CPF) é criada pela MIGRATION ProvisioningIdentityView (T09.5.16); este script só concede acesso a ela.
-- Endurecimento: nada é concedido a PUBLIC (tabelas, visão, sequências e funções do esquema, inclusive os objetos futuros do dono); os papéis não criam objetos no esquema.

-- API
GRANT SELECT, INSERT, UPDATE ON identity.identities TO agw_api;
GRANT SELECT, INSERT ON identity.username_reservations TO agw_api;
GRANT SELECT, INSERT ON identity.provisioning_operations TO agw_api;
GRANT USAGE ON SEQUENCE identity.provisioning_operations_sequence_seq TO agw_api;

-- WORKER
GRANT SELECT ON identity.identities_for_directory TO agw_worker;
GRANT SELECT ON identity.provisioning_operations TO agw_worker; -- inclui lease_token (usado no WHERE da conclusão)
GRANT UPDATE (state, attempts, next_attempt_at, lease_token, lease_expires_at, last_error_code) ON identity.provisioning_operations TO agw_worker;

-- MONITOR
GRANT SELECT (operation_id, person_id, kind, state, sequence, attempts, created_at, updated_at, next_attempt_at, lease_expires_at, last_error_code, version, identity_version)
  ON identity.provisioning_operations TO agw_monitor;

-- ENDURECIMENTO (T09.5.16): sem EXECUTE para PUBLIC nas funções do esquema (os gatilhos continuam disparando: o privilégio só é checado na criação do gatilho);
-- objetos futuros do dono não nascem acessíveis a PUBLIC.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA identity FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA identity FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA identity FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA identity REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA identity REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA identity REVOKE ALL ON FUNCTIONS FROM PUBLIC;

-- ===== T09.6.2 — leitura administrativa segregada =====
--   agw_api_ro   consulta administrativa (API GET): SELECT SOMENTE na visão identity.identities_for_admin_read (migration AdminReadView). Sem CPF, sem tabela
--                identities, sem outbox, sem escrita, sem DDL, sem herdar de agw_api/agw_worker. Mesmas regras de criação: NOLOGIN, senha definida pelo operador.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_api_ro') THEN CREATE ROLE agw_api_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT; END IF;
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO agw_api_ro', current_database());
END $$;
GRANT USAGE ON SCHEMA identity TO agw_api_ro;
GRANT SELECT ON identity.identities_for_admin_read TO agw_api_ro;

-- ===== T09.6.7 — estado de provisionamento para a consulta administrativa =====
-- agw_api_ro lê SOMENTE a visão identity.provisioning_status_for_admin_read (migration AdminProvisioningStatusView): person_id, sequence, kind, state,
-- identity_version, attempts, created_at, updated_at. Sem operation_id, lease_token, lease_expires_at, next_attempt_at, last_error_code ou version; a tabela
-- provisioning_operations continua sem nenhum privilégio para este papel.
GRANT SELECT ON identity.provisioning_status_for_admin_read TO agw_api_ro;

-- ===== T09.6.8 — auditoria das operações administrativas =====
-- agw_api (API de comandos): SOMENTE INSERT em identity.admin_audit_events. Sem SELECT, UPDATE, DELETE ou TRUNCATE (e o gatilho da tabela também os recusa).
-- agw_api_ro, agw_worker e agw_monitor: NENHUM privilégio na tabela. Quem administra o esquema (dono/migrations) é outro papel; um dono ou superusuário do banco
-- ainda pode alterar ou apagar eventos (a tabela não é "imutável" contra eles).
GRANT INSERT ON identity.admin_audit_events TO agw_api;

-- ===== T09.6.9 — consulta do histórico de auditoria =====
-- agw_api_ro lê SOMENTE a visão identity.admin_audit_events_for_read (migration AdminAuditEventsReadView; mesmas 10 colunas autorizadas, sem dados pessoais).
-- A visão pertence ao dono da tabela e executa com os privilégios dele: o papel NÃO recebe SELECT na tabela identity.admin_audit_events.
-- agw_api continua só com INSERT na tabela; agw_worker, agw_monitor e PUBLIC continuam sem acesso a tabela e visão.
GRANT SELECT ON identity.admin_audit_events_for_read TO agw_api_ro;

-- ===== T09.6.11 — idempotência do cadastro administrativo =====
-- agw_api: INSERT e SELECT em identity.admin_idempotency_keys (reivindicar a chave na transação da criação e consultar o resultado confirmado). Sem UPDATE, DELETE
-- ou TRUNCATE (e os gatilhos da tabela também os recusam). agw_api_ro, agw_worker, agw_monitor e PUBLIC: nenhum privilégio. A tabela só guarda valores não
-- reversíveis (HMACs); nenhum dado pessoal.
GRANT INSERT, SELECT ON identity.admin_idempotency_keys TO agw_api;

-- ===== T09.7.1 — convites administrativos =====
-- agw_api: INSERT na tabela de convites (inclui o HASH do token, só na gravação) e SELECT apenas das colunas NÃO sensíveis (sem token_hash): confere e-mail duplicado, convite
-- ativo e limite diário na transação da criação. Sem UPDATE/DELETE/TRUNCATE (gatilho também recusa). agw_api_ro: SELECT SOMENTE na visão invitations_for_admin_read (sem
-- token_hash), nunca na tabela. agw_worker, agw_monitor e PUBLIC: nenhum privilégio. (A aceitação do convite exigirá, em tarefa futura, um papel próprio com UPDATE de consumed_at.)
GRANT INSERT ON identity.invitations TO agw_api;
-- T09.7.5: a revogação altera SOMENTE revoked_at (o gatilho ainda recusa qualquer outra mudança, desfazer a revogação ou revogar o consumido); sem DELETE/TRUNCATE
GRANT UPDATE (revoked_at) ON identity.invitations TO agw_api;
GRANT SELECT (invitation_id, email, inviter_issuer, inviter_subject, created_at, expires_at, consumed_at, revoked_at, consumed_person_id) ON identity.invitations TO agw_api;
-- T09.7.4: a ativação confere, na mesma transação, se a identidade veio de convite e em que etapa está (somente person_id e state; nunca token_hash)
GRANT SELECT (person_id, state) ON identity.password_setups TO agw_api;
GRANT SELECT ON identity.invitations_for_admin_read TO agw_api_ro;

-- ===== T09.7.2 — aceitação pública de convites =====
-- agw_invite: usado SOMENTE pelo caminho público de aceitação. Pode: ler o convite pelo hash (único papel com SELECT de token_hash), consumi-lo (UPDATE só de consumed_at e
-- consumed_person_id) e criar a identidade (mesmos INSERT/SELECT necessários ao cadastro: identidades, reserva de username, outbox, auditoria). Não pode: ler/alterar identidades
-- existentes além do bloqueio de linha do cadastro (UPDATE só de updated_at), alterar/apagar convites ou auditoria, ler idempotência, ler visões de consulta, nem DDL.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_invite') THEN CREATE ROLE agw_invite NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT; END IF;
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO agw_invite', current_database());
END $$;
GRANT USAGE ON SCHEMA identity TO agw_invite;
GRANT INSERT, SELECT ON identity.identities TO agw_invite;
GRANT UPDATE (updated_at) ON identity.identities TO agw_invite; -- somente o bloqueio de linha (FOR NO KEY UPDATE) que a outbox usa ao registrar a operação
GRANT INSERT, SELECT ON identity.username_reservations TO agw_invite;
GRANT INSERT, SELECT ON identity.provisioning_operations TO agw_invite;
GRANT USAGE ON SEQUENCE identity.provisioning_operations_sequence_seq TO agw_invite;
GRANT INSERT ON identity.admin_audit_events TO agw_invite;
GRANT SELECT (invitation_id, email, token_hash, created_at, expires_at, consumed_at, revoked_at, consumed_person_id) ON identity.invitations TO agw_invite;
GRANT UPDATE (consumed_at, consumed_person_id) ON identity.invitations TO agw_invite;
-- T09.7.3: autorização de senha inicial. INSERT na aceitação (só hash/validade); UPDATE só das colunas de estado; sem DELETE/TRUNCATE (e o gatilho os recusa). Nenhuma coluna guarda senha.
GRANT SELECT (setup_id, person_id, token_hash, created_at, expires_at, state, claimed_at, configured_at, reconciliation_at, attempts, last_code) ON identity.password_setups TO agw_invite;
GRANT INSERT (setup_id, person_id, token_hash, expires_at) ON identity.password_setups TO agw_invite;
GRANT UPDATE (state, claimed_at, configured_at, reconciliation_at, attempts, last_code) ON identity.password_setups TO agw_invite;
-- T09.9.1: catálogo de aplicações e vínculos de acesso. agw_api escreve (catálogo: INSERT e UPDATE só de nome/descrição/habilitada/versão, SEM DELETE; vínculos: INSERT, UPDATE só do nível e
-- DELETE para revogar — o histórico fica na auditoria). Chave, ids e criação são imutáveis (gatilhos). agw_api_ro só lê. Nenhum outro papel (worker, monitor, aceitação, PUBLIC) tem acesso.
GRANT SELECT, INSERT ON identity.applications TO agw_api;
GRANT UPDATE (name, description, is_enabled, updated_at, version) ON identity.applications TO agw_api;
GRANT SELECT, INSERT, DELETE ON identity.application_accesses TO agw_api;
GRANT UPDATE (access_level, updated_at, version) ON identity.application_accesses TO agw_api;
GRANT SELECT ON identity.applications TO agw_api_ro;
GRANT SELECT ON identity.application_accesses TO agw_api_ro;

-- ===== T09.9.2 — consulta de autorização efetiva =====
-- agw_authz: usado SOMENTE pelo endpoint GET /api/authorization/me/applications/{key}. Lê UMA visão (identity.authorization_decision_source: emissor, subject, status, aplicação, nível — sem nome,
-- e-mail, CPF ou telefone). Sem acesso às tabelas, à auditoria, à idempotência, a convites nem a qualquer escrita.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_authz') THEN CREATE ROLE agw_authz NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT; END IF;
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO agw_authz', current_database());
END $$;
GRANT USAGE ON SCHEMA identity TO agw_authz;
GRANT SELECT ON identity.authorization_decision_source TO agw_authz;
-- vínculos OIDC ↔ PersonId (administração): agw_api cria e remove (sem UPDATE: o par emissor+subject e a pessoa são imutáveis); agw_api_ro lista.
GRANT SELECT, INSERT, DELETE ON identity.oidc_identity_links TO agw_api;
GRANT SELECT ON identity.oidc_identity_links TO agw_api_ro;

-- ===== T09.10.8 — perfil do usuário autenticado (CPF) =====
-- agw_api: SELECT e INSERT em identity.user_profiles (perfil por emissor+subject; só CPF protegido). Sem UPDATE, DELETE ou TRUNCATE (e o gatilho recusa UPDATE/TRUNCATE): o CPF registrado não
-- é alterado pela aplicação. agw_api_ro, agw_authz, agw_worker, agw_monitor, agw_invite e PUBLIC: nenhum privilégio na tabela.
GRANT SELECT, INSERT ON identity.user_profiles TO agw_api;
