using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class Invitations : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.CreateTable(
                name: "invitations",
                schema: "identity",
                columns: table => new
                {
                    invitation_id = table.Column<Guid>(type: "uuid", nullable: false),
                    email = table.Column<string>(type: "character varying(254)", maxLength: 254, nullable: false),
                    token_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    inviter_issuer = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    inviter_subject = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    consumed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    revoked_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_invitations", x => x.invitation_id);
                    table.CheckConstraint("ck_invitations_actor", "inviter_issuer ~ '^[!-~]+$' AND inviter_subject ~ '^[!-~]+$'");
                    table.CheckConstraint("ck_invitations_email", "email = lower(email) AND char_length(email) BETWEEN 3 AND 254");
                    table.CheckConstraint("ck_invitations_final_state", "NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL)");
                    table.CheckConstraint("ck_invitations_token_hash", "octet_length(token_hash) = 32");
                    table.CheckConstraint("ck_invitations_window", "expires_at > created_at");
                });

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation')");

            migrationBuilder.CreateIndex(
                name: "ix_invitations_created",
                schema: "identity",
                table: "invitations",
                columns: new[] { "created_at", "invitation_id" });

            migrationBuilder.CreateIndex(
                name: "ix_invitations_email_created",
                schema: "identity",
                table: "invitations",
                columns: new[] { "email", "created_at" });

            migrationBuilder.CreateIndex(
                name: "ux_invitations_token_hash",
                schema: "identity",
                table: "invitations",
                column: "token_hash",
                unique: true);

            // Integridade: convites não são apagados; só consumed_at/revoked_at podem passar de nulo a um valor (uma vez, nunca os dois). NÃO é imutabilidade contra o dono do
            // banco/superusuário (que pode desabilitar o gatilho). A credencial da API só tem INSERT e SELECT das colunas não sensíveis (identity-roles.sql).
            migrationBuilder.Sql(@"
CREATE FUNCTION identity.invitations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.invitation_id IS DISTINCT FROM OLD.invitation_id OR NEW.email IS DISTINCT FROM OLD.email OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
           OR NEW.inviter_issuer IS DISTINCT FROM OLD.inviter_issuer OR NEW.inviter_subject IS DISTINCT FROM OLD.inviter_subject
           OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at)
           OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
           OR (OLD.consumed_at IS NOT NULL AND NEW.revoked_at IS NOT NULL)
           OR (OLD.revoked_at IS NOT NULL AND NEW.consumed_at IS NOT NULL) THEN
            RAISE EXCEPTION 'identity.invitations: convites so podem ser consumidos ou revogados uma vez; demais campos sao imutaveis' USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'identity.invitations: convites nao podem ser apagados' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER trg_invitations_update_guard BEFORE UPDATE ON identity.invitations FOR EACH ROW EXECUTE FUNCTION identity.invitations_guard();
CREATE TRIGGER trg_invitations_no_delete BEFORE DELETE ON identity.invitations FOR EACH ROW EXECUTE FUNCTION identity.invitations_guard();
CREATE TRIGGER trg_invitations_no_truncate BEFORE TRUNCATE ON identity.invitations FOR EACH STATEMENT EXECUTE FUNCTION identity.invitations_guard();");

            // Visão de LEITURA para a consulta administrativa: SEM token_hash. O status é calculado pelo relógio do banco no momento da consulta (sem rotina de atualização).
            // Precedência: Consumed > Revoked > Expired > Pending. Executa com os privilégios do dono; agw_api_ro recebe SELECT só nela.
            migrationBuilder.Sql(@"
CREATE VIEW identity.invitations_for_admin_read AS
    SELECT invitation_id, email, inviter_issuer, inviter_subject, created_at, expires_at, consumed_at, revoked_at,
           CASE WHEN consumed_at IS NOT NULL THEN 'Consumed' WHEN revoked_at IS NOT NULL THEN 'Revoked' WHEN expires_at <= now() THEN 'Expired' ELSE 'Pending' END AS status
      FROM identity.invitations;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Remove SÓ convites (tabela, visão, gatilhos e função). Identidades, outbox, idempotência e demais auditorias não são tocadas.
            migrationBuilder.Sql("DROP VIEW identity.invitations_for_admin_read; DROP TRIGGER trg_invitations_update_guard ON identity.invitations; DROP TRIGGER trg_invitations_no_delete ON identity.invitations; DROP TRIGGER trg_invitations_no_truncate ON identity.invitations;");
            migrationBuilder.DropTable(
                name: "invitations",
                schema: "identity");

            migrationBuilder.Sql("DROP FUNCTION identity.invitations_guard();");

            // A restrição antiga não aceita 'CreateInvitation': os eventos de auditoria de convites (que a reversão deixa sem o convite correspondente) são removidos aqui,
            // com o gatilho de proteção desabilitado só durante esta instrução, executada com o papel dono das migrations.
            migrationBuilder.Sql("ALTER TABLE identity.admin_audit_events DISABLE TRIGGER trg_admin_audit_events_no_update_delete; DELETE FROM identity.admin_audit_events WHERE operation = 'CreateInvitation'; ALTER TABLE identity.admin_audit_events ENABLE TRIGGER trg_admin_audit_events_no_update_delete;");

            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser')");
        }
    }
}
