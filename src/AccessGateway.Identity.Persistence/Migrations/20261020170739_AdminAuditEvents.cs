using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AdminAuditEvents : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "admin_audit_events",
                schema: "identity",
                columns: table => new
                {
                    event_id = table.Column<Guid>(type: "uuid", nullable: false),
                    occurred_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    actor_issuer = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    actor_subject = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    person_id = table.Column<Guid>(type: "uuid", nullable: true),
                    operation = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    result = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                    correlation_id = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    error_code = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    confirmed_change = table.Column<bool>(type: "boolean", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_admin_audit_events", x => x.event_id);
                    table.CheckConstraint("ck_admin_audit_actor", "actor_issuer ~ '^[!-~]+$' AND actor_subject ~ '^[!-~]+$' AND correlation_id ~ '^[!-~]+$'");
                    table.CheckConstraint("ck_admin_audit_confirmed", "(result = 'Succeeded') = confirmed_change");
                    table.CheckConstraint("ck_admin_audit_error_code", "error_code IS NULL OR error_code ~ '^[A-Za-z][A-Za-z0-9_.-]{0,63}$'");
                    table.CheckConstraint("ck_admin_audit_operation", "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser')");
                    table.CheckConstraint("ck_admin_audit_result", "result IN ('Succeeded', 'NoChanges', 'ValidationRejected', 'Conflict', 'VersionConflict', 'NotFound', 'Failed', 'OutcomeUnknown')");
                });

            migrationBuilder.CreateIndex(
                name: "ix_admin_audit_actor_time",
                schema: "identity",
                table: "admin_audit_events",
                columns: new[] { "actor_issuer", "actor_subject", "occurred_at" });

            migrationBuilder.CreateIndex(
                name: "ix_admin_audit_correlation",
                schema: "identity",
                table: "admin_audit_events",
                column: "correlation_id");

            migrationBuilder.CreateIndex(
                name: "ix_admin_audit_person_time",
                schema: "identity",
                table: "admin_audit_events",
                columns: new[] { "person_id", "occurred_at" });

            // Defesa contra uso indevido: eventos não são alterados nem apagados por UPDATE/DELETE/TRUNCATE. NÃO é imutabilidade absoluta: o dono do banco ou um
            // superusuário pode desabilitar o gatilho ou alterar os dados diretamente (ver docs/T09.6.8). A credencial da API tem só INSERT (identity-roles.sql).
            migrationBuilder.Sql(@"
CREATE FUNCTION identity.admin_audit_events_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'identity.admin_audit_events: eventos de auditoria nao podem ser alterados nem apagados' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER trg_admin_audit_events_no_update_delete BEFORE UPDATE OR DELETE ON identity.admin_audit_events
    FOR EACH ROW EXECUTE FUNCTION identity.admin_audit_events_guard();
CREATE TRIGGER trg_admin_audit_events_no_truncate BEFORE TRUNCATE ON identity.admin_audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION identity.admin_audit_events_guard();");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Remove SÓ a trilha de auditoria (e o gatilho/função dela): identidades, reservas e a outbox não são tocadas.
            migrationBuilder.Sql("DROP TRIGGER trg_admin_audit_events_no_update_delete ON identity.admin_audit_events; DROP TRIGGER trg_admin_audit_events_no_truncate ON identity.admin_audit_events;");
            migrationBuilder.DropTable(
                name: "admin_audit_events",
                schema: "identity");
            migrationBuilder.Sql("DROP FUNCTION identity.admin_audit_events_guard();");
        }
    }
}
