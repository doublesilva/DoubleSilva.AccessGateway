using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ApplicationCatalog : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // a visão de leitura depende da coluna operation: sai e volta idêntica depois de alargar o tipo (os GRANTs de scripts/sql/identity-roles.sql devem ser reaplicados)
            migrationBuilder.Sql("DROP VIEW identity.admin_audit_events_for_read;");
            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.AlterColumn<string>(
                name: "operation",
                schema: "identity",
                table: "admin_audit_events",
                type: "character varying(32)",
                maxLength: 32,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "character varying(16)",
                oldMaxLength: 16);

            migrationBuilder.AddColumn<Guid>(
                name: "application_id",
                schema: "identity",
                table: "admin_audit_events",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "applications",
                schema: "identity",
                columns: table => new
                {
                    application_id = table.Column<Guid>(type: "uuid", nullable: false),
                    key = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    description = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    is_enabled = table.Column<bool>(type: "boolean", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    version = table.Column<long>(type: "bigint", nullable: false, defaultValue: 1L)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_applications", x => x.application_id);
                    table.CheckConstraint("ck_applications_description", "description IS NULL OR (char_length(description) BETWEEN 1 AND 500 AND description = btrim(description))");
                    table.CheckConstraint("ck_applications_key", "key ~ '^[a-z][a-z0-9-]{1,31}$' AND key !~ '(--|-$)'");
                    table.CheckConstraint("ck_applications_name", "char_length(name) BETWEEN 1 AND 100 AND name = btrim(name)");
                    table.CheckConstraint("ck_applications_version", "version >= 1");
                });

            migrationBuilder.CreateTable(
                name: "application_accesses",
                schema: "identity",
                columns: table => new
                {
                    access_id = table.Column<Guid>(type: "uuid", nullable: false),
                    person_id = table.Column<Guid>(type: "uuid", nullable: false),
                    application_id = table.Column<Guid>(type: "uuid", nullable: false),
                    access_level = table.Column<string>(type: "character varying(8)", maxLength: 8, nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    version = table.Column<long>(type: "bigint", nullable: false, defaultValue: 1L)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_application_accesses", x => x.access_id);
                    table.CheckConstraint("ck_application_accesses_level", "access_level IN ('User', 'Admin')");
                    table.CheckConstraint("ck_application_accesses_version", "version >= 1");
                    table.ForeignKey(
                        name: "fk_application_accesses_application",
                        column: x => x.application_id,
                        principalSchema: "identity",
                        principalTable: "applications",
                        principalColumn: "application_id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "fk_application_accesses_identity",
                        column: x => x.person_id,
                        principalSchema: "identity",
                        principalTable: "identities",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "ix_admin_audit_application",
                schema: "identity",
                table: "admin_audit_events",
                column: "application_id");

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation', 'SetPassword', 'RevokeInvitation', 'CreateApplication', 'UpdateApplication', 'GrantApplicationAccess', 'ChangeApplicationAccess', 'RevokeApplicationAccess')");

            migrationBuilder.CreateIndex(
                name: "ix_application_accesses_application",
                schema: "identity",
                table: "application_accesses",
                column: "application_id");

            migrationBuilder.CreateIndex(
                name: "ux_application_accesses_person_application",
                schema: "identity",
                table: "application_accesses",
                columns: new[] { "person_id", "application_id" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ux_applications_key",
                schema: "identity",
                table: "applications",
                column: "key",
                unique: true);

            migrationBuilder.Sql(@"
CREATE VIEW identity.admin_audit_events_for_read AS
    SELECT event_id, occurred_at, actor_issuer, actor_subject, person_id, operation, result, correlation_id, error_code, confirmed_change
      FROM identity.admin_audit_events;

CREATE FUNCTION identity.applications_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN RAISE EXCEPTION 'identity.applications: aplicações não são apagadas (desabilite-as)' USING ERRCODE = 'insufficient_privilege'; END IF;
    IF NEW.application_id IS DISTINCT FROM OLD.application_id OR NEW.""key"" IS DISTINCT FROM OLD.""key"" OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'identity.applications: id, chave e criação são imutáveis' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER trg_applications_guard BEFORE UPDATE OR DELETE ON identity.applications FOR EACH ROW EXECUTE FUNCTION identity.applications_guard();
CREATE TRIGGER trg_applications_no_truncate BEFORE TRUNCATE ON identity.applications FOR EACH STATEMENT EXECUTE FUNCTION identity.applications_guard();

CREATE FUNCTION identity.application_accesses_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN RAISE EXCEPTION 'identity.application_accesses: TRUNCATE não é permitido' USING ERRCODE = 'insufficient_privilege'; END IF;
    IF TG_OP = 'UPDATE' AND (NEW.access_id IS DISTINCT FROM OLD.access_id OR NEW.person_id IS DISTINCT FROM OLD.person_id OR NEW.application_id IS DISTINCT FROM OLD.application_id OR NEW.created_at IS DISTINCT FROM OLD.created_at) THEN
        RAISE EXCEPTION 'identity.application_accesses: identidade, aplicação e criação são imutáveis (revogue e conceda de novo)' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN COALESCE(NEW, OLD);
END $$;
CREATE TRIGGER trg_application_accesses_guard BEFORE UPDATE ON identity.application_accesses FOR EACH ROW EXECUTE FUNCTION identity.application_accesses_guard();
CREATE TRIGGER trg_application_accesses_no_truncate BEFORE TRUNCATE ON identity.application_accesses FOR EACH STATEMENT EXECUTE FUNCTION identity.application_accesses_guard();
");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // eventos das novas operações não cabem na restrição anterior: saem (o catálogo e os vínculos são removidos junto), com o gatilho de proteção desabilitado só durante o DELETE
            migrationBuilder.Sql("ALTER TABLE identity.admin_audit_events DISABLE TRIGGER trg_admin_audit_events_no_update_delete; DELETE FROM identity.admin_audit_events WHERE operation IN ('CreateApplication', 'UpdateApplication', 'GrantApplicationAccess', 'ChangeApplicationAccess', 'RevokeApplicationAccess'); ALTER TABLE identity.admin_audit_events ENABLE TRIGGER trg_admin_audit_events_no_update_delete;");
            migrationBuilder.Sql("DROP VIEW identity.admin_audit_events_for_read;");
            migrationBuilder.DropTable(
                name: "application_accesses",
                schema: "identity");

            migrationBuilder.DropTable(
                name: "applications",
                schema: "identity");
            migrationBuilder.Sql("DROP FUNCTION identity.application_accesses_guard(); DROP FUNCTION identity.applications_guard();");

            migrationBuilder.DropIndex(
                name: "ix_admin_audit_application",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.DropColumn(
                name: "application_id",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.AlterColumn<string>(
                name: "operation",
                schema: "identity",
                table: "admin_audit_events",
                type: "character varying(16)",
                maxLength: 16,
                nullable: false,
                oldClrType: typeof(string),
                oldType: "character varying(32)",
                oldMaxLength: 32);

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation', 'SetPassword', 'RevokeInvitation')");
            migrationBuilder.Sql(@"
CREATE VIEW identity.admin_audit_events_for_read AS
    SELECT event_id, occurred_at, actor_issuer, actor_subject, person_id, operation, result, correlation_id, error_code, confirmed_change
      FROM identity.admin_audit_events;
");
        }
    }
}
