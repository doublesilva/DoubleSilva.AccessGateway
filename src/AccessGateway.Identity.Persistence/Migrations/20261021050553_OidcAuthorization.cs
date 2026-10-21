using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class OidcAuthorization : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.CreateTable(
                name: "oidc_identity_links",
                schema: "identity",
                columns: table => new
                {
                    link_id = table.Column<Guid>(type: "uuid", nullable: false),
                    issuer = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    subject = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    person_id = table.Column<Guid>(type: "uuid", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()")
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_oidc_identity_links", x => x.link_id);
                    table.CheckConstraint("ck_oidc_links_issuer", "issuer ~ '^[!-~]+$' AND issuer ~ '^https?://'");
                    table.CheckConstraint("ck_oidc_links_subject", "subject ~ '^[!-~]+$'");
                    table.ForeignKey(
                        name: "fk_oidc_links_identity",
                        column: x => x.person_id,
                        principalSchema: "identity",
                        principalTable: "identities",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation', 'SetPassword', 'RevokeInvitation', 'CreateApplication', 'UpdateApplication', 'GrantApplicationAccess', 'ChangeApplicationAccess', 'RevokeApplicationAccess', 'LinkOidcIdentity', 'UnlinkOidcIdentity')");

            migrationBuilder.CreateIndex(
                name: "ux_oidc_links_issuer_subject",
                schema: "identity",
                table: "oidc_identity_links",
                columns: new[] { "issuer", "subject" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ux_oidc_links_person_issuer",
                schema: "identity",
                table: "oidc_identity_links",
                columns: new[] { "person_id", "issuer" },
                unique: true);

            // Visão ESPECÍFICA da consulta de autorização (dono; sem security_invoker): só o necessário — nenhuma coluna de nome, e-mail, CPF ou telefone. O papel agw_authz recebe SELECT só nela.
            migrationBuilder.Sql(@"
CREATE VIEW identity.authorization_decision_source AS
    SELECT l.issuer, l.subject, l.person_id, i.status AS identity_status, a.""key"" AS application_key, a.is_enabled AS application_enabled, x.access_level
      FROM identity.oidc_identity_links l
      JOIN identity.identities i ON i.id = l.person_id
     CROSS JOIN identity.applications a
      LEFT JOIN identity.application_accesses x ON x.person_id = l.person_id AND x.application_id = a.application_id;

CREATE FUNCTION identity.oidc_identity_links_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'identity.oidc_identity_links: vínculos não são alterados nem truncados (remova e crie de novo)' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER trg_oidc_links_no_update BEFORE UPDATE ON identity.oidc_identity_links FOR EACH ROW EXECUTE FUNCTION identity.oidc_identity_links_guard();
CREATE TRIGGER trg_oidc_links_no_truncate BEFORE TRUNCATE ON identity.oidc_identity_links FOR EACH STATEMENT EXECUTE FUNCTION identity.oidc_identity_links_guard();");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // eventos das novas operações não cabem na restrição anterior: saem, com o gatilho de proteção desabilitado só durante o DELETE
            migrationBuilder.Sql("ALTER TABLE identity.admin_audit_events DISABLE TRIGGER trg_admin_audit_events_no_update_delete; DELETE FROM identity.admin_audit_events WHERE operation IN ('LinkOidcIdentity', 'UnlinkOidcIdentity'); ALTER TABLE identity.admin_audit_events ENABLE TRIGGER trg_admin_audit_events_no_update_delete;");
            migrationBuilder.Sql("DROP VIEW identity.authorization_decision_source; DROP FUNCTION identity.oidc_identity_links_guard() CASCADE;");
            migrationBuilder.DropTable(
                name: "oidc_identity_links",
                schema: "identity");

            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation', 'SetPassword', 'RevokeInvitation', 'CreateApplication', 'UpdateApplication', 'GrantApplicationAccess', 'ChangeApplicationAccess', 'RevokeApplicationAccess')");
        }
    }
}
