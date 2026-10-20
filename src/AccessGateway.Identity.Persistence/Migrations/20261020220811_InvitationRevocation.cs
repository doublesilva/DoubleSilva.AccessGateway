using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class InvitationRevocation : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.AddColumn<Guid>(
                name: "invitation_id",
                schema: "identity",
                table: "admin_audit_events",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "ix_admin_audit_invitation",
                schema: "identity",
                table: "admin_audit_events",
                column: "invitation_id");

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation', 'SetPassword', 'RevokeInvitation')");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // a restrição anterior não aceita 'RevokeInvitation': esses eventos saem (o convite revogado segue revogado), com o gatilho de proteção desabilitado só durante o DELETE
            migrationBuilder.Sql("ALTER TABLE identity.admin_audit_events DISABLE TRIGGER trg_admin_audit_events_no_update_delete; DELETE FROM identity.admin_audit_events WHERE operation = 'RevokeInvitation'; ALTER TABLE identity.admin_audit_events ENABLE TRIGGER trg_admin_audit_events_no_update_delete;");
            migrationBuilder.DropIndex(
                name: "ix_admin_audit_invitation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.DropColumn(
                name: "invitation_id",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation', 'SetPassword')");
        }
    }
}
