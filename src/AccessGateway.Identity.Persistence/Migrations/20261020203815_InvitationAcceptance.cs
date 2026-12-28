using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class InvitationAcceptance : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.AddColumn<Guid>(
                name: "consumed_person_id",
                schema: "identity",
                table: "invitations",
                type: "uuid",
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "ux_invitations_consumed_person",
                schema: "identity",
                table: "invitations",
                column: "consumed_person_id",
                unique: true);

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation')");

            migrationBuilder.AddForeignKey(
                name: "fk_invitations_consumed_person",
                schema: "identity",
                table: "invitations",
                column: "consumed_person_id",
                principalSchema: "identity",
                principalTable: "identities",
                principalColumn: "id",
                onDelete: ReferentialAction.Restrict);

            // O consumo reivindica o convite ANTES de gravar a identidade (na mesma transação, para exclusão mútua); por isso a FK é adiada até o COMMIT.
            migrationBuilder.Sql("ALTER TABLE identity.invitations ALTER CONSTRAINT fk_invitations_consumed_person DEFERRABLE INITIALLY DEFERRED;");

            // Gatilho: o vínculo com a identidade só pode ser definido no ato de consumir (nulo → valor, junto com consumed_at) e nunca muda.
            migrationBuilder.Sql(@"
CREATE OR REPLACE FUNCTION identity.invitations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.invitation_id IS DISTINCT FROM OLD.invitation_id OR NEW.email IS DISTINCT FROM OLD.email OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
           OR NEW.inviter_issuer IS DISTINCT FROM OLD.inviter_issuer OR NEW.inviter_subject IS DISTINCT FROM OLD.inviter_subject
           OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at)
           OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
           OR (OLD.consumed_at IS NOT NULL AND NEW.revoked_at IS NOT NULL)
           OR (OLD.revoked_at IS NOT NULL AND NEW.consumed_at IS NOT NULL)
           OR (OLD.consumed_person_id IS NOT NULL AND NEW.consumed_person_id IS DISTINCT FROM OLD.consumed_person_id)
           OR (NEW.consumed_person_id IS NOT NULL AND NEW.consumed_at IS NULL)
           OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_person_id IS DISTINCT FROM OLD.consumed_person_id) THEN
            RAISE EXCEPTION 'identity.invitations: convites so podem ser consumidos ou revogados uma vez; demais campos sao imutaveis' USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'identity.invitations: convites nao podem ser apagados' USING ERRCODE = 'insufficient_privilege';
END $$;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Restaura o gatilho anterior (que não conhece consumed_person_id) ANTES de remover a coluna. Vínculos de consumo com identidades são perdidos na reversão.
            migrationBuilder.Sql(@"
CREATE OR REPLACE FUNCTION identity.invitations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
END $$;");

            migrationBuilder.DropForeignKey(
                name: "fk_invitations_consumed_person",
                schema: "identity",
                table: "invitations");

            migrationBuilder.DropIndex(
                name: "ux_invitations_consumed_person",
                schema: "identity",
                table: "invitations");

            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.DropColumn(
                name: "consumed_person_id",
                schema: "identity",
                table: "invitations");

            // A restrição anterior não aceita 'AcceptInvitation': esses eventos (que ficariam sem a identidade vinculada ao convite) são removidos pelo dono das migrations,
            // com o gatilho de proteção desabilitado apenas durante o DELETE.
            migrationBuilder.Sql("ALTER TABLE identity.admin_audit_events DISABLE TRIGGER trg_admin_audit_events_no_update_delete; DELETE FROM identity.admin_audit_events WHERE operation = 'AcceptInvitation'; ALTER TABLE identity.admin_audit_events ENABLE TRIGGER trg_admin_audit_events_no_update_delete;");

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation')");
        }
    }
}
