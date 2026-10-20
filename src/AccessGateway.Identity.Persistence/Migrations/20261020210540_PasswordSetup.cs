using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class PasswordSetup : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.CreateTable(
                name: "password_setups",
                schema: "identity",
                columns: table => new
                {
                    setup_id = table.Column<Guid>(type: "uuid", nullable: false),
                    person_id = table.Column<Guid>(type: "uuid", nullable: false),
                    token_hash = table.Column<byte[]>(type: "bytea", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    state = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false, defaultValue: "Pending"),
                    claimed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    configured_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    reconciliation_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    attempts = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    last_code = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_password_setups", x => x.setup_id);
                    table.CheckConstraint("ck_password_setups_attempts", "attempts >= 0");
                    table.CheckConstraint("ck_password_setups_claimed", "(state = 'Applying') = (claimed_at IS NOT NULL)");
                    table.CheckConstraint("ck_password_setups_code", "last_code IS NULL OR last_code ~ '^[A-Za-z][A-Za-z0-9_.-]{0,63}$'");
                    table.CheckConstraint("ck_password_setups_configured", "(state = 'PasswordConfigured') = (configured_at IS NOT NULL)");
                    table.CheckConstraint("ck_password_setups_reconciliation", "(state = 'ReconciliationRequired') = (reconciliation_at IS NOT NULL)");
                    table.CheckConstraint("ck_password_setups_state", "state IN ('Pending', 'Applying', 'PasswordConfigured', 'ReconciliationRequired')");
                    table.CheckConstraint("ck_password_setups_token_hash", "octet_length(token_hash) = 32");
                    table.CheckConstraint("ck_password_setups_window", "expires_at > created_at");
                    table.ForeignKey(
                        name: "fk_password_setups_identity",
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
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation', 'SetPassword')");

            migrationBuilder.CreateIndex(
                name: "ux_password_setups_person",
                schema: "identity",
                table: "password_setups",
                column: "person_id",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ux_password_setups_token_hash",
                schema: "identity",
                table: "password_setups",
                column: "token_hash",
                unique: true);
            migrationBuilder.Sql(@"
CREATE OR REPLACE FUNCTION identity.password_setups_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN RAISE EXCEPTION 'password_setups é permanente' USING ERRCODE = 'insufficient_privilege'; END IF;
    IF NEW.setup_id <> OLD.setup_id OR NEW.person_id <> OLD.person_id OR NEW.token_hash <> OLD.token_hash OR NEW.created_at <> OLD.created_at OR NEW.expires_at <> OLD.expires_at THEN
        RAISE EXCEPTION 'campos imutáveis de password_setups' USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- PasswordConfigured é definitivo; ReconciliationRequired só sai por reconciliação administrativa (fora desta tarefa)
    IF OLD.state IN ('PasswordConfigured', 'ReconciliationRequired') THEN RAISE EXCEPTION 'estado terminal de password_setups' USING ERRCODE = 'insufficient_privilege'; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER trg_password_setups_guard BEFORE UPDATE OR DELETE ON identity.password_setups FOR EACH ROW EXECUTE FUNCTION identity.password_setups_guard();
CREATE TRIGGER trg_password_setups_no_truncate BEFORE TRUNCATE ON identity.password_setups FOR EACH STATEMENT EXECUTE FUNCTION identity.password_setups_guard();
");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "password_setups",
                schema: "identity");
            migrationBuilder.Sql("DROP FUNCTION IF EXISTS identity.password_setups_guard();");

            migrationBuilder.Sql("ALTER TABLE identity.admin_audit_events DISABLE TRIGGER trg_admin_audit_events_no_update_delete; DELETE FROM identity.admin_audit_events WHERE operation = 'SetPassword'; ALTER TABLE identity.admin_audit_events ENABLE TRIGGER trg_admin_audit_events_no_update_delete;");
            migrationBuilder.DropCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events");

            migrationBuilder.AddCheckConstraint(
                name: "ck_admin_audit_operation",
                schema: "identity",
                table: "admin_audit_events",
                sql: "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation')");
        }
    }
}
