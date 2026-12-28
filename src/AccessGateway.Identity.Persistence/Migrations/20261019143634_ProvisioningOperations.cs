using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ProvisioningOperations : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "provisioning_operations",
                schema: "identity",
                columns: table => new
                {
                    operation_id = table.Column<Guid>(type: "uuid", nullable: false),
                    person_id = table.Column<Guid>(type: "uuid", nullable: false),
                    kind = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    state = table.Column<string>(type: "character varying(24)", maxLength: 24, nullable: false),
                    sequence = table.Column<long>(type: "bigint", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityAlwaysColumn),
                    attempts = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    next_attempt_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    lease_token = table.Column<Guid>(type: "uuid", nullable: true),
                    lease_expires_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    last_error_code = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    version = table.Column<long>(type: "bigint", rowVersion: true, nullable: false, defaultValue: 1L)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_provisioning_operations", x => x.operation_id);
                    table.CheckConstraint("ck_prov_ops_attempts", "attempts >= 0");
                    table.CheckConstraint("ck_prov_ops_error_code", "last_error_code IS NULL OR last_error_code ~ '^[A-Za-z][A-Za-z0-9_.-]{0,63}$'");
                    table.CheckConstraint("ck_prov_ops_kind", "kind IN ('CreateUser', 'UpdateUser', 'SetAccessState')");
                    table.CheckConstraint("ck_prov_ops_lease", "(state = 'Processing') = (lease_token IS NOT NULL) AND (lease_token IS NULL) = (lease_expires_at IS NULL)");
                    table.CheckConstraint("ck_prov_ops_state", "state IN ('Pending', 'Processing', 'Succeeded', 'Failed', 'ReconciliationRequired')");
                    table.CheckConstraint("ck_prov_ops_version", "version >= 1");
                    table.ForeignKey(
                        name: "fk_prov_ops_identity",
                        column: x => x.person_id,
                        principalSchema: "identity",
                        principalTable: "identities",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "ix_prov_ops_person_sequence",
                schema: "identity",
                table: "provisioning_operations",
                columns: new[] { "person_id", "sequence" });

            migrationBuilder.CreateIndex(
                name: "ix_prov_ops_state_next",
                schema: "identity",
                table: "provisioning_operations",
                columns: new[] { "state", "next_attempt_at" });

            migrationBuilder.CreateIndex(
                name: "ux_prov_ops_sequence",
                schema: "identity",
                table: "provisioning_operations",
                column: "sequence",
                unique: true);

            // ---- Gatilhos (T09.5.5): a máquina de estados vale no BANCO ----
            // Versão e updated_at são do banco; operation_id, person_id, kind, sequence e created_at são imutáveis; Succeeded é terminal;
            // só as transições documentadas são aceitas; sem exclusão física.
            migrationBuilder.Sql(@"
CREATE FUNCTION identity.prov_ops_before_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.operation_id IS DISTINCT FROM OLD.operation_id OR NEW.person_id IS DISTINCT FROM OLD.person_id OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.sequence IS DISTINCT FROM OLD.sequence OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'identity.provisioning_operations: operation_id, person_id, kind, sequence e created_at sao imutaveis' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'Succeeded' THEN
        RAISE EXCEPTION 'identity.provisioning_operations: operacao concluida e imutavel' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state <> OLD.state AND (OLD.state, NEW.state) NOT IN (
        ('Pending', 'Processing'), ('Processing', 'Succeeded'), ('Processing', 'Failed'), ('Processing', 'ReconciliationRequired'),
        ('ReconciliationRequired', 'Pending'), ('ReconciliationRequired', 'Succeeded'), ('Failed', 'Pending')) THEN
        RAISE EXCEPTION 'identity.provisioning_operations: transicao % -> % invalida', OLD.state, NEW.state USING ERRCODE = 'check_violation';
    END IF;
    NEW.version := OLD.version + 1;
    NEW.updated_at := GREATEST(now(), OLD.updated_at);
    RETURN NEW;
END $$;");
            migrationBuilder.Sql("CREATE TRIGGER trg_prov_ops_before_update BEFORE UPDATE ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION identity.prov_ops_before_update();");
            migrationBuilder.Sql("CREATE TRIGGER trg_prov_ops_no_delete BEFORE DELETE ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION identity.forbid_physical_delete();");
            migrationBuilder.Sql("CREATE TRIGGER trg_prov_ops_no_truncate BEFORE TRUNCATE ON identity.provisioning_operations FOR EACH STATEMENT EXECUTE FUNCTION identity.forbid_physical_delete();");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "provisioning_operations",
                schema: "identity");
            migrationBuilder.Sql("DROP FUNCTION identity.prov_ops_before_update();");
        }
    }
}
