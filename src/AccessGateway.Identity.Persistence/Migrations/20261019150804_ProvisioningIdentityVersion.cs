using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ProvisioningIdentityVersion : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "identity_version",
                schema: "identity",
                table: "provisioning_operations",
                type: "bigint",
                nullable: false,
                defaultValue: 1L); // linhas anteriores (somente laboratório) assumem a versão inicial

            migrationBuilder.AddCheckConstraint(
                name: "ck_prov_ops_identity_version",
                schema: "identity",
                table: "provisioning_operations",
                sql: "identity_version >= 1");

            // identity_version é imutável: registra a versão da identidade que originou a intenção.
            migrationBuilder.Sql(@"
CREATE OR REPLACE FUNCTION identity.prov_ops_before_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.operation_id IS DISTINCT FROM OLD.operation_id OR NEW.person_id IS DISTINCT FROM OLD.person_id OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.sequence IS DISTINCT FROM OLD.sequence OR NEW.created_at IS DISTINCT FROM OLD.created_at OR NEW.identity_version IS DISTINCT FROM OLD.identity_version THEN
        RAISE EXCEPTION 'identity.provisioning_operations: operation_id, person_id, kind, sequence, created_at e identity_version sao imutaveis' USING ERRCODE = 'check_violation';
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
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(@"

CREATE OR REPLACE FUNCTION identity.prov_ops_before_update() RETURNS trigger LANGUAGE plpgsql AS $$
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

            migrationBuilder.DropCheckConstraint(
                name: "ck_prov_ops_identity_version",
                schema: "identity",
                table: "provisioning_operations");

            migrationBuilder.DropColumn(
                name: "identity_version",
                schema: "identity",
                table: "provisioning_operations");
        }
    }
}
