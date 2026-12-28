using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AdminIdempotencyKeys : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "admin_idempotency_keys",
                schema: "identity",
                columns: table => new
                {
                    key_id = table.Column<byte[]>(type: "bytea", nullable: false),
                    request_fingerprint = table.Column<byte[]>(type: "bytea", nullable: false),
                    actor_id = table.Column<byte[]>(type: "bytea", nullable: false),
                    person_id = table.Column<Guid>(type: "uuid", nullable: false),
                    operation = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    state = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    completed_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()")
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_admin_idempotency_keys", x => x.key_id);
                    table.CheckConstraint("ck_admin_idem_actor", "octet_length(actor_id) = 32");
                    table.CheckConstraint("ck_admin_idem_fingerprint", "octet_length(request_fingerprint) = 32");
                    table.CheckConstraint("ck_admin_idem_key_id", "octet_length(key_id) = 32");
                    table.CheckConstraint("ck_admin_idem_operation", "operation IN ('CreateUser')");
                    table.CheckConstraint("ck_admin_idem_state", "state IN ('Completed')");
                    table.ForeignKey(
                        name: "fk_admin_idem_identity",
                        column: x => x.person_id,
                        principalSchema: "identity",
                        principalTable: "identities",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "ix_admin_idem_actor",
                schema: "identity",
                table: "admin_idempotency_keys",
                column: "actor_id");

            migrationBuilder.CreateIndex(
                name: "ux_admin_idem_person_id",
                schema: "identity",
                table: "admin_idempotency_keys",
                column: "person_id",
                unique: true);

            // A chave de idempotência é reivindicada ANTES da identidade na mesma transação; por isso a FK é adiada até o COMMIT (identidade e resultado nascem juntos
            // ou nenhum dos dois). Linhas só existem depois de confirmadas.
            migrationBuilder.Sql("ALTER TABLE identity.admin_idempotency_keys ALTER CONSTRAINT fk_admin_idem_identity DEFERRABLE INITIALLY DEFERRED;");

            // Resultados confirmados não são alterados nem apagados pela aplicação (retenção: nunca expiram; ver docs/T09.6.11). NÃO é imutabilidade absoluta: o dono do
            // banco ou um superusuário pode desabilitar o gatilho. A credencial da API tem só INSERT e SELECT (identity-roles.sql).
            migrationBuilder.Sql(@"
CREATE FUNCTION identity.admin_idempotency_keys_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'identity.admin_idempotency_keys: resultados de idempotencia nao podem ser alterados nem apagados' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER trg_admin_idempotency_keys_no_update_delete BEFORE UPDATE OR DELETE ON identity.admin_idempotency_keys
    FOR EACH ROW EXECUTE FUNCTION identity.admin_idempotency_keys_guard();
CREATE TRIGGER trg_admin_idempotency_keys_no_truncate BEFORE TRUNCATE ON identity.admin_idempotency_keys
    FOR EACH STATEMENT EXECUTE FUNCTION identity.admin_idempotency_keys_guard();");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Remove SÓ a tabela de idempotência (e o gatilho/função dela): identidades, reservas, outbox e auditoria não são tocadas.
            migrationBuilder.Sql("DROP TRIGGER trg_admin_idempotency_keys_no_update_delete ON identity.admin_idempotency_keys; DROP TRIGGER trg_admin_idempotency_keys_no_truncate ON identity.admin_idempotency_keys;");
            migrationBuilder.DropTable(
                name: "admin_idempotency_keys",
                schema: "identity");
            migrationBuilder.Sql("DROP FUNCTION identity.admin_idempotency_keys_guard();");
        }
    }
}
