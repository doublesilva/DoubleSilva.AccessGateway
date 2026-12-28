using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class InitialIdentity : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.EnsureSchema(
                name: "identity");

            migrationBuilder.CreateTable(
                name: "username_reservations",
                schema: "identity",
                columns: table => new
                {
                    username = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    person_id = table.Column<Guid>(type: "uuid", nullable: false),
                    reserved_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()")
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_username_reservations", x => x.username);
                    table.UniqueConstraint("uq_username_reservations_username_person", x => new { x.username, x.person_id });
                    table.CheckConstraint("ck_username_reservations_username", "username ~ '^[a-z][a-z0-9._-]{1,31}$'");
                });

            migrationBuilder.CreateTable(
                name: "identities",
                schema: "identity",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    username = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    full_name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    email = table.Column<string>(type: "character varying(254)", maxLength: 254, nullable: false),
                    phone = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: true),
                    status = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    cpf_ciphertext = table.Column<byte[]>(type: "bytea", nullable: false),
                    cpf_key_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    cpf_hmac = table.Column<byte[]>(type: "bytea", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()"),
                    version = table.Column<long>(type: "bigint", rowVersion: true, nullable: false, defaultValue: 1L)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_identities", x => x.id);
                    table.CheckConstraint("ck_identities_cpf_ciphertext", "octet_length(cpf_ciphertext) BETWEEN 1 AND 1024");
                    table.CheckConstraint("ck_identities_cpf_hmac", "octet_length(cpf_hmac) = 32");
                    table.CheckConstraint("ck_identities_cpf_key_id", "cpf_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'");
                    table.CheckConstraint("ck_identities_email", "email = lower(email) AND char_length(email) BETWEEN 3 AND 254 AND position('@' in email) > 1");
                    table.CheckConstraint("ck_identities_full_name", "char_length(full_name) BETWEEN 1 AND 100 AND full_name = btrim(full_name)");
                    table.CheckConstraint("ck_identities_phone", "phone IS NULL OR phone ~ '^\\+[1-9][0-9]{7,14}$'");
                    table.CheckConstraint("ck_identities_status", "status IN ('Pending', 'Active', 'Disabled')");
                    table.CheckConstraint("ck_identities_username", "username ~ '^[a-z][a-z0-9._-]{1,31}$'");
                    table.CheckConstraint("ck_identities_version", "version >= 1");
                    table.ForeignKey(
                        name: "fk_identities_username_reservation",
                        columns: x => new { x.username, x.id },
                        principalSchema: "identity",
                        principalTable: "username_reservations",
                        principalColumns: new[] { "username", "person_id" },
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_identities_username_id",
                schema: "identity",
                table: "identities",
                columns: new[] { "username", "id" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ux_identities_cpf_hmac",
                schema: "identity",
                table: "identities",
                column: "cpf_hmac",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ux_identities_email",
                schema: "identity",
                table: "identities",
                column: "email",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ux_identities_username",
                schema: "identity",
                table: "identities",
                column: "username",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ux_username_reservations_person_id",
                schema: "identity",
                table: "username_reservations",
                column: "person_id",
                unique: true);

            // ---- Gatilhos (T09.5.2): a política do módulo vale no BANCO, não só no código da aplicação ----
            // Versão (concorrência otimista) e updated_at são do banco; id, username e created_at são imutáveis.
            migrationBuilder.Sql(@"
CREATE FUNCTION identity.identities_before_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.username IS DISTINCT FROM OLD.username OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'identity.identities: id, username e created_at sao imutaveis' USING ERRCODE = 'check_violation';
    END IF;
    NEW.version := OLD.version + 1;
    NEW.updated_at := GREATEST(now(), OLD.updated_at);
    RETURN NEW;
END $$;");
            migrationBuilder.Sql(@"
CREATE TRIGGER trg_identities_before_update BEFORE UPDATE ON identity.identities
    FOR EACH ROW EXECUTE FUNCTION identity.identities_before_update();");

            // Sem exclusao fisica: desativar e a unica saida; o username permanece reservado para sempre.
            migrationBuilder.Sql(@"
CREATE FUNCTION identity.forbid_physical_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%.%: exclusao fisica ou truncamento proibidos (desative a identidade; o username fica reservado)', TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'restrict_violation';
END $$;");
            migrationBuilder.Sql(@"
CREATE FUNCTION identity.reservation_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'identity.username_reservations: reserva permanente, nao pode ser alterada nem apagada' USING ERRCODE = 'restrict_violation';
END $$;");
            migrationBuilder.Sql("CREATE TRIGGER trg_identities_no_delete BEFORE DELETE ON identity.identities FOR EACH ROW EXECUTE FUNCTION identity.forbid_physical_delete();");
            migrationBuilder.Sql("CREATE TRIGGER trg_identities_no_truncate BEFORE TRUNCATE ON identity.identities FOR EACH STATEMENT EXECUTE FUNCTION identity.forbid_physical_delete();");
            migrationBuilder.Sql("CREATE TRIGGER trg_reservations_immutable BEFORE UPDATE OR DELETE ON identity.username_reservations FOR EACH ROW EXECUTE FUNCTION identity.reservation_immutable();");
            migrationBuilder.Sql("CREATE TRIGGER trg_reservations_no_truncate BEFORE TRUNCATE ON identity.username_reservations FOR EACH STATEMENT EXECUTE FUNCTION identity.reservation_immutable();");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Os gatilhos caem junto com as tabelas; as funções são removidas depois. O esquema "identity" NÃO é removido: ele guarda
            // a tabela de histórico de migrations do EF, que ainda precisa registrar esta reversão.
            migrationBuilder.DropTable(
                name: "identities",
                schema: "identity");

            migrationBuilder.DropTable(
                name: "username_reservations",
                schema: "identity");

            migrationBuilder.Sql("DROP FUNCTION identity.identities_before_update();");
            migrationBuilder.Sql("DROP FUNCTION identity.forbid_physical_delete();");
            migrationBuilder.Sql("DROP FUNCTION identity.reservation_immutable();");
        }
    }
}
