using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class UserProfiles : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "user_profiles",
                schema: "identity",
                columns: table => new
                {
                    issuer = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    subject = table.Column<string>(type: "character varying(256)", maxLength: 256, nullable: false),
                    cpf_ciphertext = table.Column<byte[]>(type: "bytea", nullable: false),
                    cpf_key_id = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    cpf_hmac = table.Column<byte[]>(type: "bytea", nullable: false),
                    created_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false, defaultValueSql: "now()")
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_user_profiles", x => new { x.issuer, x.subject });
                    table.CheckConstraint("ck_user_profiles_cpf_ciphertext", "octet_length(cpf_ciphertext) BETWEEN 1 AND 1024");
                    table.CheckConstraint("ck_user_profiles_cpf_hmac", "octet_length(cpf_hmac) = 32");
                    table.CheckConstraint("ck_user_profiles_cpf_key_id", "cpf_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'");
                    table.CheckConstraint("ck_user_profiles_issuer", "issuer ~ '^[!-~]+$' AND issuer ~ '^https?://'");
                    table.CheckConstraint("ck_user_profiles_subject", "subject ~ '^[!-~]+$'");
                });

            migrationBuilder.CreateIndex(
                name: "ux_user_profiles_cpf_hmac",
                schema: "identity",
                table: "user_profiles",
                column: "cpf_hmac",
                unique: true);

            // O perfil do usuário não é alterado nem truncado pelos papéis da aplicação (o CPF registrado só muda por procedimento administrativo do dono do esquema, que pode desabilitar o gatilho).
            migrationBuilder.Sql(@"
CREATE FUNCTION identity.user_profiles_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'identity.user_profiles: perfis não são alterados nem truncados pela aplicação' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER trg_user_profiles_no_update BEFORE UPDATE ON identity.user_profiles FOR EACH ROW EXECUTE FUNCTION identity.user_profiles_guard();
CREATE TRIGGER trg_user_profiles_no_truncate BEFORE TRUNCATE ON identity.user_profiles FOR EACH STATEMENT EXECUTE FUNCTION identity.user_profiles_guard();");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DROP FUNCTION identity.user_profiles_guard() CASCADE;");
            migrationBuilder.DropTable(
                name: "user_profiles",
                schema: "identity");
        }
    }
}
