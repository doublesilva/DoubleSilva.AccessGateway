using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ProvisioningIdentityView : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {

            // Visão de leitura do provisionamento (T09.5.16): SOMENTE o perfil e a versão. Nenhuma coluna de CPF (nem cifra, nem HMAC, nem id de chave).
            // A visão executa com os privilégios do DONO; o papel do worker só recebe SELECT nela (scripts/sql/identity-roles.sql).
            migrationBuilder.Sql(@"
CREATE VIEW identity.identities_for_directory AS
    SELECT id, username, full_name, email, phone, status, version FROM identity.identities;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {

            // Remove SÓ a visão: identidades, reservas e operações da outbox não são tocadas.
            migrationBuilder.Sql("DROP VIEW identity.identities_for_directory;");
        }
    }
}
