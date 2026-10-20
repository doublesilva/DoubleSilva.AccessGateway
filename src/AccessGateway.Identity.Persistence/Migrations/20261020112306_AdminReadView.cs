using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AdminReadView : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Visão de leitura administrativa (T09.6.2): SOMENTE o perfil e a versão. Nenhuma coluna de CPF (nem cifra, nem HMAC, nem id de chave).
            // Independente da visão do provisionamento: cada consumidor tem a sua e o papel correspondente (scripts/sql/identity-roles.sql).
            migrationBuilder.Sql(@"
CREATE VIEW identity.identities_for_admin_read AS
    SELECT id, username, full_name, email, phone, status, version FROM identity.identities;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Remove SÓ a visão: identidades, reservas e operações da outbox não são tocadas.
            migrationBuilder.Sql("DROP VIEW identity.identities_for_admin_read;");
        }
    }
}
