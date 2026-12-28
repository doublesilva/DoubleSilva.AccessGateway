using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AdminProvisioningStatusView : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Visão de leitura do ESTADO de provisionamento para a consulta administrativa (T09.6.7): só metadados da outbox.
            // Deliberadamente SEM operation_id, lease_token, lease_expires_at, next_attempt_at, last_error_code e version (nada de posse/aquisição nem de erro).
            // Executa com os privilégios do DONO; o papel agw_api_ro só recebe SELECT nela (scripts/sql/identity-roles.sql).
            migrationBuilder.Sql(@"
CREATE VIEW identity.provisioning_status_for_admin_read AS
    SELECT person_id, sequence, kind, state, identity_version, attempts, created_at, updated_at FROM identity.provisioning_operations;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Remove SÓ a visão: a outbox e as identidades não são tocadas.
            migrationBuilder.Sql("DROP VIEW identity.provisioning_status_for_admin_read;");
        }
    }
}
