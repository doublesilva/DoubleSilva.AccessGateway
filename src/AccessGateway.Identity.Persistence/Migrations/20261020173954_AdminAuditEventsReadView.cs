using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AccessGateway.Identity.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AdminAuditEventsReadView : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Visão de LEITURA do histórico de auditoria (T09.6.9): só as colunas autorizadas no contrato, sem dados pessoais. A visão pertence ao mesmo dono da tabela e
            // executa com os privilégios do DONO (sem security_invoker): o papel agw_api_ro recebe SELECT apenas nela (scripts/sql/identity-roles.sql), nunca na tabela.
            migrationBuilder.Sql(@"
CREATE VIEW identity.admin_audit_events_for_read AS
    SELECT event_id, occurred_at, actor_issuer, actor_subject, person_id, operation, result, correlation_id, error_code, confirmed_change
      FROM identity.admin_audit_events;");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            // Remove SÓ a visão: a tabela de auditoria (e seus eventos) não é tocada.
            migrationBuilder.Sql("DROP VIEW identity.admin_audit_events_for_read;");
        }
    }
}
