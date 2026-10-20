using System.Text.RegularExpressions;
using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>Um evento como a consulta administrativa o enxerga: exatamente as colunas da visão <c>admin_audit_events_for_read</c> (sem dados pessoais).</summary>
public sealed record AdminAuditEvent(Guid EventId, DateTimeOffset OccurredAt, string ActorIssuer, string ActorSubject, Guid? PersonId, string Operation, string Result,
    string CorrelationId, string? ErrorCode, bool ConfirmedChange)
{
    /// <summary>Sem o identificador do ator.</summary>
    public override string ToString() => $"AdminAuditEvent({EventId}, {Operation}, {Result})";
}

/// <summary>
/// Filtros da consulta. Todos opcionais e combinados com E; comparação exata (sem pesquisa textual). O ator exige <c>ActorIssuer</c> e <c>ActorSubject</c> juntos.
/// <c>From</c> é inclusivo e <c>Through</c> é inclusivo, ambos em UTC.
/// </summary>
public sealed record AdminAuditQuery(Guid? PersonId, string? ActorIssuer, string? ActorSubject, AdminAuditOperation? Operation, AdminAuditResult? Result,
    DateTimeOffset? From, DateTimeOffset? Through, int Page, int PageSize)
{
    public const int MaxPageSize = 100;

    public const int MaxPage = 100_000;

    public const int MaxIdentifierLength = 256;

    /// <summary>Intervalo máximo quando <c>From</c> e <c>Through</c> são informados.</summary>
    public static readonly TimeSpan MaxSpan = TimeSpan.FromDays(366);

    public static readonly DateTimeOffset MinDate = new(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static readonly Regex Safe = new("^[\\x21-\\x7E]{1,256}\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Verifica limites e formatos (a API valida antes; o leitor valida de novo).</summary>
    public bool IsValid()
        => Page is >= 1 and <= MaxPage && PageSize is >= 1 and <= MaxPageSize
           && (PersonId is null || PersonId != Guid.Empty)
           && (ActorIssuer is null) == (ActorSubject is null)
           && (ActorIssuer is null || (Safe.IsMatch(ActorIssuer) && Safe.IsMatch(ActorSubject!)))
           && (Operation is null || Enum.IsDefined(Operation.Value))
           && (Result is null || Enum.IsDefined(Result.Value))
           && (From is null || (From.Value.Offset == TimeSpan.Zero && From.Value >= MinDate))
           && (Through is null || (Through.Value.Offset == TimeSpan.Zero && Through.Value >= MinDate))
           && (From is null || Through is null || (From.Value <= Through.Value && Through.Value - From.Value <= MaxSpan));

    /// <summary>Sem os valores dos filtros (podem identificar administradores ou pessoas).</summary>
    public override string ToString() => $"AdminAuditQuery(page {Page}, size {PageSize})";
}

public sealed record AdminAuditListResult(AdminReadOutcome Outcome, IReadOnlyList<AdminAuditEvent> Items, long TotalCount);

/// <summary>Leitura administrativa do histórico de auditoria (somente leitura, sem relação com o escritor).</summary>
public interface IAdminAuditReader
{
    Task<AdminAuditListResult> ListAsync(AdminAuditQuery query, CancellationToken cancellationToken = default);
}

/// <summary>
/// Lê SOMENTE a visão <c>identity.admin_audit_events_for_read</c>: o papel <c>agw_api_ro</c> tem SELECT nela e nenhum na tabela original. Uma única
/// instrução SQL devolve a contagem e a página (mesmo snapshot), inclusive quando a página está vazia. Filtros por parâmetro; ordenação fixa
/// (<c>occurred_at</c> decrescente, <c>event_id</c> crescente); nunca interpola valor do cliente.
/// </summary>
public sealed class AdminAuditReader(NpgsqlDataSource dataSource) : IAdminAuditReader
{
    private const string Sql =
        """
        WITH f AS (
            SELECT event_id, occurred_at, actor_issuer, actor_subject, person_id, operation, result, correlation_id, error_code, confirmed_change
              FROM identity.admin_audit_events_for_read
             WHERE (@person IS NULL OR person_id = @person)
               AND (@issuer IS NULL OR (actor_issuer = @issuer AND actor_subject = @subject))
               AND (@op IS NULL OR operation = @op)
               AND (@res IS NULL OR result = @res)
               AND (@from IS NULL OR occurred_at >= @from)
               AND (@through IS NULL OR occurred_at <= @through)
        ), c AS (SELECT count(*) AS total FROM f)
        SELECT c.total, p.event_id, p.occurred_at, p.actor_issuer, p.actor_subject, p.person_id, p.operation, p.result, p.correlation_id, p.error_code, p.confirmed_change
          FROM c
          LEFT JOIN (SELECT * FROM f ORDER BY occurred_at DESC, event_id ASC LIMIT @limit OFFSET @offset) p ON true
         ORDER BY p.occurred_at DESC NULLS LAST, p.event_id ASC
        """;

    public async Task<AdminAuditListResult> ListAsync(AdminAuditQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (!query.IsValid()) return new AdminAuditListResult(AdminReadOutcome.Invalid, [], 0);
        try
        {
            await using var cmd = dataSource.CreateCommand(Sql);
            cmd.Parameters.Add(new NpgsqlParameter("person", NpgsqlTypes.NpgsqlDbType.Uuid) { Value = (object?)query.PersonId ?? DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter("issuer", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)query.ActorIssuer ?? DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter("subject", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)query.ActorSubject ?? DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter("op", NpgsqlTypes.NpgsqlDbType.Text) { Value = query.Operation is { } o ? o.ToString() : DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter("res", NpgsqlTypes.NpgsqlDbType.Text) { Value = query.Result is { } r ? r.ToString() : DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter("from", NpgsqlTypes.NpgsqlDbType.TimestampTz) { Value = query.From is { } f ? f.UtcDateTime : DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter("through", NpgsqlTypes.NpgsqlDbType.TimestampTz) { Value = query.Through is { } t ? t.UtcDateTime : DBNull.Value });
            cmd.Parameters.AddWithValue("limit", query.PageSize);
            cmd.Parameters.AddWithValue("offset", (query.Page - 1) * query.PageSize);
            await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
            long total = 0;
            var items = new List<AdminAuditEvent>();
            while (await reader.ReadAsync(cancellationToken))
            {
                total = reader.GetInt64(0);
                if (reader.IsDBNull(1)) continue; // contagem sem itens (página vazia)
                items.Add(new AdminAuditEvent(reader.GetGuid(1), reader.GetFieldValue<DateTimeOffset>(2), reader.GetString(3), reader.GetString(4), reader.IsDBNull(5) ? null : reader.GetGuid(5),
                    reader.GetString(6), reader.GetString(7), reader.GetString(8), reader.IsDBNull(9) ? null : reader.GetString(9), reader.GetBoolean(10)));
            }

            return new AdminAuditListResult(AdminReadOutcome.Found, items, total);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return new AdminAuditListResult(AdminReadOutcome.Unavailable, [], 0);
        }
    }
}
