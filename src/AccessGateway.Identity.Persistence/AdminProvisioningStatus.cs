using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>
/// Estado GERAL do provisionamento de uma identidade, derivado SOMENTE da outbox (nunca do LLDAP/Authelia). Valores estáveis.
/// </summary>
public enum AdminProvisioningState
{
    /// <summary>Nenhuma operação registrada para a identidade.</summary>
    NotProvisioned,

    /// <summary>Há operação aguardando processamento (e nenhuma em estado pior).</summary>
    Pending,

    /// <summary>Há operação em processamento pelo worker.</summary>
    Processing,

    /// <summary>Todas as operações concluíram E a mais recente cobre a versão atual da identidade.</summary>
    Synchronized,

    /// <summary>Há operação falhada (confirmada como não aplicada) que bloqueia as seguintes até decisão.</summary>
    Failed,

    /// <summary>Há operação com resultado externo desconhecido: precisa de reconciliação antes de qualquer repetição.</summary>
    ReconciliationRequired,

    /// <summary>Todas as operações concluíram, mas nenhuma cobre a versão atual da identidade: não há prova de sincronização.</summary>
    OutOfSync,
}

/// <summary>Uma linha da visão (sem posse, sem erro, sem identificador de operação).</summary>
public sealed record AdminProvisioningOperation(long Sequence, string Kind, string State, long IdentityVersion, DateTimeOffset UpdatedAt);

/// <summary>Resumo para apresentação. Sem CPF, dados pessoais, posse, tokens nem códigos de erro.</summary>
public sealed record AdminProvisioningSummary(
    Guid PersonId,
    long IdentityVersion,
    AdminProvisioningState OverallStatus,
    string? LastOperationType,
    string? LastOperationStatus,
    DateTimeOffset? LastOperationAt,
    int PendingCount,
    int ProcessingCount,
    int FailedCount,
    int ReconciliationRequiredCount,
    long? LastSucceededIdentityVersion)
{
    /// <summary>
    /// Regras determinísticas (precedência do pior para o melhor): ReconciliationRequired &gt; Failed &gt; Processing &gt; Pending; sem pendências, é
    /// Synchronized só se a operação concluída de MAIOR identity_version cobre a versão atual; caso contrário OutOfSync. Sem operações: NotProvisioned.
    /// Uma operação Succeeded antiga nunca prova que a versão atual foi sincronizada.
    /// </summary>
    public static AdminProvisioningSummary Classify(Guid personId, long identityVersion, IReadOnlyList<AdminProvisioningOperation> operations)
    {
        ArgumentNullException.ThrowIfNull(operations);
        var ordered = operations.OrderBy(o => o.Sequence).ToList();
        var pending = ordered.Count(o => o.State == "Pending");
        var processing = ordered.Count(o => o.State == "Processing");
        var failed = ordered.Count(o => o.State == "Failed");
        var rr = ordered.Count(o => o.State == "ReconciliationRequired");
        long? lastSucceeded = ordered.Where(o => o.State == "Succeeded").Select(o => (long?)o.IdentityVersion).DefaultIfEmpty(null).Max();
        var state = ordered.Count == 0 ? AdminProvisioningState.NotProvisioned
            : rr > 0 ? AdminProvisioningState.ReconciliationRequired
            : failed > 0 ? AdminProvisioningState.Failed
            : processing > 0 ? AdminProvisioningState.Processing
            : pending > 0 ? AdminProvisioningState.Pending
            : lastSucceeded >= identityVersion ? AdminProvisioningState.Synchronized
            : AdminProvisioningState.OutOfSync;
        var last = ordered.Count == 0 ? null : ordered[^1];
        return new AdminProvisioningSummary(personId, identityVersion, state, last?.Kind, last?.State, last?.UpdatedAt, pending, processing, failed, rr, lastSucceeded);
    }

    public override string ToString() => $"AdminProvisioningSummary({PersonId}, v{IdentityVersion}, {OverallStatus})";
}

public readonly record struct AdminProvisioningResult(AdminReadOutcome Outcome, AdminProvisioningSummary? Summary);

public sealed partial class AdminIdentityReader
{
    /// <summary>
    /// Estado de provisionamento da identidade, em UMA instrução SQL (um único snapshot: versão da identidade e operações nunca se contradizem durante
    /// alterações concorrentes), lendo SOMENTE as visões <c>identities_for_admin_read</c> e <c>provisioning_status_for_admin_read</c>.
    /// </summary>
    public async Task<AdminProvisioningResult> GetProvisioningAsync(Guid personId, CancellationToken cancellationToken = default)
    {
        try
        {
            await using var cmd = dataSource.CreateCommand(
                """
                SELECT i.version, o.sequence, o.kind, o.state, o.identity_version, o.updated_at
                  FROM identity.identities_for_admin_read i
                  LEFT JOIN identity.provisioning_status_for_admin_read o ON o.person_id = i.id
                 WHERE i.id = @id
                 ORDER BY o.sequence
                """);
            cmd.Parameters.AddWithValue("id", personId);
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken);
            long? version = null;
            var ops = new List<AdminProvisioningOperation>();
            while (await r.ReadAsync(cancellationToken))
            {
                version = r.GetInt64(0);
                if (!r.IsDBNull(1)) ops.Add(new AdminProvisioningOperation(r.GetInt64(1), r.GetString(2), r.GetString(3), r.GetInt64(4), r.GetFieldValue<DateTimeOffset>(5)));
            }

            return version is null
                ? new AdminProvisioningResult(AdminReadOutcome.NotFound, null)
                : new AdminProvisioningResult(AdminReadOutcome.Found, AdminProvisioningSummary.Classify(personId, version.Value, ops));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return new AdminProvisioningResult(AdminReadOutcome.Unavailable, null);
        }
    }
}
