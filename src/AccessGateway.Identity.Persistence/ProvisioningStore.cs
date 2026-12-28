using System.Text.RegularExpressions;
using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>O que a operação faz no diretório. Nenhum tipo carrega dados: os dados atuais vêm da identidade (<c>PersonId</c>) quando a operação for executada.</summary>
public enum ProvisioningKind
{
    CreateUser,
    UpdateUser,
    SetAccessState,
}

/// <summary>
/// Pending → Processing → Succeeded | Failed | ReconciliationRequired; ReconciliationRequired → Pending | Succeeded; Failed → Pending.
/// Succeeded é terminal. Processing nunca volta sozinho para Pending: o resultado externo pode ter ocorrido.
/// </summary>
public enum ProvisioningState
{
    Pending,
    Processing,
    Succeeded,
    Failed,
    ReconciliationRequired,
}

/// <summary>Resultado da reconciliação com o diretório, apurado por quem consultou o LLDAP (fora deste módulo).</summary>
public enum ReconciliationOutcome
{
    /// <summary>O diretório já reflete a operação: conclui como Succeeded.</summary>
    Applied,

    /// <summary>Comprovadamente não aplicada: volta a Pending e pode ser repetida.</summary>
    NotApplied,
}

public enum ProvisioningError
{
    None,
    UnknownPerson,
    NotFound,

    /// <summary>O mesmo identificador de operação já existe para outra pessoa ou outro tipo.</summary>
    IdempotencyConflict,
    InvalidTransition,

    /// <summary>A concessão não é mais a vigente (expirou e foi recuperada, ou a operação já mudou).</summary>
    LeaseLost,
    VersionConflict,

    /// <summary>Só códigos curtos (<c>[A-Za-z][A-Za-z0-9_.-]{0,63}</c>) são aceitos como erro: nunca texto livre.</summary>
    InvalidErrorCode,
}

/// <summary>Linha da fila de provisionamento. Sem CPF, senha, token, e-mail ou nome.</summary>
public sealed record ProvisioningOperation(
    Guid OperationId,
    Guid PersonId,
    ProvisioningKind Kind,
    ProvisioningState State,
    long Sequence,
    int Attempts,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    DateTimeOffset NextAttemptAt,
    DateTimeOffset? LeaseExpiresAt,
    string? LastErrorCode,
    long Version,
    long IdentityVersion);

/// <summary>Posse temporária e exclusiva de uma operação. O token é o que autoriza concluí-la.</summary>
public sealed record ProvisioningLease(ProvisioningOperation Operation, Guid Token)
{
    public override string ToString() => $"ProvisioningLease({Operation.OperationId})";
}

public sealed record EnqueueOutcome(ProvisioningOperation Operation, bool Created);

public sealed class ProvisioningResult<T>
{
    private readonly T? _value;

    private ProvisioningResult(T? value, ProvisioningError error)
    {
        _value = value;
        Error = error;
    }

    public ProvisioningError Error { get; }

    public bool Succeeded => Error == ProvisioningError.None;

    public T Value => Succeeded ? _value! : throw new InvalidOperationException($"Falha: {Error}.");

    internal static ProvisioningResult<T> Ok(T value) => new(value, ProvisioningError.None);

    internal static ProvisioningResult<T> Fail(ProvisioningError error) => new(default, error);

    public override string ToString() => Succeeded ? "Ok" : $"Falha({Error})";
}

/// <summary>
/// Controle durável do provisionamento no LLDAP (fila transacional no PostgreSQL). Este módulo NÃO fala com o diretório e NÃO executa nada:
/// ele só registra intenções e estados. Quem executar (futuro worker) usa a concessão (lease) para ter exclusividade e só marca
/// Succeeded depois de confirmar o resultado externo.
/// </summary>
public sealed partial class ProvisioningStore(NpgsqlDataSource dataSource)
{
    private const string Columns = "operation_id, person_id, kind, state, sequence, attempts, created_at, updated_at, next_attempt_at, lease_expires_at, last_error_code, version, identity_version";

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9_.-]{0,63}$")]
    private static partial Regex ErrorCodePattern();

    /// <summary>
    /// Registra a intenção numa transação própria. Idempotente por <paramref name="operationId"/>: repetir com a mesma pessoa e tipo devolve a
    /// operação existente (<c>Created=false</c>); com outra pessoa/tipo, <see cref="ProvisioningError.IdempotencyConflict"/>.
    /// </summary>
    public async Task<ProvisioningResult<EnqueueOutcome>> EnqueueAsync(Guid operationId, Guid personId, ProvisioningKind kind, CancellationToken cancellationToken = default)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var tx = await connection.BeginTransactionAsync(cancellationToken);
        var result = await EnqueueAsync(tx, operationId, personId, kind, cancellationToken);
        if (result.Succeeded) await tx.CommitAsync(cancellationToken);
        else await tx.RollbackAsync(cancellationToken);
        return result;
    }

    /// <summary>
    /// Registra a intenção NA TRANSAÇÃO DO CHAMADOR: ela só existe se a mudança de identidade feita na mesma transação for confirmada, e some junto
    /// se houver rollback. A linha da identidade é travada (FOR NO KEY UPDATE) para que a ordem de <c>sequence</c> de uma pessoa seja a ordem de commit.
    /// </summary>
    public static async Task<ProvisioningResult<EnqueueOutcome>> EnqueueAsync(NpgsqlTransaction transaction, Guid operationId, Guid personId, ProvisioningKind kind, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        var connection = transaction.Connection ?? throw new ArgumentException("Transação sem conexão.", nameof(transaction));

        long identityVersion;
        await using (var lockCmd = new NpgsqlCommand("SELECT version FROM identity.identities WHERE id = @p FOR NO KEY UPDATE", connection, transaction))
        {
            lockCmd.Parameters.AddWithValue("p", personId);
            if (await lockCmd.ExecuteScalarAsync(cancellationToken) is not long v) return ProvisioningResult<EnqueueOutcome>.Fail(ProvisioningError.UnknownPerson);
            identityVersion = v; // dentro da transação: já é a versão resultante da mudança feita nela
        }

        await using (var insert = new NpgsqlCommand(
                         $"INSERT INTO identity.provisioning_operations (operation_id, person_id, kind, state, identity_version) VALUES (@o, @p, @k, 'Pending', @iv) ON CONFLICT (operation_id) DO NOTHING RETURNING {Columns}",
                         connection, transaction))
        {
            insert.Parameters.AddWithValue("o", operationId);
            insert.Parameters.AddWithValue("p", personId);
            insert.Parameters.AddWithValue("k", kind.ToString());
            insert.Parameters.AddWithValue("iv", identityVersion);
            await using var reader = await insert.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken)) return ProvisioningResult<EnqueueOutcome>.Ok(new EnqueueOutcome(Read(reader), true));
        }

        var existing = await QueryOneAsync(connection, transaction, "operation_id = @o", [("o", operationId)], cancellationToken);
        if (existing is null) return ProvisioningResult<EnqueueOutcome>.Fail(ProvisioningError.NotFound);
        return existing.PersonId == personId && existing.Kind == kind
            ? ProvisioningResult<EnqueueOutcome>.Ok(new EnqueueOutcome(existing, false))
            : ProvisioningResult<EnqueueOutcome>.Fail(ProvisioningError.IdempotencyConflict);
    }

    public async Task<ProvisioningOperation?> GetAsync(Guid operationId, CancellationToken cancellationToken = default)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        return await QueryOneAsync(connection, null, "operation_id = @o", [("o", operationId)], cancellationToken);
    }

    /// <summary>Operações da pessoa na ordem em que devem ser executadas.</summary>
    public async Task<IReadOnlyList<ProvisioningOperation>> ListForPersonAsync(Guid personId, CancellationToken cancellationToken = default)
        => await QueryManyAsync("person_id = @p ORDER BY sequence", [("p", personId)], cancellationToken);

    /// <summary>Operações num estado (ex.: ReconciliationRequired), da mais antiga para a mais nova.</summary>
    public async Task<IReadOnlyList<ProvisioningOperation>> ListByStateAsync(ProvisioningState state, int limit = 100, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        return await QueryManyAsync("state = @s ORDER BY sequence LIMIT @l", [("s", state.ToString()), ("l", Math.Min(limit, 1000))], cancellationToken);
    }

    /// <summary>
    /// Adquire, de forma atômica e exclusiva, a próxima operação executável: Pending, vencida (<c>next_attempt_at</c>) e SEM operação anterior da
    /// mesma pessoa que ainda não tenha concluído (Pending, Processing, Failed ou ReconciliationRequired bloqueiam as seguintes).
    /// Devolve <c>null</c> se não houver nada executável. Incrementa as tentativas.
    /// </summary>
    public async Task<ProvisioningLease?> AcquireNextAsync(TimeSpan leaseDuration, CancellationToken cancellationToken = default)
    {
        if (leaseDuration <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(leaseDuration));
        var token = Guid.NewGuid();
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var cmd = new NpgsqlCommand(
            $"""
             UPDATE identity.provisioning_operations o
                SET state = 'Processing', attempts = o.attempts + 1, lease_token = @t, lease_expires_at = now() + make_interval(secs => @s)
              WHERE o.state = 'Pending' AND o.operation_id = (
                    SELECT c.operation_id FROM identity.provisioning_operations c
                     WHERE c.state = 'Pending' AND c.next_attempt_at <= now()
                       AND NOT EXISTS (SELECT 1 FROM identity.provisioning_operations e
                                        WHERE e.person_id = c.person_id AND e.sequence < c.sequence AND e.state <> 'Succeeded')
                     ORDER BY c.next_attempt_at, c.sequence
                     LIMIT 1
                       FOR UPDATE SKIP LOCKED)
              RETURNING {Columns}
             """, connection);
        cmd.Parameters.AddWithValue("t", token);
        cmd.Parameters.AddWithValue("s", leaseDuration.TotalSeconds);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? new ProvisioningLease(Read(reader), token) : null;
    }

    /// <summary>Confirma o sucesso. Só chame DEPOIS de confirmar o resultado externo. Aceita concessão vencida desde que ainda vigente (não recuperada).</summary>
    public Task<ProvisioningResult<ProvisioningOperation>> CompleteAsync(ProvisioningLease lease, CancellationToken cancellationToken = default)
        => FinishAsync(lease, "state = 'Succeeded', last_error_code = NULL", null, null, cancellationToken);

    /// <summary>Falha CONFIRMADA como não aplicada: volta a ser tentada após <paramref name="retryAfter"/> (Failed → Pending por <see cref="RequeueAsync"/>).</summary>
    public Task<ProvisioningResult<ProvisioningOperation>> FailAsync(ProvisioningLease lease, string errorCode, TimeSpan retryAfter, CancellationToken cancellationToken = default)
        => FinishAsync(lease, "state = 'Failed', last_error_code = @c, next_attempt_at = now() + make_interval(secs => @r)", errorCode, retryAfter, cancellationToken);

    /// <summary>Resultado externo DESCONHECIDO (timeout, conexão perdida, resposta ambígua): nunca repetir antes de reconciliar.</summary>
    public Task<ProvisioningResult<ProvisioningOperation>> MarkUnknownAsync(ProvisioningLease lease, string errorCode, CancellationToken cancellationToken = default)
        => FinishAsync(lease, "state = 'ReconciliationRequired', last_error_code = @c", errorCode, null, cancellationToken);

    /// <summary>
    /// Recupera operações interrompidas: Processing com concessão vencida vira ReconciliationRequired (NUNCA Pending, pois o efeito externo pode ter
    /// ocorrido). Concessões antigas deixam de valer.
    /// </summary>
    public async Task<IReadOnlyList<ProvisioningOperation>> RecoverExpiredAsync(CancellationToken cancellationToken = default)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var cmd = new NpgsqlCommand(
            $"UPDATE identity.provisioning_operations SET state = 'ReconciliationRequired', lease_token = NULL, lease_expires_at = NULL, last_error_code = 'LeaseExpired' WHERE state = 'Processing' AND lease_expires_at < now() RETURNING {Columns}",
            connection);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        var list = new List<ProvisioningOperation>();
        while (await reader.ReadAsync(cancellationToken)) list.Add(Read(reader));
        return list;
    }

    /// <summary>Aplica o resultado da reconciliação (apurado no diretório) a uma operação em ReconciliationRequired.</summary>
    public async Task<ProvisioningResult<ProvisioningOperation>> ResolveReconciliationAsync(Guid operationId, long expectedVersion, ReconciliationOutcome outcome, CancellationToken cancellationToken = default)
    {
        var set = outcome == ReconciliationOutcome.Applied
            ? "state = 'Succeeded', last_error_code = NULL"
            : "state = 'Pending', last_error_code = NULL, next_attempt_at = now()";
        return await TransitionAsync(operationId, expectedVersion, "ReconciliationRequired", set, null, cancellationToken);
    }

    /// <summary>Failed → Pending (nova tentativa), após <paramref name="delay"/>. Só para falhas confirmadas como não aplicadas.</summary>
    public async Task<ProvisioningResult<ProvisioningOperation>> RequeueAsync(Guid operationId, long expectedVersion, TimeSpan delay, CancellationToken cancellationToken = default)
        => await TransitionAsync(operationId, expectedVersion, "Failed", "state = 'Pending', next_attempt_at = now() + make_interval(secs => @r)", delay, cancellationToken);

    private async Task<ProvisioningResult<ProvisioningOperation>> FinishAsync(ProvisioningLease lease, string set, string? errorCode, TimeSpan? retryAfter, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(lease);
        if (errorCode is not null && !ErrorCodePattern().IsMatch(errorCode)) return ProvisioningResult<ProvisioningOperation>.Fail(ProvisioningError.InvalidErrorCode);
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var cmd = new NpgsqlCommand(
            $"UPDATE identity.provisioning_operations SET {set}, lease_token = NULL, lease_expires_at = NULL WHERE operation_id = @o AND lease_token = @t AND state = 'Processing' RETURNING {Columns}",
            connection);
        cmd.Parameters.AddWithValue("o", lease.Operation.OperationId);
        cmd.Parameters.AddWithValue("t", lease.Token);
        if (errorCode is not null) cmd.Parameters.AddWithValue("c", errorCode);
        if (retryAfter is not null) cmd.Parameters.AddWithValue("r", Math.Max(0, retryAfter.Value.TotalSeconds));
        await using (var reader = await cmd.ExecuteReaderAsync(cancellationToken))
        {
            if (await reader.ReadAsync(cancellationToken)) return ProvisioningResult<ProvisioningOperation>.Ok(Read(reader));
        }

        var current = await QueryOneAsync(connection, null, "operation_id = @o", [("o", lease.Operation.OperationId)], cancellationToken);
        return ProvisioningResult<ProvisioningOperation>.Fail(current is null ? ProvisioningError.NotFound : ProvisioningError.LeaseLost);
    }

    private async Task<ProvisioningResult<ProvisioningOperation>> TransitionAsync(Guid operationId, long expectedVersion, string fromState, string set, TimeSpan? delay, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var cmd = new NpgsqlCommand(
            $"UPDATE identity.provisioning_operations SET {set} WHERE operation_id = @o AND version = @v AND state = @f RETURNING {Columns}", connection);
        cmd.Parameters.AddWithValue("o", operationId);
        cmd.Parameters.AddWithValue("v", expectedVersion);
        cmd.Parameters.AddWithValue("f", fromState);
        if (delay is not null) cmd.Parameters.AddWithValue("r", Math.Max(0, delay.Value.TotalSeconds));
        await using (var reader = await cmd.ExecuteReaderAsync(cancellationToken))
        {
            if (await reader.ReadAsync(cancellationToken)) return ProvisioningResult<ProvisioningOperation>.Ok(Read(reader));
        }

        var current = await QueryOneAsync(connection, null, "operation_id = @o", [("o", operationId)], cancellationToken);
        if (current is null) return ProvisioningResult<ProvisioningOperation>.Fail(ProvisioningError.NotFound);
        return ProvisioningResult<ProvisioningOperation>.Fail(current.State.ToString() != fromState ? ProvisioningError.InvalidTransition : ProvisioningError.VersionConflict);
    }

    private async Task<IReadOnlyList<ProvisioningOperation>> QueryManyAsync(string where, (string, object)[] args, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var cmd = new NpgsqlCommand($"SELECT {Columns} FROM identity.provisioning_operations WHERE {where}", connection);
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        var list = new List<ProvisioningOperation>();
        while (await reader.ReadAsync(cancellationToken)) list.Add(Read(reader));
        return list;
    }

    private static async Task<ProvisioningOperation?> QueryOneAsync(NpgsqlConnection connection, NpgsqlTransaction? tx, string where, (string, object)[] args, CancellationToken cancellationToken)
    {
        await using var cmd = new NpgsqlCommand($"SELECT {Columns} FROM identity.provisioning_operations WHERE {where}", connection, tx);
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v);
        await using var reader = await cmd.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? Read(reader) : null;
    }

    private static ProvisioningOperation Read(NpgsqlDataReader r) => new(
        r.GetGuid(0),
        r.GetGuid(1),
        Enum.Parse<ProvisioningKind>(r.GetString(2)),
        Enum.Parse<ProvisioningState>(r.GetString(3)),
        r.GetInt64(4),
        r.GetInt32(5),
        r.GetFieldValue<DateTimeOffset>(6),
        r.GetFieldValue<DateTimeOffset>(7),
        r.GetFieldValue<DateTimeOffset>(8),
        r.IsDBNull(9) ? null : r.GetFieldValue<DateTimeOffset>(9),
        r.IsDBNull(10) ? null : r.GetString(10),
        r.GetInt64(11),
        r.GetInt64(12));
}

/// <summary>Intenção de provisionamento a registrar junto com a mudança de identidade (mesma transação). O identificador deve ser estável por intenção.</summary>
public sealed record ProvisioningIntent(Guid OperationId, ProvisioningKind Kind);
