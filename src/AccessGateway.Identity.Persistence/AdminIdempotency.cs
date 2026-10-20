using System.Security.Cryptography;
using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>
/// Idempotência do cadastro administrativo. Os três valores são HMAC-SHA256 calculados pela borda com uma chave PRÓPRIA (nunca a do CPF): o identificador da
/// chave (vinculado a endpoint + ator + <c>Idempotency-Key</c>), a impressão da requisição (método, endpoint, ator e conteúdo semântico normalizado pelo domínio)
/// e o identificador do ator. Nada reversível: nem a chave do cliente, nem o corpo, nem o CPF ou seu HMAC de domínio chegam ao banco.
/// </summary>
public sealed class AdminIdempotency
{
    public const int Length = 32;

    public AdminIdempotency(byte[] keyId, byte[] fingerprint, byte[] actorId)
    {
        if (keyId is not { Length: Length } || fingerprint is not { Length: Length } || actorId is not { Length: Length }) throw new ArgumentException("Os identificadores de idempotência têm 32 bytes.");
        KeyId = keyId.ToArray();
        Fingerprint = fingerprint.ToArray();
        ActorId = actorId.ToArray();
    }

    public byte[] KeyId { get; }

    public byte[] Fingerprint { get; }

    public byte[] ActorId { get; }

    public override string ToString() => "AdminIdempotency(***)";
}

public enum IdempotencyStatus
{
    /// <summary>Nenhum resultado confirmado para esta chave.</summary>
    NotFound,

    /// <summary>Já existe resultado confirmado para a mesma chave E a mesma requisição (reenvio legítimo).</summary>
    SameRequest,

    /// <summary>Já existe resultado confirmado para a mesma chave com requisição DIFERENTE (reutilização indevida).</summary>
    DifferentRequest,
}

public readonly record struct IdempotencyLookup(IdempotencyStatus Status, Guid? PersonId);

/// <summary>
/// Acesso à tabela de idempotência. O papel da API tem INSERT e SELECT (sem UPDATE, DELETE ou TRUNCATE). Uma linha só existe depois de confirmada junto com a
/// identidade, a reserva, a outbox e a auditoria (mesma transação); não há linhas "em andamento" persistidas.
/// </summary>
public sealed class AdminIdempotencyStore(NpgsqlDataSource dataSource)
{
    private const string Select = "SELECT request_fingerprint, person_id FROM identity.admin_idempotency_keys WHERE key_id = @k";

    /// <summary>Consulta o resultado confirmado. Falhas de armazenamento propagam como exceção (não viram "não encontrado").</summary>
    public async Task<IdempotencyLookup> LookupAsync(AdminIdempotency idempotency, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(idempotency);
        await using var cmd = dataSource.CreateCommand(Select);
        cmd.Parameters.AddWithValue("k", idempotency.KeyId);
        return await ReadAsync(cmd, idempotency, cancellationToken);
    }

    /// <summary>
    /// Dentro da transação da criação, ANTES da identidade: reivindica a chave (<c>ON CONFLICT DO NOTHING</c>). Se outra transação com a mesma chave ainda está
    /// aberta, o PostgreSQL espera o desfecho dela (índice único): só uma executa; a outra vê o resultado confirmado. Devolve <c>null</c> se a chave foi
    /// reivindicada; caso contrário, o resultado já existente.
    /// </summary>
    internal static async Task<IdempotencyLookup?> ClaimAsync(NpgsqlTransaction transaction, AdminIdempotency idempotency, Guid personId, CancellationToken ct)
    {
        await using (var insert = new NpgsqlCommand(
                         "INSERT INTO identity.admin_idempotency_keys (key_id, request_fingerprint, actor_id, person_id, operation, state, created_at, completed_at) "
                         + "VALUES (@k, @f, @a, @p, 'CreateUser', 'Completed', now(), now()) ON CONFLICT (key_id) DO NOTHING", transaction.Connection, transaction))
        {
            insert.Parameters.AddWithValue("k", idempotency.KeyId);
            insert.Parameters.AddWithValue("f", idempotency.Fingerprint);
            insert.Parameters.AddWithValue("a", idempotency.ActorId);
            insert.Parameters.AddWithValue("p", personId);
            if (await insert.ExecuteNonQueryAsync(ct) == 1) return null;
        }

        await using var select = new NpgsqlCommand(Select, transaction.Connection, transaction);
        select.Parameters.AddWithValue("k", idempotency.KeyId);
        return await ReadAsync(select, idempotency, ct);
    }

    private static async Task<IdempotencyLookup> ReadAsync(NpgsqlCommand cmd, AdminIdempotency idempotency, CancellationToken ct)
    {
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return new IdempotencyLookup(IdempotencyStatus.NotFound, null);
        var stored = (byte[])r[0];
        return new IdempotencyLookup(CryptographicOperations.FixedTimeEquals(stored, idempotency.Fingerprint) ? IdempotencyStatus.SameRequest : IdempotencyStatus.DifferentRequest, r.GetGuid(1));
    }
}
