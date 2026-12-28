using Npgsql;

namespace AccessGateway.Identity.Persistence;

public enum InvitationStatus
{
    Pending,
    Expired,
    Revoked,
    Consumed,
}

/// <summary>Convite a criar. O token em claro NUNCA chega aqui: só o hash SHA-256 de 32 bytes do token aleatório de 256 bits.</summary>
public sealed record NewInvitation(string Email, byte[] TokenHash, int ValidityHours)
{
    public override string ToString() => "NewInvitation(***)";
}

public enum InvitationCreateOutcome
{
    Created,

    /// <summary>Já existe identidade com este e-mail (regra de unicidade existente).</summary>
    IdentityExists,

    /// <summary>Já existe convite ATIVO (não consumido, não revogado, não expirado) para este e-mail.</summary>
    PendingExists,

    /// <summary>Limite de convites criados para o mesmo e-mail nas últimas 24 horas.</summary>
    LimitReached,
}

public sealed record InvitationCreateResult(InvitationCreateOutcome Outcome, Guid? InvitationId, DateTimeOffset? CreatedAt, DateTimeOffset? ExpiresAt);

/// <summary>
/// Criação de convites. Numa única transação: serializa por e-mail (<c>pg_advisory_xact_lock</c>, no banco, não em memória), confere identidade existente, convite ativo e
/// limite diário, insere o convite (só o hash do token; datas pelo relógio do banco) e grava o evento de auditoria — tudo ou nada. O papel da API tem INSERT e SELECT das
/// colunas NÃO sensíveis (sem <c>token_hash</c>), sem UPDATE/DELETE.
/// </summary>
public sealed class InvitationStore(NpgsqlDataSource dataSource)
{
    public async Task<InvitationCreateResult> CreateAsync(NewInvitation invitation, AdminAuditEntry audit, string issuer, string subject, int maxPerEmailPerDay, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(invitation);
        ArgumentNullException.ThrowIfNull(audit);
        if (invitation.TokenHash is not { Length: 32 } || invitation.ValidityHours < 1 || maxPerEmailPerDay < 1) throw new ArgumentException("Convite inválido.");
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await using (var lockCmd = new NpgsqlCommand("SELECT pg_advisory_xact_lock(hashtextextended(@k, 0))", conn, tx))
        {
            lockCmd.Parameters.AddWithValue("k", "agw-invitation:" + invitation.Email);
            await lockCmd.ExecuteNonQueryAsync(ct);
        }

        async Task<bool> Exists(string sql)
        {
            await using var cmd = new NpgsqlCommand(sql, conn, tx);
            cmd.Parameters.AddWithValue("e", invitation.Email);
            return await cmd.ExecuteScalarAsync(ct) is not null;
        }

        if (await Exists("SELECT 1 FROM identity.identities WHERE email = @e")) return await Rejected(tx, InvitationCreateOutcome.IdentityExists, ct);
        if (await Exists("SELECT 1 FROM identity.invitations WHERE email = @e AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now()")) return await Rejected(tx, InvitationCreateOutcome.PendingExists, ct);
        await using (var count = new NpgsqlCommand("SELECT count(*) FROM identity.invitations WHERE email = @e AND created_at > now() - interval '24 hours'", conn, tx))
        {
            count.Parameters.AddWithValue("e", invitation.Email);
            if ((long)(await count.ExecuteScalarAsync(ct))! >= maxPerEmailPerDay) return await Rejected(tx, InvitationCreateOutcome.LimitReached, ct);
        }

        var id = Guid.NewGuid();
        DateTimeOffset created, expires;
        await using (var insert = new NpgsqlCommand(
                         "INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at) "
                         + "VALUES (@id, @e, @h, @iss, @sub, now(), now() + make_interval(hours => @hours)) RETURNING created_at, expires_at", conn, tx))
        {
            insert.Parameters.AddWithValue("id", id);
            insert.Parameters.AddWithValue("e", invitation.Email);
            insert.Parameters.AddWithValue("h", invitation.TokenHash);
            insert.Parameters.AddWithValue("iss", issuer);
            insert.Parameters.AddWithValue("sub", subject);
            insert.Parameters.AddWithValue("hours", invitation.ValidityHours);
            await using var r = await insert.ExecuteReaderAsync(ct);
            await r.ReadAsync(ct);
            created = r.GetFieldValue<DateTimeOffset>(0);
            expires = r.GetFieldValue<DateTimeOffset>(1);
        }

        await AdminAuditWriter.InsertConfirmedAsync(tx, audit, null, ct); // mesma transação: sem o evento, o convite não existe
        await tx.CommitAsync(ct);
        return new InvitationCreateResult(InvitationCreateOutcome.Created, id, created, expires);
    }

    /// <summary>
    /// Revogação (T09.7.5) numa transação: trava a linha do convite (<c>FOR UPDATE</c>), o que exclui, no PostgreSQL, a aceitação e outra revogação simultâneas: quem trava
    /// primeiro decide, e o outro reavalia o estado já confirmado. Só um convite PENDENTE vira revogado, junto do evento de auditoria; os demais estados não alteram nada.
    /// </summary>
    public async Task<InvitationRevokeResult> RevokeAsync(Guid invitationId, AdminAuditEntry audit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(audit);
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        bool consumed, expired;
        DateTimeOffset? revokedAt;
        await using (var sel = new NpgsqlCommand("SELECT consumed_at IS NOT NULL, revoked_at, expires_at <= now() FROM identity.invitations WHERE invitation_id = @id FOR UPDATE", conn, tx))
        {
            sel.Parameters.AddWithValue("id", invitationId);
            await using var r = await sel.ExecuteReaderAsync(ct);
            if (!await r.ReadAsync(ct))
            {
                await r.CloseAsync();
                await tx.RollbackAsync(ct);
                return new InvitationRevokeResult(InvitationRevokeOutcome.NotFound, null);
            }

            consumed = r.GetBoolean(0);
            revokedAt = r.IsDBNull(1) ? null : r.GetFieldValue<DateTimeOffset>(1);
            expired = r.GetBoolean(2);
        }

        if (consumed || revokedAt is not null || expired)
        {
            await tx.RollbackAsync(ct);
            return new InvitationRevokeResult(consumed ? InvitationRevokeOutcome.Consumed : revokedAt is not null ? InvitationRevokeOutcome.AlreadyRevoked : InvitationRevokeOutcome.Expired, revokedAt);
        }

        await using (var upd = new NpgsqlCommand("UPDATE identity.invitations SET revoked_at = now() WHERE invitation_id = @id AND consumed_at IS NULL AND revoked_at IS NULL RETURNING revoked_at", conn, tx))
        {
            upd.Parameters.AddWithValue("id", invitationId);
            await using var ur = await upd.ExecuteReaderAsync(ct);
            revokedAt = await ur.ReadAsync(ct) ? ur.GetFieldValue<DateTimeOffset>(0) : null;
        }

        if (revokedAt is null)
        {
            await tx.RollbackAsync(ct);
            return new InvitationRevokeResult(InvitationRevokeOutcome.Consumed, null);
        }

        await AdminAuditWriter.InsertConfirmedAsync(tx, audit, null, ct, invitationId); // mesma transação: sem o evento, a revogação não existe
        await tx.CommitAsync(ct);
        return new InvitationRevokeResult(InvitationRevokeOutcome.Revoked, revokedAt);
    }

    private static async Task<InvitationCreateResult> Rejected(NpgsqlTransaction tx, InvitationCreateOutcome outcome, CancellationToken ct)
    {
        await tx.RollbackAsync(ct);
        return new InvitationCreateResult(outcome, null, null, null);
    }
}

public enum InvitationRevokeOutcome
{
    /// <summary>Pendente → Revogado (alteração confirmada com a auditoria).</summary>
    Revoked,

    /// <summary>Já estava revogado: nada foi alterado.</summary>
    AlreadyRevoked,

    /// <summary>Já expirou: não se revoga o que já perdeu a validade.</summary>
    Expired,

    /// <summary>Já foi consumido: nunca volta a ser utilizável nem é alterado.</summary>
    Consumed,

    NotFound,
}

public sealed record InvitationRevokeResult(InvitationRevokeOutcome Outcome, DateTimeOffset? RevokedAt);

/// <summary>Convite como a consulta administrativa o enxerga: SEM token e SEM hash.</summary>
public sealed record InvitationItem(Guid InvitationId, string Email, string InviterIssuer, string InviterSubject, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt,
    DateTimeOffset? ConsumedAt, DateTimeOffset? RevokedAt, InvitationStatus Status)
{
    public override string ToString() => $"InvitationItem({InvitationId}, {Status})";
}

public sealed record InvitationQuery(InvitationStatus? Status, string? Email, int Page, int PageSize)
{
    public const int MaxPageSize = 100;

    public const int MaxPage = 100_000;

    public bool IsValid() => Page is >= 1 and <= MaxPage && PageSize is >= 1 and <= MaxPageSize && (Status is null || Enum.IsDefined(Status.Value)) && (Email is null || Email is { Length: >= 3 and <= 254 });

    public override string ToString() => $"InvitationQuery(page {Page}, size {PageSize})";
}

public sealed record InvitationListResult(AdminReadOutcome Outcome, IReadOnlyList<InvitationItem> Items, long TotalCount);

public interface IInvitationReader
{
    Task<InvitationListResult> ListAsync(InvitationQuery query, CancellationToken cancellationToken = default);
}

/// <summary>Lê SOMENTE a visão <c>identity.invitations_for_admin_read</c> (sem <c>token_hash</c>). Contagem e página numa única instrução (mesmo snapshot).</summary>
public sealed class InvitationReader(NpgsqlDataSource dataSource) : IInvitationReader
{
    private const string Sql =
        """
        WITH f AS (
            SELECT invitation_id, email, inviter_issuer, inviter_subject, created_at, expires_at, consumed_at, revoked_at, status
              FROM identity.invitations_for_admin_read
             WHERE (@status IS NULL OR status = @status) AND (@email IS NULL OR email = @email)
        ), c AS (SELECT count(*) AS total FROM f)
        SELECT c.total, p.invitation_id, p.email, p.inviter_issuer, p.inviter_subject, p.created_at, p.expires_at, p.consumed_at, p.revoked_at, p.status
          FROM c
          LEFT JOIN (SELECT * FROM f ORDER BY created_at DESC, invitation_id ASC LIMIT @limit OFFSET @offset) p ON true
         ORDER BY p.created_at DESC NULLS LAST, p.invitation_id ASC
        """;

    public async Task<InvitationListResult> ListAsync(InvitationQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (!query.IsValid()) return new InvitationListResult(AdminReadOutcome.Invalid, [], 0);
        try
        {
            await using var cmd = dataSource.CreateCommand(Sql);
            cmd.Parameters.Add(new NpgsqlParameter("status", NpgsqlTypes.NpgsqlDbType.Text) { Value = query.Status is { } s ? s.ToString() : DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter("email", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)query.Email ?? DBNull.Value });
            cmd.Parameters.AddWithValue("limit", query.PageSize);
            cmd.Parameters.AddWithValue("offset", (query.Page - 1) * query.PageSize);
            await using var r = await cmd.ExecuteReaderAsync(cancellationToken);
            long total = 0;
            var items = new List<InvitationItem>();
            while (await r.ReadAsync(cancellationToken))
            {
                total = r.GetInt64(0);
                if (r.IsDBNull(1)) continue;
                items.Add(new InvitationItem(r.GetGuid(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetFieldValue<DateTimeOffset>(5), r.GetFieldValue<DateTimeOffset>(6),
                    r.IsDBNull(7) ? null : r.GetFieldValue<DateTimeOffset>(7), r.IsDBNull(8) ? null : r.GetFieldValue<DateTimeOffset>(8), Enum.Parse<InvitationStatus>(r.GetString(9))));
            }

            return new InvitationListResult(AdminReadOutcome.Found, items, total);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return new InvitationListResult(AdminReadOutcome.Unavailable, [], 0);
        }
    }
}
