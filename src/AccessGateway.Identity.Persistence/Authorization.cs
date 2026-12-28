using AccessGateway.Identity;
using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>Decisão de autorização para UMA identidade OIDC e UMA aplicação. <c>Level</c> só vem preenchido quando <c>Allowed</c> é verdadeiro.</summary>
public sealed record AuthorizationDecision(bool Allowed, AccessLevel? Level, AccessReason Reason)
{
    public static AuthorizationDecision Denied(AccessReason reason) => new(false, null, reason);

    public override string ToString() => $"AuthorizationDecision({Allowed}, {Reason})";
}

/// <summary>
/// Leitura de autorização (T09.9.2), independente dos serviços administrativos. Usa o papel somente leitura <c>agw_authz</c> e SOMENTE a visão
/// <c>identity.authorization_decision_source</c>: identidade OIDC → PersonId, status, aplicação (habilitada) e nível, num único comando (um só instantâneo, sem estados misturados).
/// Falha de armazenamento PROPAGA como exceção: nunca vira "negado" silencioso.
/// </summary>
public sealed class AuthorizationReader(NpgsqlDataSource dataSource)
{
    public async Task<AuthorizationDecision> DecideAsync(string issuer, string subject, string applicationKey, CancellationToken ct = default)
    {
        if (OidcRules.ValidateIssuer(issuer) is not null || OidcRules.ValidateSubject(subject) is not null) return AuthorizationDecision.Denied(AccessReason.NoBinding);
        if (ApplicationRules.ValidateKey(applicationKey) is { Code: "Required" or "Invalid" }) return AuthorizationDecision.Denied(AccessReason.NoBinding);
        await using var cmd = dataSource.CreateCommand(
            "SELECT identity_status, application_enabled, access_level FROM identity.authorization_decision_source WHERE issuer = @i AND subject = @s AND application_key = @k");
        cmd.Parameters.AddWithValue("i", issuer);
        cmd.Parameters.AddWithValue("s", subject);
        cmd.Parameters.AddWithValue("k", applicationKey);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return AuthorizationDecision.Denied(AccessReason.NoBinding); // identidade OIDC não vinculada ou aplicação inexistente
        var status = Enum.Parse<IdentityStatus>(r.GetString(0));
        AccessLevel? level = r.IsDBNull(2) ? null : Enum.Parse<AccessLevel>(r.GetString(2));
        var decision = ApplicationAccessPolicy.Decide(status, r.GetBoolean(1), level);
        return decision.IsEffective ? new AuthorizationDecision(true, level, decision.Reason) : AuthorizationDecision.Denied(decision.Reason);
    }
}

public sealed record OidcLinkItem(string Issuer, string Subject, DateTimeOffset CreatedAt)
{
    public override string ToString() => "OidcLinkItem(***)";
}

public enum OidcLinkOutcome
{
    Created,

    /// <summary>O mesmo vínculo já existia: nada mudou.</summary>
    Unchanged,

    PersonNotFound,

    /// <summary>Este (emissor, subject) já pertence a OUTRA identidade.</summary>
    IdentityInUse,

    /// <summary>A pessoa já tem, neste emissor, outro subject.</summary>
    PersonAlreadyLinked,

    /// <summary>Remoção: removido.</summary>
    Removed,

    /// <summary>Remoção: não havia vínculo.</summary>
    NotLinked,
}

/// <summary>Vínculos explícitos OIDC ↔ PersonId. Escrita pelo papel da API (INSERT/DELETE); nunca por e-mail, username ou criação automática.</summary>
public sealed class OidcLinkStore(NpgsqlDataSource dataSource)
{
    public async Task<IReadOnlyList<OidcLinkItem>?> ListAsync(Guid personId, CancellationToken ct = default)
    {
        await using var cmd = dataSource.CreateCommand(
            "SELECT i.id, l.issuer, l.subject, l.created_at FROM identity.identities_for_admin_read i LEFT JOIN identity.oidc_identity_links l ON l.person_id = i.id WHERE i.id = @p ORDER BY l.issuer");
        cmd.Parameters.AddWithValue("p", personId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        var list = new List<OidcLinkItem>();
        var found = false;
        while (await r.ReadAsync(ct))
        {
            found = true;
            if (!r.IsDBNull(1)) list.Add(new OidcLinkItem(r.GetString(1), r.GetString(2), r.GetFieldValue<DateTimeOffset>(3)));
        }

        return found ? list : null;
    }

    public async Task<OidcLinkOutcome> LinkAsync(Guid personId, string issuer, string subject, AdminAuditEntry audit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(audit);
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await using (var p = new NpgsqlCommand("SELECT 1 FROM identity.identities WHERE id = @p", conn, tx))
        {
            p.Parameters.AddWithValue("p", personId);
            if (await p.ExecuteScalarAsync(ct) is null) { await tx.RollbackAsync(ct); return OidcLinkOutcome.PersonNotFound; }
        }

        // serializa por (emissor, subject) e por pessoa+emissor: duas requisições iguais não geram erro de unicidade nem estados diferentes
        await using (var lk = new NpgsqlCommand("SELECT pg_advisory_xact_lock(hashtextextended(@k, 0))", conn, tx))
        {
            lk.Parameters.AddWithValue("k", "agw-oidc-link:" + issuer + "\n" + subject);
            await lk.ExecuteNonQueryAsync(ct);
        }

        await using (var s = new NpgsqlCommand("SELECT person_id, subject FROM identity.oidc_identity_links WHERE (issuer = @i AND subject = @s) OR (person_id = @p AND issuer = @i)", conn, tx))
        {
            s.Parameters.AddWithValue("i", issuer);
            s.Parameters.AddWithValue("s", subject);
            s.Parameters.AddWithValue("p", personId);
            await using var r = await s.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var (owner, sub) = (r.GetGuid(0), r.GetString(1));
                if (owner == personId && sub == subject) { await r.CloseAsync(); await tx.RollbackAsync(ct); return OidcLinkOutcome.Unchanged; }
                if (owner != personId) { await r.CloseAsync(); await tx.RollbackAsync(ct); return OidcLinkOutcome.IdentityInUse; }
                await r.CloseAsync();
                await tx.RollbackAsync(ct);
                return OidcLinkOutcome.PersonAlreadyLinked;
            }
        }

        try
        {
            await using var ins = new NpgsqlCommand("INSERT INTO identity.oidc_identity_links (link_id, issuer, subject, person_id) VALUES (@id, @i, @s, @p)", conn, tx);
            ins.Parameters.AddWithValue("id", Guid.NewGuid());
            ins.Parameters.AddWithValue("i", issuer);
            ins.Parameters.AddWithValue("s", subject);
            ins.Parameters.AddWithValue("p", personId);
            await ins.ExecuteNonQueryAsync(ct);
        }
        catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            await tx.RollbackAsync(ct);
            return OidcLinkOutcome.IdentityInUse;
        }

        await AdminAuditWriter.InsertConfirmedAsync(tx, audit, personId, ct);
        await tx.CommitAsync(ct);
        return OidcLinkOutcome.Created;
    }

    public async Task<OidcLinkOutcome> UnlinkAsync(Guid personId, string issuer, AdminAuditEntry audit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(audit);
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await using (var p = new NpgsqlCommand("SELECT 1 FROM identity.identities WHERE id = @p", conn, tx))
        {
            p.Parameters.AddWithValue("p", personId);
            if (await p.ExecuteScalarAsync(ct) is null) { await tx.RollbackAsync(ct); return OidcLinkOutcome.PersonNotFound; }
        }

        await using var del = new NpgsqlCommand("DELETE FROM identity.oidc_identity_links WHERE person_id = @p AND issuer = @i", conn, tx);
        del.Parameters.AddWithValue("p", personId);
        del.Parameters.AddWithValue("i", issuer);
        if (await del.ExecuteNonQueryAsync(ct) == 0) { await tx.RollbackAsync(ct); return OidcLinkOutcome.NotLinked; }
        await AdminAuditWriter.InsertConfirmedAsync(tx, audit, personId, ct);
        await tx.CommitAsync(ct);
        return OidcLinkOutcome.Removed;
    }
}
