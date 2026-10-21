using AccessGateway.Identity;
using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>Aplicação do catálogo como o painel administrativo a enxerga.</summary>
public sealed record ApplicationItem(Guid ApplicationId, string Key, string Name, string? Description, bool IsEnabled, long Version, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt)
{
    public override string ToString() => $"ApplicationItem({Key}, v{Version})";
}

/// <summary>Uma aplicação do catálogo + o vínculo (ou ausência dele) de UMA identidade. <c>AccessVersion</c> 0 = sem vínculo.</summary>
public sealed record UserApplicationItem(ApplicationItem Application, AccessLevel? Level, long AccessVersion, AccessDecision Decision);

public sealed record UserApplicationsResult(bool IdentityFound, IdentityStatus IdentityStatus, IReadOnlyList<UserApplicationItem> Items);

public enum ApplicationWriteOutcome
{
    Done,

    /// <summary>Nada mudou (valores já gravados): sem evento confirmado, sem nova versão.</summary>
    NoChanges,

    NotFound,

    /// <summary>A chave já existe.</summary>
    KeyInUse,

    VersionConflict,

    /// <summary>Identidade inexistente (só nas permissões).</summary>
    PersonNotFound,
}

public sealed record ApplicationWriteResult(ApplicationWriteOutcome Outcome, ApplicationItem? Application = null);

public sealed record AccessWriteResult(ApplicationWriteOutcome Outcome, Guid? ApplicationId = null, AccessLevel? Level = null, long Version = 0, bool Created = false, IdentityStatus IdentityStatus = IdentityStatus.Pending, bool ApplicationEnabled = false);

public sealed record ApplicationPatch(string? Name, bool NameSet, string? Description, bool DescriptionSet, bool? IsEnabled);

/// <summary>
/// Catálogo de aplicações e vínculos de acesso (T09.9.1). Cada escrita é UMA transação: valida, aplica, e grava o evento de auditoria confirmado — tudo ou nada. A concorrência
/// é otimista (<c>version</c>) com bloqueio de linha (<c>FOR UPDATE</c>) para a decisão. O papel da API só tem os privilégios mínimos (sem DELETE no catálogo; sem acesso ao LDAP).
/// </summary>
public sealed class ApplicationStore(NpgsqlDataSource dataSource)
{
    private const string AppColumns = "application_id, \"key\", name, description, is_enabled, version, created_at, updated_at";

    private static ApplicationItem ReadApp(NpgsqlDataReader r, int o = 0)
        => new(r.GetGuid(o), r.GetString(o + 1), r.GetString(o + 2), r.IsDBNull(o + 3) ? null : r.GetString(o + 3), r.GetBoolean(o + 4), r.GetInt64(o + 5), r.GetFieldValue<DateTimeOffset>(o + 6), r.GetFieldValue<DateTimeOffset>(o + 7));

    // ---------------- leitura ----------------

    public async Task<IReadOnlyList<ApplicationItem>> ListAsync(CancellationToken ct = default)
    {
        await using var cmd = dataSource.CreateCommand($"SELECT {AppColumns} FROM identity.applications ORDER BY \"key\" LIMIT 500");
        await using var r = await cmd.ExecuteReaderAsync(ct);
        var list = new List<ApplicationItem>();
        while (await r.ReadAsync(ct)) list.Add(ReadApp(r));
        return list;
    }

    /// <summary>Todas as aplicações do catálogo com o nível da identidade (ou nenhum), em UM comando (um só instantâneo).</summary>
    public async Task<UserApplicationsResult> ListForPersonAsync(Guid personId, CancellationToken ct = default)
    {
        await using var cmd = dataSource.CreateCommand(
            "SELECT i.status, a.application_id, a.\"key\", a.name, a.description, a.is_enabled, a.version, a.created_at, a.updated_at, x.access_level, x.version "
            + "FROM identity.identities_for_admin_read i "
            + "LEFT JOIN identity.applications a ON true "
            + "LEFT JOIN identity.application_accesses x ON x.person_id = i.id AND x.application_id = a.application_id "
            + "WHERE i.id = @p ORDER BY a.\"key\"");
        cmd.Parameters.AddWithValue("p", personId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        var status = IdentityStatus.Pending;
        var found = false;
        var items = new List<UserApplicationItem>();
        while (await r.ReadAsync(ct))
        {
            found = true;
            status = Enum.Parse<IdentityStatus>(r.GetString(0));
            if (r.IsDBNull(1)) continue; // catálogo vazio
            var app = ReadApp(r, 1);
            AccessLevel? level = r.IsDBNull(9) ? null : Enum.Parse<AccessLevel>(r.GetString(9));
            items.Add(new UserApplicationItem(app, level, r.IsDBNull(10) ? 0 : r.GetInt64(10), ApplicationAccessPolicy.Decide(status, app.IsEnabled, level)));
        }

        return new UserApplicationsResult(found, status, items);
    }

    // ---------------- catálogo ----------------

    public async Task<ApplicationWriteResult> CreateAsync(string key, string name, string? description, bool isEnabled, AdminAuditEntry audit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(audit);
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var id = Guid.NewGuid();
        ApplicationItem item;
        try
        {
            await using var cmd = new NpgsqlCommand(
                $"INSERT INTO identity.applications (application_id, \"key\", name, description, is_enabled) VALUES (@id, @k, @n, @d, @e) RETURNING {AppColumns}", conn, tx);
            cmd.Parameters.AddWithValue("id", id);
            cmd.Parameters.AddWithValue("k", key);
            cmd.Parameters.AddWithValue("n", name);
            cmd.Parameters.Add(new NpgsqlParameter("d", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)description ?? DBNull.Value });
            cmd.Parameters.AddWithValue("e", isEnabled);
            await using var r = await cmd.ExecuteReaderAsync(ct);
            await r.ReadAsync(ct);
            item = ReadApp(r);
        }
        catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            await tx.RollbackAsync(ct);
            return new ApplicationWriteResult(ApplicationWriteOutcome.KeyInUse);
        }

        await AdminAuditWriter.InsertConfirmedAsync(tx, audit, null, ct, applicationId: item.ApplicationId);
        await tx.CommitAsync(ct);
        return new ApplicationWriteResult(ApplicationWriteOutcome.Done, item);
    }

    public async Task<ApplicationWriteResult> UpdateAsync(Guid applicationId, long expectedVersion, ApplicationPatch patch, AdminAuditEntry audit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(audit);
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        ApplicationItem current;
        await using (var sel = new NpgsqlCommand($"SELECT {AppColumns} FROM identity.applications WHERE application_id = @id FOR UPDATE", conn, tx))
        {
            sel.Parameters.AddWithValue("id", applicationId);
            await using var r = await sel.ExecuteReaderAsync(ct);
            if (!await r.ReadAsync(ct))
            {
                await r.CloseAsync();
                await tx.RollbackAsync(ct);
                return new ApplicationWriteResult(ApplicationWriteOutcome.NotFound);
            }

            current = ReadApp(r);
        }

        if (current.Version != expectedVersion)
        {
            await tx.RollbackAsync(ct);
            return new ApplicationWriteResult(ApplicationWriteOutcome.VersionConflict, current);
        }

        var name = patch.NameSet ? patch.Name! : current.Name;
        var description = patch.DescriptionSet ? patch.Description : current.Description;
        var enabled = patch.IsEnabled ?? current.IsEnabled;
        if (name == current.Name && description == current.Description && enabled == current.IsEnabled)
        {
            await tx.RollbackAsync(ct);
            return new ApplicationWriteResult(ApplicationWriteOutcome.NoChanges, current);
        }

        ApplicationItem updated;
        await using (var upd = new NpgsqlCommand(
                         $"UPDATE identity.applications SET name = @n, description = @d, is_enabled = @e, updated_at = now(), version = version + 1 WHERE application_id = @id AND version = @v RETURNING {AppColumns}", conn, tx))
        {
            upd.Parameters.AddWithValue("id", applicationId);
            upd.Parameters.AddWithValue("v", expectedVersion);
            upd.Parameters.AddWithValue("n", name);
            upd.Parameters.Add(new NpgsqlParameter("d", NpgsqlTypes.NpgsqlDbType.Text) { Value = (object?)description ?? DBNull.Value });
            upd.Parameters.AddWithValue("e", enabled);
            await using var r = await upd.ExecuteReaderAsync(ct);
            if (!await r.ReadAsync(ct))
            {
                await r.CloseAsync();
                await tx.RollbackAsync(ct);
                return new ApplicationWriteResult(ApplicationWriteOutcome.VersionConflict, current);
            }

            updated = ReadApp(r);
        }

        await AdminAuditWriter.InsertConfirmedAsync(tx, audit, null, ct, applicationId: applicationId);
        await tx.CommitAsync(ct);
        return new ApplicationWriteResult(ApplicationWriteOutcome.Done, updated);
    }

    // ---------------- vínculos ----------------

    /// <summary>
    /// Concede ou altera o nível. <paramref name="expectedVersion"/> = versão atual do vínculo, ou 0 quando se espera que NÃO exista. O <paramref name="audit"/> do tipo
    /// <c>GrantApplicationAccess</c> é usado na criação e o <paramref name="changeAudit"/> (<c>ChangeApplicationAccess</c>) na troca de nível.
    /// </summary>
    public async Task<AccessWriteResult> SetAccessAsync(Guid personId, Guid applicationId, AccessLevel level, long expectedVersion, AdminAuditEntry grantAudit, AdminAuditEntry changeAudit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(grantAudit);
        ArgumentNullException.ThrowIfNull(changeAudit);
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var ctx = await LoadContextAsync(conn, tx, personId, applicationId, ct);
        if (ctx.Early is { } early) { await tx.RollbackAsync(ct); return early; }

        if (ctx.Existing is null)
        {
            if (expectedVersion != 0) { await tx.RollbackAsync(ct); return Conflict(ctx, null, 0); }
            try
            {
                await using var ins = new NpgsqlCommand(
                    "INSERT INTO identity.application_accesses (access_id, person_id, application_id, access_level) VALUES (@id, @p, @a, @l) RETURNING version", conn, tx);
                ins.Parameters.AddWithValue("id", Guid.NewGuid());
                ins.Parameters.AddWithValue("p", personId);
                ins.Parameters.AddWithValue("a", applicationId);
                ins.Parameters.AddWithValue("l", level.ToString());
                var version = (long)(await ins.ExecuteScalarAsync(ct))!;
                await AdminAuditWriter.InsertConfirmedAsync(tx, grantAudit, personId, ct, applicationId: applicationId);
                await tx.CommitAsync(ct);
                return new AccessWriteResult(ApplicationWriteOutcome.Done, applicationId, level, version, true, ctx.IdentityStatus, ctx.ApplicationEnabled);
            }
            catch (PostgresException e) when (e.SqlState == PostgresErrorCodes.UniqueViolation)
            {
                await tx.RollbackAsync(ct); // outro administrador criou o vínculo no mesmo instante: conflito de versão, nada foi sobrescrito
                return Conflict(ctx, null, 0);
            }
        }

        var (existingLevel, existingVersion) = ctx.Existing.Value;
        if (existingVersion != expectedVersion) { await tx.RollbackAsync(ct); return Conflict(ctx, existingLevel, existingVersion); }
        if (existingLevel == level)
        {
            await tx.RollbackAsync(ct);
            return new AccessWriteResult(ApplicationWriteOutcome.NoChanges, applicationId, level, existingVersion, false, ctx.IdentityStatus, ctx.ApplicationEnabled);
        }

        await using (var upd = new NpgsqlCommand(
                         "UPDATE identity.application_accesses SET access_level = @l, updated_at = now(), version = version + 1 WHERE person_id = @p AND application_id = @a AND version = @v RETURNING version", conn, tx))
        {
            upd.Parameters.AddWithValue("p", personId);
            upd.Parameters.AddWithValue("a", applicationId);
            upd.Parameters.AddWithValue("l", level.ToString());
            upd.Parameters.AddWithValue("v", expectedVersion);
            if (await upd.ExecuteScalarAsync(ct) is not long newVersion)
            {
                await tx.RollbackAsync(ct);
                return Conflict(ctx, existingLevel, existingVersion);
            }

            await AdminAuditWriter.InsertConfirmedAsync(tx, changeAudit, personId, ct, applicationId: applicationId);
            await tx.CommitAsync(ct);
            return new AccessWriteResult(ApplicationWriteOutcome.Done, applicationId, level, newVersion, false, ctx.IdentityStatus, ctx.ApplicationEnabled);
        }
    }

    /// <summary>Revoga o vínculo (remove a linha; o histórico fica na auditoria). Sem vínculo e <paramref name="expectedVersion"/> = 0 ⇒ sem alteração.</summary>
    public async Task<AccessWriteResult> RevokeAsync(Guid personId, Guid applicationId, long expectedVersion, AdminAuditEntry audit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(audit);
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var ctx = await LoadContextAsync(conn, tx, personId, applicationId, ct);
        if (ctx.Early is { } early) { await tx.RollbackAsync(ct); return early; }

        if (ctx.Existing is null)
        {
            await tx.RollbackAsync(ct);
            return expectedVersion == 0
                ? new AccessWriteResult(ApplicationWriteOutcome.NoChanges, applicationId, null, 0, false, ctx.IdentityStatus, ctx.ApplicationEnabled)
                : Conflict(ctx, null, 0);
        }

        var (level, version) = ctx.Existing.Value;
        if (version != expectedVersion) { await tx.RollbackAsync(ct); return Conflict(ctx, level, version); }
        await using var del = new NpgsqlCommand("DELETE FROM identity.application_accesses WHERE person_id = @p AND application_id = @a AND version = @v", conn, tx);
        del.Parameters.AddWithValue("p", personId);
        del.Parameters.AddWithValue("a", applicationId);
        del.Parameters.AddWithValue("v", expectedVersion);
        if (await del.ExecuteNonQueryAsync(ct) != 1)
        {
            await tx.RollbackAsync(ct);
            return Conflict(ctx, level, version);
        }

        await AdminAuditWriter.InsertConfirmedAsync(tx, audit, personId, ct, applicationId: applicationId);
        await tx.CommitAsync(ct);
        return new AccessWriteResult(ApplicationWriteOutcome.Done, applicationId, null, 0, false, ctx.IdentityStatus, ctx.ApplicationEnabled);
    }

    private sealed record Context(AccessWriteResult? Early, (AccessLevel Level, long Version)? Existing, IdentityStatus IdentityStatus, bool ApplicationEnabled);

    private static AccessWriteResult Conflict(Context c, AccessLevel? level, long version)
        => new(ApplicationWriteOutcome.VersionConflict, null, level, version, false, c.IdentityStatus, c.ApplicationEnabled);

    /// <summary>Confere (na mesma transação) a identidade, a aplicação e trava o vínculo, se existir.</summary>
    private static async Task<Context> LoadContextAsync(NpgsqlConnection conn, NpgsqlTransaction tx, Guid personId, Guid applicationId, CancellationToken ct)
    {
        IdentityStatus status;
        await using (var p = new NpgsqlCommand("SELECT status FROM identity.identities WHERE id = @p", conn, tx))
        {
            p.Parameters.AddWithValue("p", personId);
            if (await p.ExecuteScalarAsync(ct) is not string s) return new Context(new AccessWriteResult(ApplicationWriteOutcome.PersonNotFound), null, IdentityStatus.Pending, false);
            status = Enum.Parse<IdentityStatus>(s);
        }

        bool enabled;
        await using (var a = new NpgsqlCommand("SELECT is_enabled FROM identity.applications WHERE application_id = @a", conn, tx))
        {
            a.Parameters.AddWithValue("a", applicationId);
            if (await a.ExecuteScalarAsync(ct) is not bool e) return new Context(new AccessWriteResult(ApplicationWriteOutcome.NotFound), null, status, false);
            enabled = e;
        }

        await using var x = new NpgsqlCommand("SELECT access_level, version FROM identity.application_accesses WHERE person_id = @p AND application_id = @a FOR UPDATE", conn, tx);
        x.Parameters.AddWithValue("p", personId);
        x.Parameters.AddWithValue("a", applicationId);
        await using var r = await x.ExecuteReaderAsync(ct);
        (AccessLevel, long)? existing = await r.ReadAsync(ct) ? (Enum.Parse<AccessLevel>(r.GetString(0)), r.GetInt64(1)) : null;
        return new Context(null, existing, status, enabled);
    }
}
