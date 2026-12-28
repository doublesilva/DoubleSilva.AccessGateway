using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>Estados da autorização de senha inicial (valores estáveis gravados no banco).</summary>
public static class PasswordSetupStates
{
    public const string Pending = "Pending";
    public const string Applying = "Applying";
    public const string PasswordConfigured = "PasswordConfigured";
    public const string ReconciliationRequired = "ReconciliationRequired";
}

/// <summary>Credencial de configuração de senha pedida junto da aceitação do convite: só o hash SHA-256 (32 bytes) e a validade em horas.</summary>
public sealed class PasswordSetupGrant
{
    public PasswordSetupGrant(byte[] tokenHash, int validForHours)
    {
        if (tokenHash is not { Length: 32 }) throw new ArgumentException("O hash do token tem 32 bytes.", nameof(tokenHash));
        ArgumentOutOfRangeException.ThrowIfLessThan(validForHours, 1);
        TokenHash = tokenHash.ToArray();
        ValidForHours = validForHours;
    }

    public byte[] TokenHash { get; }

    public int ValidForHours { get; }

    public override string ToString() => "PasswordSetupGrant(***)";
}

public enum PasswordSetupClaimKind
{
    /// <summary>Autorização reservada (Applying): o chamador DEVE concluir com Complete, Release ou MarkReconciliation.</summary>
    Claimed,

    /// <summary>Inexistente, expirada, já usada, em reconciliação ou em aplicação por outra requisição (uniforme para o público).</summary>
    Invalid,

    /// <summary>A criação da conta no diretório ainda não foi confirmada; a autorização NÃO foi consumida.</summary>
    ProvisioningPending,
}

public sealed record PasswordSetupClaim(PasswordSetupClaimKind Kind, Guid SetupId = default, Guid PersonId = default, string Username = "")
{
    public override string ToString() => $"PasswordSetupClaim({Kind})";
}

/// <summary>
/// Autorização de senha inicial (T09.7.3), sempre pelo papel de aceitação (<c>agw_invite</c>). Nenhum método recebe ou grava senha, hash de senha ou
/// material do LLDAP. Falhas de armazenamento propagam como exceção.
/// </summary>
public sealed class PasswordSetupStore(NpgsqlDataSource dataSource)
{
    /// <summary>Quanto tempo uma reserva Applying é considerada em andamento; depois disso o desfecho é tratado como desconhecido (reconciliação).</summary>
    public static readonly TimeSpan ApplyingLease = TimeSpan.FromMinutes(2);

    /// <summary>Na transação da aceitação: grava a autorização vinculada à identidade recém-criada.</summary>
    internal static async Task InsertAsync(NpgsqlTransaction transaction, PasswordSetupGrant grant, Guid personId, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(
            "INSERT INTO identity.password_setups (setup_id, person_id, token_hash, expires_at) VALUES (@s, @p, @h, now() + make_interval(hours => @hours))",
            transaction.Connection, transaction);
        cmd.Parameters.AddWithValue("s", Guid.NewGuid());
        cmd.Parameters.AddWithValue("p", personId);
        cmd.Parameters.AddWithValue("h", grant.TokenHash);
        cmd.Parameters.AddWithValue("hours", grant.ValidForHours);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    /// <summary>
    /// Valida a autorização e, só se a conta já foi criada no diretório (CreateUser Succeeded da identidade), a reserva (Pending → Applying) com exclusão
    /// mútua por linha: duas requisições simultâneas nunca configuram a mesma conta. Reserva Applying vencida vira ReconciliationRequired (sem repetição).
    /// </summary>
    public async Task<PasswordSetupClaim> ClaimAsync(byte[] tokenHash, CancellationToken ct = default)
    {
        if (tokenHash is not { Length: 32 }) throw new ArgumentException("O hash do token tem 32 bytes.", nameof(tokenHash));
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);

        Guid setupId, personId;
        string state;
        bool expired, leaseExpired;
        await using (var sel = new NpgsqlCommand(
            "SELECT setup_id, person_id, state, expires_at <= now(), claimed_at IS NOT NULL AND claimed_at <= now() - make_interval(secs => @lease) "
            + "FROM identity.password_setups WHERE token_hash = @h FOR UPDATE", conn, tx))
        {
            sel.Parameters.AddWithValue("h", tokenHash);
            sel.Parameters.AddWithValue("lease", ApplyingLease.TotalSeconds);
            await using var r = await sel.ExecuteReaderAsync(ct);
            if (!await r.ReadAsync(ct))
            {
                await r.CloseAsync();
                await tx.RollbackAsync(ct);
                return new PasswordSetupClaim(PasswordSetupClaimKind.Invalid);
            }

            setupId = r.GetGuid(0);
            personId = r.GetGuid(1);
            state = r.GetString(2);
            expired = r.GetBoolean(3);
            leaseExpired = r.GetBoolean(4);
        }

        if (state == PasswordSetupStates.Applying && leaseExpired)
        {
            await MarkAsync(conn, tx, setupId, PasswordSetupStates.Applying, "ApplyingLeaseExpired", ct);
            await tx.CommitAsync(ct);
            return new PasswordSetupClaim(PasswordSetupClaimKind.Invalid);
        }

        if (state != PasswordSetupStates.Pending || expired)
        {
            await tx.RollbackAsync(ct);
            return new PasswordSetupClaim(PasswordSetupClaimKind.Invalid);
        }

        // a conta só está pronta para receber senha quando o CreateUser da identidade foi confirmado (o status Active do PostgreSQL não prova isso)
        await using (var prov = new NpgsqlCommand(
            "SELECT i.username, EXISTS (SELECT 1 FROM identity.provisioning_operations o WHERE o.person_id = i.id AND o.kind = 'CreateUser' AND o.state = 'Succeeded') "
            + "FROM identity.identities i WHERE i.id = @p", conn, tx))
        {
            prov.Parameters.AddWithValue("p", personId);
            await using var r = await prov.ExecuteReaderAsync(ct);
            if (!await r.ReadAsync(ct) || !r.GetBoolean(1))
            {
                await r.CloseAsync();
                await tx.RollbackAsync(ct);
                return new PasswordSetupClaim(PasswordSetupClaimKind.ProvisioningPending);
            }

            var username = r.GetString(0);
            await r.CloseAsync();
            await using var upd = new NpgsqlCommand(
                "UPDATE identity.password_setups SET state = 'Applying', claimed_at = now(), attempts = attempts + 1 WHERE setup_id = @s AND state = 'Pending'", conn, tx);
            upd.Parameters.AddWithValue("s", setupId);
            if (await upd.ExecuteNonQueryAsync(ct) != 1)
            {
                await tx.RollbackAsync(ct);
                return new PasswordSetupClaim(PasswordSetupClaimKind.Invalid);
            }

            await tx.CommitAsync(ct);
            return new PasswordSetupClaim(PasswordSetupClaimKind.Claimed, setupId, personId, username);
        }
    }

    /// <summary>O LLDAP confirmou: consome definitivamente (Applying → PasswordConfigured) e grava a auditoria confirmada, na mesma transação.</summary>
    public async Task<bool> CompleteAsync(Guid setupId, AdminAuditEntry audit, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        Guid personId;
        await using (var upd = new NpgsqlCommand(
            "UPDATE identity.password_setups SET state = 'PasswordConfigured', claimed_at = NULL, configured_at = now(), last_code = NULL "
            + "WHERE setup_id = @s AND state = 'Applying' RETURNING person_id", conn, tx))
        {
            upd.Parameters.AddWithValue("s", setupId);
            if (await upd.ExecuteScalarAsync(ct) is not Guid p)
            {
                await tx.RollbackAsync(ct);
                return false;
            }

            personId = p;
        }

        await AdminAuditWriter.InsertConfirmedAsync(tx, audit, personId, ct);
        await tx.CommitAsync(ct);
        return true;
    }

    /// <summary>Recusa comprovada, sem efeito no diretório: devolve a autorização a Pending (ainda utilizável até expirar).</summary>
    public async Task<bool> ReleaseAsync(Guid setupId, string code, CancellationToken ct = default)
    {
        await using var cmd = dataSource.CreateCommand(
            "UPDATE identity.password_setups SET state = 'Pending', claimed_at = NULL, last_code = @c WHERE setup_id = @s AND state = 'Applying'");
        cmd.Parameters.AddWithValue("s", setupId);
        cmd.Parameters.AddWithValue("c", code);
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }

    /// <summary>Desfecho desconhecido: não consome como sucesso, não permite repetição automática; fica para reconciliação.</summary>
    public async Task<bool> MarkReconciliationAsync(Guid setupId, string code, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        var ok = await MarkAsync(conn, tx, setupId, PasswordSetupStates.Applying, code, ct);
        await tx.CommitAsync(ct);
        return ok;
    }

    private static async Task<bool> MarkAsync(NpgsqlConnection conn, NpgsqlTransaction tx, Guid setupId, string from, string code, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(
            "UPDATE identity.password_setups SET state = 'ReconciliationRequired', claimed_at = NULL, reconciliation_at = now(), last_code = @c WHERE setup_id = @s AND state = @f", conn, tx);
        cmd.Parameters.AddWithValue("s", setupId);
        cmd.Parameters.AddWithValue("c", code);
        cmd.Parameters.AddWithValue("f", from);
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }
}

/// <summary>
/// Pré-requisitos da ativação de identidades criadas por convite (T09.7.4). Uma identidade é "por convite" se um convite foi consumido para ela OU se existe
/// autorização de senha para ela. Os nomes das etapas são fixos e gerais: nunca token, hash, estado interno do LDAP nem dado pessoal.
/// </summary>
internal static class ActivationReadiness
{
    public const string Invitation = "invitation";
    public const string DirectoryAccount = "directoryAccount";
    public const string InitialPassword = "initialPassword";
    public const string InitialPasswordReconciliation = "initialPasswordReconciliation";

    /// <summary>Lista vazia = pode ativar (inclusive identidades que não vieram de convite, que seguem as regras anteriores).</summary>
    public static async Task<IReadOnlyList<string>> PendingStepsAsync(NpgsqlTransaction tx, Guid personId, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(
            "SELECT EXISTS (SELECT 1 FROM identity.invitations WHERE consumed_person_id = @p), "
            + "(SELECT s.state FROM identity.password_setups s WHERE s.person_id = @p), "
            + "EXISTS (SELECT 1 FROM identity.provisioning_operations o WHERE o.person_id = @p AND o.kind = 'CreateUser' AND o.state = 'Succeeded')", tx.Connection, tx);
        cmd.Parameters.AddWithValue("p", personId);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        var linked = r.GetBoolean(0);
        var password = r.IsDBNull(1) ? null : r.GetString(1);
        var created = r.GetBoolean(2);
        if (!linked && password is null) return []; // não nasceu de convite
        var pending = new List<string>();
        if (!linked) pending.Add(Invitation); // credencial de senha sem convite consumido para esta pessoa: inconsistente, não ativa
        if (!created) pending.Add(DirectoryAccount);
        if (password == PasswordSetupStates.ReconciliationRequired) pending.Add(InitialPasswordReconciliation);
        else if (password != PasswordSetupStates.PasswordConfigured) pending.Add(InitialPassword);
        return pending;
    }
}
