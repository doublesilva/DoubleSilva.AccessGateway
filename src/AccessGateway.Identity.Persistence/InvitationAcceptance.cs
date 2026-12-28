using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>Consumo de convite pedido junto da criação da identidade. Só o hash SHA-256 de 32 bytes do token; nunca o token.</summary>
public sealed class InvitationConsumption
{
    public InvitationConsumption(byte[] tokenHash, PasswordSetupGrant? passwordSetup = null)
    {
        PasswordSetup = passwordSetup;
        if (tokenHash is not { Length: 32 }) throw new ArgumentException("O hash do token tem 32 bytes.", nameof(tokenHash));
        TokenHash = tokenHash.ToArray();
    }

    public byte[] TokenHash { get; }

    /// <summary>T09.7.3: credencial de definição da senha inicial, gravada (só o hash) na mesma transação da aceitação.</summary>
    public PasswordSetupGrant? PasswordSetup { get; }

    public override string ToString() => "InvitationConsumption(***)";
}

/// <summary>Convite ATIVO encontrado pelo hash: só o necessário para a aceitação (o e-mail vem exclusivamente daqui).</summary>
public sealed record ActiveInvitation(Guid InvitationId, string Email)
{
    public override string ToString() => $"ActiveInvitation({InvitationId})";
}

/// <summary>
/// Leitura do convite pelo hash do token, para a aceitação pública. Usa o papel de aceitação (<c>agw_invite</c>), o único com SELECT do <c>token_hash</c>.
/// Uniforme: inexistente, expirado, revogado e consumido são todos "não encontrado". Falhas de armazenamento propagam como exceção.
/// </summary>
public sealed class InvitationAcceptanceReader(NpgsqlDataSource dataSource)
{
    public async Task<ActiveInvitation?> FindActiveAsync(byte[] tokenHash, CancellationToken cancellationToken = default)
    {
        if (tokenHash is not { Length: 32 }) throw new ArgumentException("O hash do token tem 32 bytes.", nameof(tokenHash));
        await using var cmd = dataSource.CreateCommand(
            "SELECT invitation_id, email FROM identity.invitations WHERE token_hash = @h AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now()");
        cmd.Parameters.AddWithValue("h", tokenHash);
        await using var r = await cmd.ExecuteReaderAsync(cancellationToken);
        return await r.ReadAsync(cancellationToken) ? new ActiveInvitation(r.GetGuid(0), r.GetString(1)) : null;
    }

    /// <summary>
    /// Dentro da transação da criação, ANTES da identidade: consome o convite se (e somente se) ele ainda está ativo E o e-mail da identidade é o do convite.
    /// O <c>UPDATE</c> trava a linha: uma segunda transação com o mesmo token espera o desfecho e então não encontra mais o convite ativo (exclusão mútua no
    /// PostgreSQL). Devolve <c>false</c> se não foi possível consumir (nada foi alterado).
    /// </summary>
    internal static async Task<bool> ConsumeAsync(NpgsqlTransaction transaction, byte[] tokenHash, string identityEmail, Guid personId, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(
            "UPDATE identity.invitations SET consumed_at = now(), consumed_person_id = @p "
            + "WHERE token_hash = @h AND email = @e AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now()", transaction.Connection, transaction);
        cmd.Parameters.AddWithValue("p", personId);
        cmd.Parameters.AddWithValue("h", tokenHash);
        cmd.Parameters.AddWithValue("e", identityEmail);
        return await cmd.ExecuteNonQueryAsync(ct) == 1;
    }
}
