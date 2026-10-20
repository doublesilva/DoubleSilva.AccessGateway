using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>O que a consulta administrativa enxerga de uma identidade: o PERFIL e a versão. Nunca CPF, texto cifrado, HMAC ou id de chave.</summary>
public sealed record AdminIdentity(Guid PersonId, string Username, string FullName, string Email, string? Phone, IdentityStatus Status, long Version)
{
    /// <summary>Só identificadores: sem nome, e-mail, telefone ou username.</summary>
    public override string ToString() => $"AdminIdentity({PersonId}, {Status}, v{Version})";
}

public enum AdminReadOutcome
{
    Found,
    NotFound,

    /// <summary>Username que o domínio não aceita.</summary>
    Invalid,

    /// <summary>Falha de armazenamento (nunca confundida com inexistência).</summary>
    Unavailable,
}

public readonly record struct AdminReadResult(AdminReadOutcome Outcome, AdminIdentity? Identity);

/// <summary>Contrato de leitura administrativa, independente do serviço de identidades e do provisionamento.</summary>
public interface IAdminIdentityReader
{
    Task<AdminReadResult> GetByIdAsync(Guid personId, CancellationToken cancellationToken = default);

    Task<AdminReadResult> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default);
}

/// <summary>
/// Leitura SOMENTE pela visão <c>identity.identities_for_admin_read</c> (migration <c>AdminReadView</c>). O papel <c>agw_api_ro</c> só tem SELECT nela:
/// não lê a tabela <c>identities</c>, nem coluna alguma de CPF, nem a outbox, e não grava nada. Não usa protetor de CPF.
/// </summary>
public sealed class AdminIdentityReader(NpgsqlDataSource dataSource) : IAdminIdentityReader
{
    private const string Select = "SELECT id, username, full_name, email, phone, status, version FROM identity.identities_for_admin_read WHERE ";

    public Task<AdminReadResult> GetByIdAsync(Guid personId, CancellationToken cancellationToken = default)
        => QueryAsync("id = @p", personId, cancellationToken);

    public Task<AdminReadResult> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default)
    {
        var parsed = Username.Create(username); // mesma normalização/validação do domínio
        return parsed.IsSuccess ? QueryAsync("username = @p", parsed.Value.Value, cancellationToken) : Task.FromResult(new AdminReadResult(AdminReadOutcome.Invalid, null));
    }

    private async Task<AdminReadResult> QueryAsync(string where, object value, CancellationToken ct)
    {
        try
        {
            await using var cmd = dataSource.CreateCommand(Select + where);
            cmd.Parameters.AddWithValue("p", value);
            await using var r = await cmd.ExecuteReaderAsync(ct);
            if (!await r.ReadAsync(ct)) return new AdminReadResult(AdminReadOutcome.NotFound, null);
            return new AdminReadResult(AdminReadOutcome.Found, new AdminIdentity(r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.IsDBNull(4) ? null : r.GetString(4),
                Enum.Parse<IdentityStatus>(r.GetString(5)), r.GetInt64(6)));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return new AdminReadResult(AdminReadOutcome.Unavailable, null);
        }
    }
}
