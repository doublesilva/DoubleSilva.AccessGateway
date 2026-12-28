using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>
/// O que o provisionamento do diretório enxerga de uma identidade: o PERFIL e a versão, e mais nada. Nunca carrega CPF, texto cifrado, HMAC ou id de chave
/// (a visão <c>identity.identities_for_directory</c> nem tem essas colunas). Os valores já foram validados pelo domínio quando a identidade foi gravada.
/// </summary>
public sealed record ProvisioningIdentity(Guid PersonId, string Username, string FullName, string Email, string? Phone, IdentityStatus Status, long Version)
{
    /// <summary>Só identificadores: sem nome, e-mail, telefone ou username.</summary>
    public override string ToString() => $"ProvisioningIdentity({PersonId}, {Status}, v{Version})";
}

/// <summary>
/// Leitura de identidades para o provisionamento, <b>somente pela visão</b> <c>identity.identities_for_directory</c> (migration <c>ProvisioningIdentityView</c>).
/// O papel do worker (<c>agw_worker</c>) só tem <c>SELECT</c> nesta visão: não lê a tabela <c>identities</c> nem coluna alguma de CPF.
/// </summary>
public sealed class ProvisioningIdentityStore(NpgsqlDataSource dataSource)
{
    /// <summary>A identidade, ou <c>null</c> se não existir. Falhas de armazenamento propagam como exceção (o chamador NÃO deve tratá-las como inexistência).</summary>
    public async Task<ProvisioningIdentity?> GetAsync(Guid personId, CancellationToken cancellationToken = default)
    {
        await using var cmd = dataSource.CreateCommand("SELECT id, username, full_name, email, phone, status, version FROM identity.identities_for_directory WHERE id = @id");
        cmd.Parameters.AddWithValue("id", personId);
        await using var r = await cmd.ExecuteReaderAsync(cancellationToken);
        if (!await r.ReadAsync(cancellationToken)) return null;
        return new ProvisioningIdentity(r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.IsDBNull(4) ? null : r.GetString(4),
            Enum.Parse<IdentityStatus>(r.GetString(5)), r.GetInt64(6));
    }
}
