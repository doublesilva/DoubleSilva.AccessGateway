using AccessGateway.Identity.Persistence;

namespace AccessGateway.Identity.Application.Provisioning;

/// <summary>
/// Leitura de identidades destinada EXCLUSIVAMENTE ao provisionamento (processador e reconciliador): PersonId, username, nome, e-mail, telefone opcional,
/// status e versão atual. Não expõe CPF nem material criptográfico, e não depende de nenhum serviço de proteção.
/// </summary>
public interface IProvisioningIdentityReader
{
    /// <returns>A identidade atual, ou <c>null</c> se não existir (ausência confirmada).</returns>
    /// <exception cref="Exception">Qualquer falha de leitura (indisponibilidade, permissão) propaga: NÃO equivale a "inexistente".</exception>
    Task<ProvisioningIdentity?> GetAsync(Guid personId, CancellationToken cancellationToken = default);
}

/// <summary>Implementação sobre a visão PostgreSQL <c>identity.identities_for_directory</c>.</summary>
public sealed class StoreProvisioningIdentityReader(ProvisioningIdentityStore store) : IProvisioningIdentityReader
{
    public Task<ProvisioningIdentity?> GetAsync(Guid personId, CancellationToken cancellationToken = default) => store.GetAsync(personId, cancellationToken);
}
