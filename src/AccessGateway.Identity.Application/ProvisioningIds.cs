using System.Security.Cryptography;
using System.Text;
using AccessGateway.Identity.Persistence;

namespace AccessGateway.Identity.Application;

/// <summary>
/// Identificadores ESTÁVEIS das intenções de provisionamento. Derivados de (tipo, PersonId, versão RESULTANTE da identidade): cada transição de
/// versão acontece uma única vez, então a mesma intenção sempre tem o mesmo id e nunca é duplicada na fila.
/// </summary>
internal static class ProvisioningIds
{
    public static ProvisioningIntent Intent(ProvisioningKind kind, Guid personId, long resultingVersion)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"accessgateway:provisioning:v1:{kind}:{personId:N}:{resultingVersion}"));
        var bytes = hash.AsSpan(0, 16).ToArray();
        bytes[6] = (byte)((bytes[6] & 0x0F) | 0x80); // versão 8 (uuid personalizado)
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80);
        return new ProvisioningIntent(new Guid(bytes, bigEndian: true), kind);
    }
}
