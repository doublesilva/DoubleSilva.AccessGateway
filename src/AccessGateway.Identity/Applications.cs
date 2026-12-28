using System.Text.RegularExpressions;

namespace AccessGateway.Identity;

/// <summary>Nível de acesso de uma identidade em UMA aplicação. Não confere nenhum privilégio no Access Gateway nem no diretório.</summary>
public enum AccessLevel
{
    User,
    Admin,
}

/// <summary>Erro de validação do catálogo: nome do campo + código curto estável. Nunca o valor informado.</summary>
public readonly record struct CatalogError(string Field, string Code);

/// <summary>Regras do catálogo de aplicações (registro de autorização; não provisiona clientes OIDC).</summary>
public static partial class ApplicationRules
{
    public const int KeyMaxLength = 32;

    public const int NameMaxLength = 100;

    public const int DescriptionMaxLength = 500;

    /// <summary>Chaves reservadas: nomes do próprio Access Gateway, do diretório e do provedor de identidade. Uma aplicação não pode se passar por eles.</summary>
    public static readonly IReadOnlySet<string> ReservedKeys = new HashSet<string>(StringComparer.Ordinal)
    {
        "gateway", "gateway-admin", "gateway-disabled", "accessgateway", "access-gateway", "admin", "administrator", "root", "system", "service", "service-accounts",
        "authelia", "lldap", "caddy", "oidc", "auth", "sso", "api", "bff", "portal", "home-admin", "home-user", "default", "null", "undefined",
    };

    [GeneratedRegex("^[a-z][a-z0-9-]{1,31}$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyPattern();

    /// <summary>Chave em minúsculas ASCII, 2–32 caracteres, letras/dígitos/hífen, começando por letra, sem hífen no fim, fora da lista reservada.</summary>
    public static CatalogError? ValidateKey(string? key)
    {
        if (string.IsNullOrEmpty(key)) return new("key", "Required");
        if (!KeyPattern().IsMatch(key) || key.EndsWith('-') || key.Contains("--", StringComparison.Ordinal)) return new("key", "Invalid");
        if (ReservedKeys.Contains(key) || key.StartsWith("roles-", StringComparison.Ordinal) || key.StartsWith("gateway-", StringComparison.Ordinal)) return new("key", "Reserved");
        return null;
    }

    public static CatalogError? ValidateName(string? name)
    {
        var n = name?.Trim();
        if (string.IsNullOrEmpty(n)) return new("name", "Required");
        if (n.Length > NameMaxLength) return new("name", "TooLong");
        if (n.Any(char.IsControl)) return new("name", "Invalid");
        return null;
    }

    public static CatalogError? ValidateDescription(string? description)
    {
        if (description is null) return null;
        var d = description.Trim();
        if (d.Length > DescriptionMaxLength) return new("description", "TooLong");
        if (d.Any(c => char.IsControl(c) && c is not ('\n' or '\r'))) return new("description", "Invalid");
        return null;
    }

    public static string? NormalizeDescription(string? description) => string.IsNullOrWhiteSpace(description) ? null : description.Trim();
}

/// <summary>Motivo da decisão local de acesso.</summary>
public enum AccessReason
{
    Granted,
    NoBinding,
    IdentityNotActive,
    ApplicationDisabled,
}

/// <summary>Decisão local (PostgreSQL) sobre o acesso de uma identidade a uma aplicação. NÃO é a projeção no diretório nem no provedor: é só a regra de negócio.</summary>
public readonly record struct AccessDecision(bool IsEffective, AccessReason Reason);

public static class ApplicationAccessPolicy
{
    /// <summary>
    /// Só identidade <see cref="IdentityStatus.Active"/>, aplicação habilitada e vínculo existente concedem acesso efetivo. Ausência de vínculo = sem permissão. Grupos técnicos
    /// (home-admin, home-user…) e o nível Admin de uma aplicação não entram nesta conta.
    /// </summary>
    public static AccessDecision Decide(IdentityStatus identity, bool applicationEnabled, AccessLevel? level)
    {
        if (level is null) return new(false, AccessReason.NoBinding);
        if (identity != IdentityStatus.Active) return new(false, AccessReason.IdentityNotActive);
        if (!applicationEnabled) return new(false, AccessReason.ApplicationDisabled);
        return new(true, AccessReason.Granted);
    }
}
