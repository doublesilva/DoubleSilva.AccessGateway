using System.Text.RegularExpressions;

namespace AccessGateway.Identity;

/// <summary>
/// Username de pessoa: chave de login, base do <c>sub</c> do Authelia e <c>user_id</c> no LLDAP. <b>Imutável e nunca reutilizado</b>
/// (T09.3.9b.1): o tipo não tem operação de renomear, e a identidade não expõe nenhuma.
/// Normalização: espaços nas pontas removidos e minúsculas (invariante). Regra: <c>^[a-z][a-z0-9._-]{1,31}$</c> (a mesma do
/// AccessGateway.Users e do contrato de identidade). Nomes de contas técnicas e administrativas são <see cref="IdentityErrorCode.Reserved"/>.
/// </summary>
public sealed partial class Username : IEquatable<Username>
{
    /// <summary>Contas técnicas/administrativas existentes ou previstas: nunca podem ser usernames de pessoas.</summary>
    private static readonly HashSet<string> ReservedNames = new(StringComparer.Ordinal)
    {
        "admin", "administrator", "root", "authelia", "lldap", "gateway", "gateway-api", "gateway-pw", "system", "service", "postmaster",
        "noreply", "no-reply",
    };

    /// <summary>Prefixos reservados a contas técnicas (as contas do AccessGateway são <c>gateway-*</c>; <c>svc-</c> e <c>lldap</c> são do contrato).</summary>
    private static readonly string[] ReservedPrefixes = ["svc-", "svc.", "svc_", "gateway-", "lldap"];

    private Username(string value) => Value = value;

    public string Value { get; }

    public static Result<Username> Create(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return Result<Username>.Fail(IdentityField.Username, IdentityErrorCode.Required);
        var value = input.Trim().ToLowerInvariant();
        if (value.Length < 2) return Result<Username>.Fail(IdentityField.Username, IdentityErrorCode.TooShort);
        if (value.Length > 32) return Result<Username>.Fail(IdentityField.Username, IdentityErrorCode.TooLong);
        if (!Pattern().IsMatch(value)) return Result<Username>.Fail(IdentityField.Username, IdentityErrorCode.InvalidFormat);
        if (IsReserved(value)) return Result<Username>.Fail(IdentityField.Username, IdentityErrorCode.Reserved);
        return Result<Username>.Ok(new Username(value));
    }

    /// <summary>Indica se o nome é de conta técnica/administrativa (útil para recusar identidades humanas com esses nomes).</summary>
    public static bool IsReserved(string normalized)
        => ReservedNames.Contains(normalized) || ReservedPrefixes.Any(p => normalized.StartsWith(p, StringComparison.Ordinal));

    public bool Equals(Username? other) => other is not null && string.Equals(Value, other.Value, StringComparison.Ordinal);

    public override bool Equals(object? obj) => Equals(obj as Username);

    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Value);

    /// <summary>O username é um identificador público (aparece no portal e no claim <c>preferred_username</c>).</summary>
    public override string ToString() => Value;

    [GeneratedRegex("^[a-z][a-z0-9._-]{1,31}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex Pattern();
}
