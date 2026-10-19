using System.Text.RegularExpressions;

namespace AccessGateway.Identity;

/// <summary>
/// E-mail de pessoa (único; login alternativo no Authelia; claim <c>email</c>).
/// Normalização: espaços nas pontas removidos e <b>tudo em minúsculas</b> (o LLDAP compara e-mails sem caixa; T09.3.9b.1).
/// Regra deliberadamente conservadora e determinística: só ASCII; parte local com <c>a-z 0-9 . _ % + -</c> (sem ponto no início, no fim
/// ou repetido), até 64 caracteres; domínio com ao menos dois rótulos <c>a-z 0-9 -</c> (sem hífen nas pontas) e TLD só com letras;
/// total até 254. Endereços internacionalizados (IDN/UTF-8) e com aspas são recusados.
/// </summary>
public sealed partial class EmailAddress : IEquatable<EmailAddress>
{
    public const int MaxLength = 254;

    private EmailAddress(string value) => Value = value;

    public string Value { get; }

    public static Result<EmailAddress> Create(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return Result<EmailAddress>.Fail(IdentityField.Email, IdentityErrorCode.Required);
        var value = input.Trim().ToLowerInvariant();
        if (value.Length > MaxLength) return Result<EmailAddress>.Fail(IdentityField.Email, IdentityErrorCode.TooLong);
        if (value.Any(c => c > 0x7e || c < 0x21)) return Result<EmailAddress>.Fail(IdentityField.Email, IdentityErrorCode.InvalidCharacters);
        var at = value.IndexOf('@');
        if (at <= 0 || at != value.LastIndexOf('@')) return Result<EmailAddress>.Fail(IdentityField.Email, IdentityErrorCode.InvalidFormat);
        if (at > 64) return Result<EmailAddress>.Fail(IdentityField.Email, IdentityErrorCode.TooLong);
        if (!LocalPattern().IsMatch(value[..at]) || !DomainPattern().IsMatch(value[(at + 1)..]))
            return Result<EmailAddress>.Fail(IdentityField.Email, IdentityErrorCode.InvalidFormat);
        return Result<EmailAddress>.Ok(new EmailAddress(value));
    }

    public bool Equals(EmailAddress? other) => other is not null && string.Equals(Value, other.Value, StringComparison.Ordinal);

    public override bool Equals(object? obj) => Equals(obj as EmailAddress);

    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Value);

    /// <summary>Mascarado (dado pessoal): primeira letra da parte local e o domínio, ex.: <c>a***@example.com</c>.</summary>
    public override string ToString() => $"{Value[0]}***{Value[Value.IndexOf('@')..]}";

    [GeneratedRegex("^[a-z0-9_%+-]+(\\.[a-z0-9_%+-]+)*\\z", RegexOptions.CultureInvariant)]
    private static partial Regex LocalPattern();

    [GeneratedRegex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex DomainPattern();
}
