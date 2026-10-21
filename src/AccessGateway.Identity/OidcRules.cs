using System.Text.RegularExpressions;

namespace AccessGateway.Identity;

/// <summary>Validação explícita da identidade OIDC (<c>iss</c> + <c>sub</c>) usada no vínculo com o PersonId (T09.9.2).</summary>
public static partial class OidcRules
{
    public const int MaxLength = 256;

    [GeneratedRegex("^[\\x21-\\x7E]{1,256}$", RegexOptions.CultureInvariant)]
    private static partial Regex Printable();

    /// <summary>Emissor: URL absoluta http(s) sem consulta, fragmento nem credenciais, ASCII visível; o resto (https obrigatório) é política de implantação.</summary>
    public static CatalogError? ValidateIssuer(string? issuer)
    {
        if (string.IsNullOrEmpty(issuer)) return new("issuer", "Required");
        if (!Printable().IsMatch(issuer) || !Uri.TryCreate(issuer, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttps && u.Scheme != Uri.UriSchemeHttp)
            || u.Query.Length > 0 || u.Fragment.Length > 0 || u.UserInfo.Length > 0) return new("issuer", "Invalid");
        return null;
    }

    /// <summary>Subject: o identificador opaco do provedor, ASCII visível sem espaços, 1–256. Nunca derivado de e-mail ou username.</summary>
    public static CatalogError? ValidateSubject(string? subject)
    {
        if (string.IsNullOrEmpty(subject)) return new("subject", "Required");
        return Printable().IsMatch(subject) ? null : new("subject", "Invalid");
    }
}
