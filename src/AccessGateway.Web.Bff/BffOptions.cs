using Microsoft.Extensions.Options;

namespace AccessGateway.Web.Bff;

/// <summary>Configuração do BFF (seção <c>Bff</c>). Segredos só por arquivo; nada de valor padrão inseguro.</summary>
public sealed class BffOptions
{
    public const string Section = "Bff";

    /// <summary>Emissor OIDC (<c>iss</c>) do Authelia, por exemplo https://auth.example.com.</summary>
    public string Authority { get; set; } = "";

    /// <summary>Endereço do documento de descoberta, quando diferente de {Authority}/.well-known/openid-configuration (rede interna).</summary>
    public string? MetadataAddress { get; set; }

    public bool RequireHttpsMetadata { get; set; } = true;

    /// <summary>Só laboratório: permite metadados em http (exige <c>RequireHttpsMetadata=false</c>).</summary>
    public bool AllowInsecureMetadata { get; set; }

    /// <summary>Cliente OIDC confidencial do Authelia (Authorization Code + PKCE, <c>client_secret_post</c>).</summary>
    public string ClientId { get; set; } = "";

    public string ClientSecretFile { get; set; } = "";

    public string Scopes { get; set; } = "openid profile email groups";

    /// <summary>Base da Admin API (rede interna), por exemplo http://admin-api:8080.</summary>
    public string AdminApiBaseUrl { get; set; } = "";

    /// <summary>Origem pública do portal (esquema + host[:porta], sem caminho), usada para montar os links de convite. Vem da configuração, nunca de cabeçalhos do cliente.</summary>
    public string PublicBaseUrl { get; set; } = "";

    public string AdminGroup { get; set; } = "gateway-admin";

    public string GroupsClaim { get; set; } = "groups";

    /// <summary>Duração máxima da sessão; nunca passa da validade do access token (não há refresh token: ao expirar, novo login).</summary>
    public int SessionMaxMinutes { get; set; } = 480;

    /// <summary>Só laboratório: cookies sem o atributo Secure e sem prefixo __Host- (HTTP puro).</summary>
    public bool AllowInsecureCookies { get; set; }

    /// <summary>Diretório com o build do React (index.html). Vazio ⇒ o BFF não serve arquivos estáticos.</summary>
    public string WebRoot { get; set; } = "";

    public int UpstreamTimeoutSeconds { get; set; } = 15;

    /// <summary>
    /// Meu Perfil (T09.10.8). Desligado (padrão): comportamento anterior — só quem está em <see cref="AdminGroup"/> recebe sessão e <c>/api/me</c> não existe.
    /// Ligado: qualquer usuário autenticado recebe sessão, mas SÓ <c>/api/me</c> e <c>/api/me/cpf</c> lhe são encaminhados; as rotas administrativas continuam exigindo o grupo administrativo.
    /// O cliente OIDC do BFF precisa então ter também a audience de perfil no Authelia.
    /// GET /api/me também transporta Bearer de integrações sem cookie; sua autenticação e concessão
    /// de atributos continuam exclusivamente na política de perfil da API. PUT permanece cookie + CSRF.
    /// </summary>
    public bool ProfileEnabled { get; set; }
}

public sealed class BffOptionsValidator : IValidateOptions<BffOptions>
{
    public ValidateOptionsResult Validate(string? name, BffOptions o)
    {
        var errors = new List<string>();
        if (!Uri.TryCreate(o.Authority, UriKind.Absolute, out var authority)) errors.Add("Bff:Authority inválido");
        else if (authority.Scheme != Uri.UriSchemeHttps && !(o.AllowInsecureMetadata && !o.RequireHttpsMetadata)) errors.Add("Bff:Authority deve ser https");
        if (o.MetadataAddress is not null && !Uri.TryCreate(o.MetadataAddress, UriKind.Absolute, out _)) errors.Add("Bff:MetadataAddress inválido");
        if (!o.RequireHttpsMetadata && !o.AllowInsecureMetadata) errors.Add("Bff:RequireHttpsMetadata=false exige AllowInsecureMetadata=true (apenas laboratório)");
        if (o.RequireHttpsMetadata && o.MetadataAddress is not null && !o.MetadataAddress.StartsWith("https://", StringComparison.Ordinal)) errors.Add("Bff:MetadataAddress deve ser https");
        if (string.IsNullOrWhiteSpace(o.ClientId)) errors.Add("Bff:ClientId é obrigatório");
        if (string.IsNullOrWhiteSpace(o.ClientSecretFile) || !File.Exists(o.ClientSecretFile)) errors.Add("Bff:ClientSecretFile ausente ou inexistente");
        if (!Uri.TryCreate(o.AdminApiBaseUrl, UriKind.Absolute, out var api) || (api.Scheme != Uri.UriSchemeHttp && api.Scheme != Uri.UriSchemeHttps)) errors.Add("Bff:AdminApiBaseUrl inválido");
        if (!Uri.TryCreate(o.PublicBaseUrl, UriKind.Absolute, out var pub) || (pub.Scheme != Uri.UriSchemeHttps && !(pub.Scheme == Uri.UriSchemeHttp && o.AllowInsecureCookies))
            || !(pub.AbsolutePath is "/" or "") || pub.Query.Length > 0 || pub.Fragment.Length > 0 || pub.UserInfo.Length > 0)
            errors.Add("Bff:PublicBaseUrl deve ser uma origem https absoluta, sem caminho, consulta ou credenciais (http só com AllowInsecureCookies, em laboratório)");
        if (string.IsNullOrWhiteSpace(o.AdminGroup)) errors.Add("Bff:AdminGroup é obrigatório");
        if (string.IsNullOrWhiteSpace(o.GroupsClaim)) errors.Add("Bff:GroupsClaim é obrigatório");
        var scopes = o.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (!scopes.Contains("openid")) errors.Add("Bff:Scopes deve incluir openid");
        if (scopes.Contains("offline_access")) errors.Add("Bff:Scopes não pode pedir offline_access (o BFF não guarda refresh tokens)");
        if (o.SessionMaxMinutes is < 5 or > 1440) errors.Add("Bff:SessionMaxMinutes fora de 5–1440");
        if (o.UpstreamTimeoutSeconds is < 1 or > 120) errors.Add("Bff:UpstreamTimeoutSeconds fora de 1–120");
        if (!string.IsNullOrWhiteSpace(o.WebRoot) && !Directory.Exists(o.WebRoot)) errors.Add("Bff:WebRoot inexistente");
        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }
}
