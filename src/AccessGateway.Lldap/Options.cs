namespace AccessGateway.Lldap;

/// <summary>
/// Configuração do GraphQL administrativo. A conta precisa de <c>lldap_admin</c> (T09.4.1) e é DIFERENTE da conta usada para senha.
/// </summary>
public sealed record LldapGraphQlOptions
{
    public required Uri BaseUri { get; init; }

    public required string UserName { get; init; }

    public required ISecretSource Password { get; init; }

    /// <summary>Prazo de cada requisição HTTP (inclui o login). O <c>HttpClient.Timeout</c> deve ficar infinito: o prazo é daqui.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Renova o token este tempo antes de expirar, evitando uma requisição que morra no meio.</summary>
    public TimeSpan TokenRenewalMargin { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>Permite <c>http://</c>. Só para a rede interna do compose; o padrão exige <c>https://</c> com certificado válido.</summary>
    public bool AllowInsecureTransport { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(BaseUri);
        ArgumentException.ThrowIfNullOrWhiteSpace(UserName);
        ArgumentNullException.ThrowIfNull(Password);
        if (RequestTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(RequestTimeout));
        if (BaseUri.Scheme == Uri.UriSchemeHttp && !AllowInsecureTransport)
            throw new ArgumentException("HTTP sem TLS exige AllowInsecureTransport (apenas rede interna).", nameof(BaseUri));
        if (BaseUri.Scheme != Uri.UriSchemeHttp && BaseUri.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("O esquema deve ser http ou https.", nameof(BaseUri));
    }
}

/// <summary>
/// Configuração do LDAP (Password Modify). A conta pode ser <c>lldap_password_manager</c>: não cria usuários, não redefine senha de <c>lldap_admin</c>.
/// </summary>
public sealed record LdapPasswordOptions
{
    public required string Host { get; init; }

    public int Port { get; init; } = 636;

    public required string BaseDn { get; init; }

    public required string UserName { get; init; }

    public required ISecretSource Password { get; init; }

    /// <summary>LDAPS com validação normal do certificado (sem callback que aceite certificado inválido).</summary>
    public bool UseTls { get; init; } = true;

    /// <summary>Permite LDAP em texto claro (a senha trafega sem cifra). Só para a rede interna do compose.</summary>
    public bool AllowInsecureTransport { get; init; }

    /// <summary>Prazo de bind e de cada operação. Imposto pela biblioteca: o do .NET não vale para o bind (T09.4.1).</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Máximo de operações LDAP em andamento, contando as que passaram do prazo e cuja thread ainda não voltou.
    /// Evita esgotar o processo contra um servidor pendurado.
    /// </summary>
    public int MaxPendingOperations { get; init; } = 8;

    internal void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(Host);
        ArgumentException.ThrowIfNullOrWhiteSpace(BaseDn);
        ArgumentException.ThrowIfNullOrWhiteSpace(UserName);
        ArgumentNullException.ThrowIfNull(Password);
        if (Timeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(Timeout));
        if (MaxPendingOperations < 1) throw new ArgumentOutOfRangeException(nameof(MaxPendingOperations));
        if (!UseTls && !AllowInsecureTransport)
            throw new ArgumentException("LDAP sem TLS exige AllowInsecureTransport (apenas rede interna).", nameof(UseTls));
    }
}
