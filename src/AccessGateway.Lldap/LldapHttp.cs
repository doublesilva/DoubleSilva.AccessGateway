namespace AccessGateway.Lldap;

/// <summary>
/// <see cref="HttpClient"/> recomendado para o GraphQL. O essencial é <c>UseCookies = false</c>: o login do LLDAP devolve o JWT também em cookie e,
/// com cookies ligados, o cliente HTTP o reenvia sozinho; o servidor passa a autenticar pelo cookie e o controle de token da biblioteca
/// (renovação, 401) deixa de valer (medido na T09.4.2: um Bearer inválido foi aceito por causa do cookie).
/// </summary>
public static class LldapHttp
{
    /// <summary>Handler sem cookies, sem redirecionamento e com a validação normal de certificado (nunca desativada).</summary>
    public static SocketsHttpHandler CreateHandler() => new()
    {
        UseCookies = false,
        AllowAutoRedirect = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5), // reavalia o DNS do contêiner depois de recriações
    };

    /// <summary>Cliente com <c>Timeout</c> infinito: o prazo de cada requisição é imposto pela biblioteca (<see cref="LldapGraphQlOptions.RequestTimeout"/>).</summary>
    public static HttpClient Create(HttpMessageHandler? handler = null)
        => new(handler ?? CreateHandler()) { Timeout = Timeout.InfiniteTimeSpan };
}
