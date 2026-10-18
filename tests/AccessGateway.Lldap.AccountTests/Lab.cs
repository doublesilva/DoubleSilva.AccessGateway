using System.Net.Http.Json;
using System.Text.Json;

namespace AccessGateway.Lldap.AccountTests;

/// <summary>Ambiente do laboratório (run.sh): segredos dos arquivos provisionados pelo script, como a API futura os lerá.</summary>
internal static class Lab
{
    public static string Host => Environment.GetEnvironmentVariable("LLDAP_HOST") ?? "lldap";

    public static string Root => Environment.GetEnvironmentVariable("GW_ROOT") ?? "/srv";

    public static string TlsCase => Environment.GetEnvironmentVariable("LLDAP_TLS_CASE") ?? "";

    public static ISecretSource ApiSecret => new FileSecretSource($"{Root}/secrets/gateway-api/LLDAP_ADMIN_PASSWORD");

    public static ISecretSource PwSecret => new FileSecretSource($"{Root}/secrets/gateway-pw/LDAP_PASSWORD");

    public const string BaseDn = "dc=example,dc=test";

    public static LldapGraphQlOptions GraphQl(string user, ISecretSource secret, string? baseUri = null) => new()
    {
        BaseUri = new Uri(baseUri ?? $"http://{Host}:17170/"),
        UserName = user,
        Password = secret,
        RequestTimeout = TimeSpan.FromSeconds(10),
        AllowInsecureTransport = baseUri is null || baseUri.StartsWith("http:", StringComparison.Ordinal),
    };

    public static LdapPasswordOptions Ldap(string user, ISecretSource secret, string? host = null, int port = 3890, bool tls = false) => new()
    {
        Host = host ?? Host,
        Port = port,
        BaseDn = BaseDn,
        UserName = user,
        Password = secret,
        UseTls = tls,
        AllowInsecureTransport = !tls,
        Timeout = TimeSpan.FromSeconds(10),
    };

    public static LldapDirectory Directory(string user, ISecretSource secret, string? baseUri = null)
        => new(LldapHttp.Create(), GraphQl(user, secret, baseUri));

    public static string Uid(string prefix) => $"{prefix}-{Guid.NewGuid().ToString("N")[..8]}";

    /// <summary>Senha de teste. É anotada em /state/passwords.txt (só no laboratório) para o run.sh varrer os logs atrás dela.</summary>
    public static string NewPassword()
    {
        var pw = $"Lab!{Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(10)).ToLowerInvariant()}Zz9";
        if (System.IO.Directory.Exists("/state"))
        {
            lock (Gate) File.AppendAllLines("/state/passwords.txt", [pw]);
        }

        return pw;
    }

    private static readonly object Gate = new();

    public static async Task<LldapException> Fails(Func<Task> act)
    {
        try
        {
            await act();
        }
        catch (LldapException e)
        {
            return e;
        }

        throw new Xunit.Sdk.XunitException("A operação deveria ter falhado com LldapException.");
    }
}

/// <summary>GraphQL cru autenticado como uma conta técnica: cobre o que a biblioteca (por escopo) não faz, como criar grupo e atributo.</summary>
internal sealed class RawGraphQl(string user, ISecretSource secret) : IDisposable
{
    private readonly HttpClient _http = LldapHttp.Create();
    private string? _token;

    public async Task<(JsonElement Data, string? Error)> RunAsync(string query)
    {
        _token ??= await LoginAsync();
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://{Lab.Host}:17170/api/graphql") { Content = JsonContent.Create(new { query }) };
        request.Headers.Authorization = new("Bearer", _token);
        using var response = await _http.SendAsync(request);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        var error = json.TryGetProperty("errors", out var e) ? e[0].GetProperty("message").GetString() : null;
        return (json.TryGetProperty("data", out var d) ? d : default, error);
    }

    private async Task<string> LoginAsync()
    {
        using var response = await _http.PostAsJsonAsync($"http://{Lab.Host}:17170/auth/simple/login", new { username = user, password = await secret.GetSecretAsync() });
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!;
    }

    public void Dispose() => _http.Dispose();
}
