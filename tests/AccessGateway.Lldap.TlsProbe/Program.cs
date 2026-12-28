using AccessGateway.Lldap;

// Sonda TLS: imprime linhas CHAVE=VALOR (nunca segredos). Variáveis: LLDAPS_HOST, LLDAPS_PORT, HTTPS_URL, TARGET_USER, SECRETS_DIR.
//   tls      HTTPS (leitura e escrita) + LDAPS (Password Modify e bind) com as credenciais dos arquivos provisionados
//   cookies  HttpClient da biblioteca (sem cookies) × HttpClient padrão (com cookies) diante de um Bearer inválido
var mode = args.Length > 0 ? args[0] : "tls";
var ldapsHost = Environment.GetEnvironmentVariable("LLDAPS_HOST") ?? "lldap";
var ldapsPort = int.Parse(Environment.GetEnvironmentVariable("LLDAPS_PORT") ?? "6360");
var httpsUrl = Environment.GetEnvironmentVariable("HTTPS_URL") ?? "https://lldap-gql/";
var target = Environment.GetEnvironmentVariable("TARGET_USER") ?? "alvo";
var secrets = Environment.GetEnvironmentVariable("SECRETS_DIR") ?? "/srv/secrets";
var api = new FileSecretSource($"{secrets}/gateway-api/LLDAP_ADMIN_PASSWORD");
var pw = new FileSecretSource($"{secrets}/gateway-pw/LDAP_PASSWORD");

LldapGraphQlOptions Gql() => new() { BaseUri = new Uri(httpsUrl), UserName = "gateway-api", Password = api, RequestTimeout = TimeSpan.FromSeconds(8) };

static string Describe(Exception e) => e is LldapException l ? $"{l.Kind}/{l.WriteOutcome}" : e.GetType().Name;

async Task<string> Try(Func<Task> act)
{
    try { await act(); return "OK"; }
    catch (Exception e) { return Describe(e); }
}

if (mode == "cookies")
{
    foreach (var (label, inner) in new (string, Func<HttpMessageHandler>)[] { ("lib", () => LldapHttp.CreateHandler()), ("default", () => new HttpClientHandler()) })
    {
        var spy = new Spy(inner());
        using var http = new HttpClient(spy) { Timeout = Timeout.InfiniteTimeSpan };
        using var dir = new LldapDirectory(http, Gql());
        await dir.GetUserAsync("gateway-api"); // login + 1ª consulta
        spy.CorruptNext = true;
        var r = await Try(() => dir.GetUserAsync("gateway-api"));
        Console.WriteLine($"COOKIES_{label.ToUpperInvariant()}_RESULT={r}");
        Console.WriteLine($"COOKIES_{label.ToUpperInvariant()}_STATUSES={string.Join(",", spy.Statuses)}");
    }

    return 0;
}

using (var http = LldapHttp.Create())
using (var dir = new LldapDirectory(http, Gql()))
using (var ldaps = new LdapPasswordClient(new LdapPasswordOptions
{
    Host = ldapsHost, Port = ldapsPort, BaseDn = Environment.GetEnvironmentVariable("LLDAP_BASE_DN") ?? "dc=example,dc=test", UserName = "gateway-pw", Password = pw, UseTls = true, Timeout = TimeSpan.FromSeconds(8),
}))
{
    Console.WriteLine($"HTTPS_LIST={await Try(() => dir.ListUsersAsync())}");
    var uid = $"tls-{Guid.NewGuid():N}"[..12];
    Console.WriteLine($"HTTPS_WRITE={await Try(() => dir.CreateUserAsync(new NewLldapUser(uid, $"{uid}@lab.test", "TLS")))}");
    var password = $"Lab!{Guid.NewGuid():N}Zz9";
    if (Directory.Exists("/state")) File.AppendAllLines("/state/passwords.txt", [password]);
    Console.WriteLine($"LDAPS_SETPW={await Try(() => ldaps.SetPasswordAsync(target, password))}");
    var ok = false;
    var v = await Try(async () => ok = await ldaps.VerifyPasswordAsync(target, password));
    Console.WriteLine($"LDAPS_VERIFY={(v == "OK" ? (ok ? "OK" : "WRONG") : v)}");
}

return 0;

sealed class Spy(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    public bool CorruptNext { get; set; }

    public List<int> Statuses { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (CorruptNext && request.RequestUri!.AbsolutePath == "/api/graphql")
        {
            CorruptNext = false;
            request.Headers.Authorization = new("Bearer", "token.invalido.lab");
        }

        var response = await base.SendAsync(request, ct);
        Statuses.Add((int)response.StatusCode);
        return response;
    }
}
