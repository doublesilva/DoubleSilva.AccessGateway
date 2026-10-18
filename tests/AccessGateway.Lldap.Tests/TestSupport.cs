using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace AccessGateway.Lldap.Tests;

/// <summary>Teste de integração: só roda quando LLDAP_HOST aponta para o LLDAP descartável (tests/AccessGateway.Lldap.Tests/run-integration.sh).</summary>
public sealed class LldapFactAttribute : FactAttribute
{
    public LldapFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("LLDAP_HOST") is null) Skip = "Sem LLDAP descartável (LLDAP_HOST ausente).";
    }
}

internal sealed class FakeClock(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}

internal sealed class FakeHandler(Func<HttpRequestMessage, string, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
{
    public List<(string Path, string? Token, string Body)> Requests { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(ct);
        lock (Requests) Requests.Add((request.RequestUri!.AbsolutePath, request.Headers.Authorization?.Parameter, body));
        return await respond(request, body, ct);
    }
}

internal static class Fake
{
    public static string Jwt(int lifetimeSeconds, string tag, long iat = 1_800_000_000)
    {
        static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return $"{B64("{\"alg\":\"HS256\"}")}.{B64($"{{\"exp\":{iat + lifetimeSeconds},\"iat\":{iat},\"jti\":\"{tag}\"}}")}.assinatura";
    }

    public static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK)
        => new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public static string Login(string token) => JsonSerializer.Serialize(new { token, refreshToken = "r" });

    public static string UserJson(string id) => JsonSerializer.Serialize(new
    {
        data = new
        {
            user = new
            {
                id, email = $"{id}@lab.test", displayName = "X", uuid = Guid.NewGuid(), creationDate = "2026-10-18T10:00:00Z",
                attributes = Array.Empty<object>(), groups = Array.Empty<object>(),
            },
        },
    });

    public static string GraphQlError(string message) => JsonSerializer.Serialize(new { data = (object?)null, errors = new[] { new { message } } });

    public static LldapGraphQlOptions Options(string password = "senha-admin-lab", TimeSpan? timeout = null) => new()
    {
        BaseUri = new Uri("http://lldap.invalid:17170/"),
        UserName = "gateway-api",
        Password = new StaticSecretSource(password),
        RequestTimeout = timeout ?? TimeSpan.FromSeconds(5),
        AllowInsecureTransport = true,
    };
}

/// <summary>Servidor TCP que aceita e nunca responde: simula um LLDAP pendurado (equivalente ao contêiner pausado).</summary>
internal sealed class Blackhole : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly List<TcpClient> _clients = [];

    public Blackhole()
    {
        _listener.Start();
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    var c = await _listener.AcceptTcpClientAsync();
                    lock (_clients) _clients.Add(c);
                }
            }
            catch (Exception e) when (e is ObjectDisposedException or SocketException or InvalidOperationException)
            {
            }
        });
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public static int ClosedPort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    public void Dispose()
    {
        _listener.Stop();
        lock (_clients)
        {
            foreach (var c in _clients) c.Dispose();
        }
    }
}
