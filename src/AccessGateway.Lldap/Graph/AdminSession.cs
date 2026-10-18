using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace AccessGateway.Lldap.Graph;

/// <summary>
/// Sessão administrativa do GraphQL: JWT só em memória, renovado (a) antes de expirar, pela margem configurada, e (b) uma vez, por novo login,
/// quando o servidor devolve 401. A senha é lida da <see cref="ISecretSource"/> a cada login (rotação sem reinício) e nunca guardada.
/// Um único login por vez (chamadas concorrentes esperam o mesmo).
/// </summary>
internal sealed class AdminSession(HttpClient http, LldapGraphQlOptions options, TimeProvider clock) : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _sync = new();
    private string? _token;
    private DateTimeOffset _renewAt;
    private int _loginCount;

    /// <summary>Quantos logins foram feitos (diagnóstico e testes).</summary>
    public int LoginCount => Volatile.Read(ref _loginCount);

    public async Task<string> GetTokenAsync(string operation, bool isWrite, CancellationToken ct)
    {
        if (TryCached(out var cached)) return cached;
        await _gate.WaitAsync(ct);
        try
        {
            if (TryCached(out cached)) return cached;
            var token = await LoginAsync(operation, isWrite, ct);
            var now = clock.GetUtcNow();
            var lifetime = TokenLifetime(token) ?? TimeSpan.FromMinutes(5);
            _renewAt = now + lifetime - options.TokenRenewalMargin;
            _token = token;
            return token;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Descarta o token que o servidor recusou (só se ainda for o atual: outro chamador pode já ter renovado).</summary>
    public void Invalidate(string rejected)
    {
        lock (_sync)
        {
            if (_token == rejected) _token = null;
        }
    }

    private bool TryCached(out string token)
    {
        token = _token ?? string.Empty;
        return _token is not null && clock.GetUtcNow() < _renewAt;
    }

    private async Task<string> LoginAsync(string operation, bool isWrite, CancellationToken ct)
    {
        var password = await options.Password.GetSecretAsync(ct);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(options.RequestTimeout);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(options.BaseUri, "auth/simple/login"))
            {
                Content = JsonContent.Create(new { username = options.UserName, password }),
            };
            using var response = await http.SendAsync(request, cts.Token);
            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.BadRequest)
                throw Failures.Simple(LldapErrorKind.InvalidCredentials, operation, isWrite);
            if (!response.IsSuccessStatusCode)
                throw Failures.Simple(LldapErrorKind.Unavailable, operation, isWrite);
            var body = await response.Content.ReadFromJsonAsync<JsonElement>(cts.Token);
            Interlocked.Increment(ref _loginCount);
            return body.GetProperty("token").GetString() ?? throw Failures.Simple(LldapErrorKind.Unavailable, operation, isWrite);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw Failures.Timeout(operation, isWrite, requestMayHaveBeenSent: false); // o login não altera nada
        }
        catch (HttpRequestException e)
        {
            throw Failures.Simple(LldapErrorKind.Unavailable, operation, isWrite, e);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException { Source: "System.Text.Json" })
        {
            throw Failures.Simple(LldapErrorKind.Unavailable, operation, isWrite);
        }
    }

    internal static TimeSpan? TokenLifetime(string jwt)
    {
        try
        {
            var payload = jwt.Split('.')[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Convert.FromBase64String(payload));
            var exp = doc.RootElement.GetProperty("exp").GetInt64();
            var iat = doc.RootElement.GetProperty("iat").GetInt64();
            return TimeSpan.FromSeconds(exp - iat);
        }
        catch (Exception e) when (e is FormatException or KeyNotFoundException or JsonException or IndexOutOfRangeException or InvalidOperationException)
        {
            return null;
        }
    }

    public void Dispose() => _gate.Dispose();
}
