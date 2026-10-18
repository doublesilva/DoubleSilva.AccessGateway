using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace LldapDotnetSpike.Client;

/// <summary>
/// GraphQL administrativo do LLDAP 0.6.3 (POST /api/graphql) autenticado por JWT (POST /auth/simple/login).
/// Sem biblioteca GraphQL: o schema é pequeno e fixo, e as consultas são strings com variáveis (nunca interpolação de entrada).
/// A senha é lida do provedor só no login e nunca é guardada; o token fica em memória e é renovado por novo login.
/// </summary>
public sealed class LldapGraphQlClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly string _user;
    private readonly Func<string> _password;
    private readonly SemaphoreSlim _loginLock = new(1, 1);
    private string? _token;

    public LldapGraphQlClient(LldapOptions options, string user, Func<string> passwordProvider)
    {
        _http = new HttpClient { BaseAddress = new Uri(options.BaseUrl), Timeout = options.Timeout };
        _user = user;
        _password = passwordProvider;
    }

    /// <summary>Validade (segundos) do último token, lida dos claims exp/iat sem expor o token.</summary>
    public int? LastTokenLifetimeSeconds { get; private set; }

    public async Task LoginAsync(CancellationToken ct = default)
    {
        await _loginLock.WaitAsync(ct);
        try
        {
            using var response = await SendAsync(() => _http.PostAsJsonAsync("/auth/simple/login", new { username = _user, password = _password() }, ct));
            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                throw new LldapException(LldapErrorKind.Unauthenticated, $"Login recusado para '{_user}' (HTTP {(int)response.StatusCode}).");
            if (!response.IsSuccessStatusCode)
                throw new LldapException(LldapErrorKind.Unknown, $"Login: HTTP {(int)response.StatusCode}.");
            var body = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
            _token = body.GetProperty("token").GetString();
            LastTokenLifetimeSeconds = TokenLifetime(_token!);
        }
        finally
        {
            _loginLock.Release();
        }
    }

    /// <summary>Executa uma operação GraphQL. Lança <see cref="LldapException"/> classificada; devolve o objeto "data".</summary>
    public async Task<JsonElement> ExecuteAsync(string query, object? variables = null, CancellationToken ct = default)
    {
        if (_token is null) await LoginAsync(ct);
        for (var attempt = 0; ; attempt++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/api/graphql") { Content = JsonContent.Create(new { query, variables }) };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
            using var response = await SendAsync(() => _http.SendAsync(request, ct));
            if (response.StatusCode == HttpStatusCode.Unauthorized && attempt == 0)
            {
                _token = null; // token expirado/invalidado: um único novo login
                await LoginAsync(ct);
                continue;
            }

            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                throw new LldapException(LldapErrorKind.Unauthenticated, $"GraphQL recusado (HTTP {(int)response.StatusCode}).");
            JsonElement json;
            try
            {
                json = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
            }
            catch (JsonException)
            {
                throw new LldapException(LldapErrorKind.Unknown, $"GraphQL: resposta não JSON (HTTP {(int)response.StatusCode}).");
            }

            if (json.TryGetProperty("errors", out var errors) && errors.GetArrayLength() > 0)
            {
                var message = errors[0].GetProperty("message").GetString() ?? "erro GraphQL sem mensagem";
                throw new LldapException(LldapException.ClassifyGraphQl(message), message);
            }

            if (!response.IsSuccessStatusCode)
                throw new LldapException(LldapErrorKind.Unknown, $"GraphQL: HTTP {(int)response.StatusCode}.");
            return json.GetProperty("data");
        }
    }

    private static async Task<HttpResponseMessage> SendAsync(Func<Task<HttpResponseMessage>> send)
    {
        try
        {
            return await send();
        }
        catch (TaskCanceledException e) when (e.InnerException is TimeoutException)
        {
            throw new LldapException(LldapErrorKind.Unavailable, "Timeout ao falar com o LLDAP (HTTP).", e);
        }
        catch (HttpRequestException e)
        {
            throw new LldapException(LldapErrorKind.Unavailable, $"LLDAP inacessível (HTTP): {e.HttpRequestError}.", e);
        }
    }

    private static int? TokenLifetime(string jwt)
    {
        try
        {
            var payload = jwt.Split('.')[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            var claims = JsonDocument.Parse(Convert.FromBase64String(payload)).RootElement;
            return (int)(claims.GetProperty("exp").GetInt64() - claims.GetProperty("iat").GetInt64());
        }
        catch (Exception e) when (e is FormatException or KeyNotFoundException or JsonException or IndexOutOfRangeException)
        {
            return null;
        }
    }

    public void Dispose()
    {
        _http.Dispose();
        _loginLock.Dispose();
    }
}
