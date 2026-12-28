using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AccessGateway.Admin.Api;
using AccessGateway.Identity.Application;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Protection;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

public sealed class LabFactAttribute : FactAttribute
{
    public LabFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("IDENTITY_PG_HOST") is null || Environment.GetEnvironmentVariable("AUTHELIA_URL") is null)
            Skip = "Sem PostgreSQL/Authelia descartáveis (IDENTITY_PG_HOST/AUTHELIA_URL ausentes).";
    }
}

/// <summary>Constantes do laboratório: emissor/audiência fictícios e o que o Authelia descartável foi configurado para emitir (ver tests/admin-api/run.sh).</summary>
internal static class LabEnv
{
    public const string Issuer = "https://auth.example.test";
    public const string Audience = "accessgateway-admin-api";
    public const string OtherAudience = "other-api";
    public const string PortalClient = "gateway-admin-portal";
    public const string OtherClient = "other-app";
    public const string RolePassword = "Lab-roles-pw-0001"; // fictícia (agw_api_ro)
    public const string WritePassword = "Lab-write-pw-0002"; // fictícia (agw_api)
    public const string InvitePassword = "Lab-invite-pw-0003"; // fictícia (agw_invite)
    public const string AuthzPassword = "Lab-authz-pw-0004"; // fictícia (agw_authz)
    public const string AuthzAudience = "accessgateway-authorization";
    public const string ConsumerClient = "lab-consumer"; // cliente permitido a consultar a autorização
    public const string ProfileAudience = "accessgateway-profile";
    public const string ProfilePortalClient = "lab-profile-portal"; // cpf + cpf:write (o BFF do portal)
    public const string ProfileCpfClient = "lab-profile-cpf"; // só leitura do CPF (ex.: Saldo360)
    public const string ProfileBasicClient = "lab-profile-basic"; // listado, sem nenhum atributo (não recebe o CPF)
    public const string OtherConsumerClient = "lab-other-consumer"; // cliente do Authelia com a mesma audience, mas FORA da lista permitida

    public static string AutheliaUrl => Environment.GetEnvironmentVariable("AUTHELIA_URL")!;

    public static string Secret(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"{name} ausente");

    public static RSA LabKey()
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(Environment.GetEnvironmentVariable("LAB_JWKS_KEY_FILE")!));
        return rsa;
    }
}

/// <summary>Reescreve as chamadas de metadados/JWKS para o Authelia da rede do laboratório, com os cabeçalhos que o proxy real enviaria.</summary>
internal sealed class AutheliaForwardingHandler : DelegatingHandler
{
    public AutheliaForwardingHandler() : base(new HttpClientHandler()) { }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var target = new Uri(LabEnv.AutheliaUrl);
        request.RequestUri = new UriBuilder(request.RequestUri!) { Scheme = target.Scheme, Host = target.Host, Port = target.Port }.Uri;
        request.Headers.Add("X-Forwarded-Proto", "https");
        request.Headers.Add("X-Forwarded-Host", "auth.example.test");
        request.Headers.Add("X-Forwarded-For", "192.0.2.10");
        return base.SendAsync(request, cancellationToken);
    }
}

/// <summary>Fluxo real de um navegador: primeiro fator + authorization code com PKCE contra o Authelia descartável (cliente público, sem segredo).</summary>
internal static class Authelia
{
    public static async Task<JsonElement> LoginAsync(string user, string password, string clientId)
    {
        using var http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { BaseAddress = new Uri(LabEnv.AutheliaUrl), Timeout = TimeSpan.FromSeconds(30) };
        HttpRequestMessage Req(HttpMethod m, string path, string? cookie = null)
        {
            var r = new HttpRequestMessage(m, path);
            r.Headers.Add("X-Forwarded-Proto", "https");
            r.Headers.Add("X-Forwarded-Host", "auth.example.test");
            r.Headers.Add("X-Forwarded-For", "192.0.2.10");
            if (cookie is not null) r.Headers.Add("Cookie", cookie);
            return r;
        }

        string cookie;
        using (var first = Req(HttpMethod.Post, "/api/firstfactor"))
        {
            first.Content = JsonContent.Create(new { username = user, password, keepMeLoggedIn = false });
            using var res = await http.SendAsync(first);
            if (!res.IsSuccessStatusCode) throw new InvalidOperationException($"primeiro fator recusado ({(int)res.StatusCode})");
            cookie = string.Join("; ", res.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]));
        }

        var verifier = Base64Url(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        const string redirect = "https://app.example.test/cb";
        var path = $"/api/oidc/authorization?client_id={clientId}&redirect_uri={Uri.EscapeDataString(redirect)}&response_type=code&response_mode=query&scope={Uri.EscapeDataString("openid profile groups")}&state=lab-state-123456&nonce=lab-nonce-123456&code_challenge={challenge}&code_challenge_method=S256";
        using var auth = Req(HttpMethod.Get, path, cookie);
        using var ares = await http.SendAsync(auth);
        var location = ares.Headers.Location?.ToString() ?? "";
        var code = Regex.Match(location, "[?&]code=([^&]+)").Groups[1].Value;
        if (code.Length == 0) throw new InvalidOperationException($"autorização sem code ({(int)ares.StatusCode})");

        using var tok = Req(HttpMethod.Post, "/api/oidc/token");
        tok.Content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["client_id"] = clientId, ["code"] = Uri.UnescapeDataString(code), ["redirect_uri"] = redirect, ["code_verifier"] = verifier,
        });
        using var tres = await http.SendAsync(tok);
        var body = await tres.Content.ReadAsStringAsync();
        if (!tres.IsSuccessStatusCode) throw new InvalidOperationException($"token recusado ({(int)tres.StatusCode})");
        return JsonDocument.Parse(body).RootElement.Clone();

        static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static async Task<string> AccessTokenAsync(string user, string password, string clientId) => (await LoginAsync(user, password, clientId)).GetProperty("access_token").GetString()!;
}

/// <summary>Tokens construídos com a chave de assinatura DO LABORATÓRIO (a mesma publicada no JWKS do Authelia descartável): cada defeito é isolado.</summary>
internal static class Forge
{
    public static string Token(Action<SecurityTokenDescriptor>? tweak = null, RSA? key = null, string typ = "at+jwt", string[]? groups = null)
    {
        using var lab = key is null ? LabEnv.LabKey() : null;
        var rsa = key ?? lab!;
        var now = DateTime.UtcNow;
        var d = new SecurityTokenDescriptor
        {
            Issuer = LabEnv.Issuer, Audience = LabEnv.Audience, IssuedAt = now.AddMinutes(-1), NotBefore = now.AddMinutes(-1), Expires = now.AddMinutes(10), TokenType = typ,
            Claims = new Dictionary<string, object> { ["sub"] = Guid.NewGuid().ToString(), ["groups"] = groups ?? ["gateway-admin"] },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(rsa), SecurityAlgorithms.RsaSha256) { CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false } },
        };
        tweak?.Invoke(d);
        return new JsonWebTokenHandler().CreateToken(d);
    }

    public static string Unsigned()
    {
        string B(object o) => Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(o)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var exp = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds();
        return $"{B(new { alg = "none", typ = "at+jwt" })}.{B(new { iss = LabEnv.Issuer, aud = LabEnv.Audience, exp, groups = new[] { "gateway-admin" } })}.";
    }
}

/// <summary>Coleta os logs da API para provar que não carregam dados pessoais nem tokens.</summary>
internal sealed class CaptureLoggerProvider : ILoggerProvider
{
    public List<string> Lines { get; } = [];

    public ILogger CreateLogger(string categoryName) => new Cap(this);

    public void Dispose() { }

    private sealed class Cap(CaptureLoggerProvider p) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (p.Lines) p.Lines.Add($"{logLevel} {formatter(state, exception)} {exception}");
        }
    }
}

internal sealed class ApiFactory : WebApplicationFactory<AdminApiMarker>
{
    private readonly Dictionary<string, string?> _config;

    private readonly Action<IServiceCollection>? _services;

    public ApiFactory(Dictionary<string, string?> config, Action<IServiceCollection>? services = null)
    {
        _config = config;
        _services = services;
    }

    public CaptureLoggerProvider Logs { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseContentRoot(AppContext.BaseDirectory);
        builder.UseEnvironment("Production");
        builder.ConfigureAppConfiguration(c => c.AddInMemoryCollection(_config));
        builder.ConfigureLogging(l => l.AddProvider(Logs));
        builder.ConfigureTestServices(s =>
        {
            s.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, o => o.BackchannelHttpHandler = new AutheliaForwardingHandler());
            s.Configure<JwtBearerOptions>(AdminApiPolicies.AuthorizationScheme, o => o.BackchannelHttpHandler = new AutheliaForwardingHandler());
            s.Configure<JwtBearerOptions>(AdminApiPolicies.ProfileScheme, o => o.BackchannelHttpHandler = new AutheliaForwardingHandler());
            _services?.Invoke(s);
        });
    }
}

/// <summary>Banco novo (migrado) com a identidade de teste semeada pelo DONO e as credenciais da API (agw_api_ro) em arquivo protegido.</summary>
internal sealed class ApiLab : IAsyncDisposable
{
    private readonly string _admin;
    private readonly string _name;
    private readonly string _dir;

    public const string SeededCpf = "52998224725"; // CPF válido fictício (exemplo público de validação)

    private ApiLab(string admin, string name, string dir, Guid personId)
    {
        _admin = admin;
        _name = name;
        _dir = dir;
        PersonId = personId;
    }

    public Guid PersonId { get; }

    public Guid PersonIdNoPhone { get; private set; }

    public CpfProtector Protector { get; private init; } = null!;

    public string WritePasswordFile => Path.Combine(_dir, "agw_api.pw");

    public string InvitePasswordFile => Path.Combine(_dir, "agw_invite.pw");

    public string AuthzPasswordFile => Path.Combine(_dir, "agw_authz.pw");

    public string Host { get; private init; } = "";

    public string DatabaseName => _name;

    public string PasswordFile => Path.Combine(_dir, "agw_api_ro.pw");

    public string AdminConnection => new NpgsqlConnectionStringBuilder(_admin) { Database = _name }.ConnectionString;

    public static async Task<ApiLab> CreateAsync()
    {
        var host = Environment.GetEnvironmentVariable("IDENTITY_PG_HOST")!;
        var pw = (await File.ReadAllTextAsync(Environment.GetEnvironmentVariable("IDENTITY_PG_PASSWORD_FILE")!)).Trim();
        var admin = new NpgsqlConnectionStringBuilder { Host = host, Username = "postgres", Password = pw, Database = "postgres", Pooling = false }.ConnectionString;
        var name = "adminapi_" + Guid.NewGuid().ToString("N")[..12];
        await Exec(admin, $"CREATE DATABASE {name}");
        var owner = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(admin) { Database = name }.ConnectionString);
        await IdentityDatabase.MigrateAsync(owner);
        await Exec(new NpgsqlConnectionStringBuilder(admin) { Database = name }.ConnectionString, ReadSql("identity-roles.sql"));
        await Exec(admin, $"ALTER ROLE agw_api_ro LOGIN PASSWORD '{LabEnv.RolePassword}'"); // papéis são globais no cluster: as senhas são do laboratório descartável
        await Exec(admin, $"ALTER ROLE agw_api LOGIN PASSWORD '{LabEnv.WritePassword}'");
        await Exec(admin, $"ALTER ROLE agw_invite LOGIN PASSWORD '{LabEnv.InvitePassword}'");
        await Exec(admin, $"ALTER ROLE agw_authz LOGIN PASSWORD '{LabEnv.AuthzPassword}'");
        var dir = Directory.CreateTempSubdirectory("adminapi").FullName;
        await File.WriteAllTextAsync(Path.Combine(dir, "agw_api_ro.pw"), LabEnv.RolePassword);
        await File.WriteAllTextAsync(Path.Combine(dir, "agw_api.pw"), LabEnv.WritePassword);
        await File.WriteAllTextAsync(Path.Combine(dir, "agw_invite.pw"), LabEnv.InvitePassword);
        await File.WriteAllTextAsync(Path.Combine(dir, "agw_authz.pw"), LabEnv.AuthzPassword);

        // chaves de CPF FICTÍCIAS em arquivos (modo 600, como exige o carregador); as mesmas semeiam os dados e são usadas pela API de escrita
        var encKey = Enumerable.Range(0, 32).Select(n => (byte)(n * 5 + 7)).ToArray();
        var hmacKey = Enumerable.Range(0, 32).Select(n => (byte)(n * 11 + 3)).ToArray();
        Directory.CreateDirectory(Path.Combine(dir, "cpf"));
        await File.WriteAllTextAsync(Path.Combine(dir, "cpf", "k1.key"), Convert.ToBase64String(encKey));
        await File.WriteAllTextAsync(Path.Combine(dir, "cpf-hmac.key"), Convert.ToBase64String(hmacKey));
        await File.WriteAllTextAsync(Path.Combine(dir, "idempotency.key"), Convert.ToBase64String(Enumerable.Range(0, 32).Select(n => (byte)(n * 13 + 29)).ToArray())); // chave FICTÍCIA e própria da idempotência
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(Path.Combine(dir, "idempotency.key"), UnixFileMode.UserRead | UnixFileMode.UserWrite);
        if (!OperatingSystem.IsWindows()) foreach (var p in new[] { Path.Combine(dir, "cpf", "k1.key"), Path.Combine(dir, "cpf-hmac.key") }) File.SetUnixFileMode(p, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var protector = new CpfProtector(CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = encKey }, "k1", hmacKey));
        var service = new IdentityService(new IdentityStore(owner), protector);
        var created = await service.CreateAsync(new CreateIdentityCommand("Maria de Souza Ficticia", "maria.souza", "maria.souza@example.test", SeededCpf, "(51) 99999-0001"));
        if (!created.Succeeded) throw new InvalidOperationException($"semeadura falhou: {created.Error}");
        var second = await service.CreateAsync(new CreateIdentityCommand("Joao Sem Telefone", "joao.semfone", "joao.semfone@example.test", "11144477735", null));
        if (!second.Succeeded) throw new InvalidOperationException($"semeadura falhou: {second.Error}");
        await owner.DisposeAsync();
        return new ApiLab(admin, name, dir, created.Value.PersonId) { Host = host, PersonIdNoPhone = second.Value.PersonId, Protector = protector };
    }

    public Dictionary<string, string?> Config(string? host = null, int? port = null, string? username = null) => new()
    {
        ["AdminApi:Authentication:Issuer"] = LabEnv.Issuer,
        ["AdminApi:Authentication:Audience"] = LabEnv.Audience,
        ["AdminApi:Authentication:MetadataAddress"] = LabEnv.AutheliaUrl.TrimEnd('/') + "/.well-known/openid-configuration",
        ["AdminApi:Authentication:RequireHttpsMetadata"] = "false",
        ["AdminApi:Authentication:AllowInsecureMetadata"] = "true", // rede interna do laboratório
        ["AdminApi:Database:Host"] = host ?? Host,
        ["AdminApi:Database:Port"] = (port ?? 5432).ToString(),
        ["AdminApi:Database:Name"] = _name,
        ["AdminApi:Database:Username"] = username ?? "agw_api_ro",
        ["AdminApi:Database:PasswordFile"] = PasswordFile,
        ["AdminApi:Database:SslMode"] = "Disable", // PostgreSQL descartável da rede interna (sem TLS)
        ["AdminApi:WriteDatabase:Host"] = host ?? Host,
        ["AdminApi:WriteDatabase:Port"] = (port ?? 5432).ToString(),
        ["AdminApi:WriteDatabase:Name"] = _name,
        ["AdminApi:WriteDatabase:Username"] = "agw_api",
        ["AdminApi:WriteDatabase:PasswordFile"] = WritePasswordFile,
        ["AdminApi:WriteDatabase:SslMode"] = "Disable",
        ["AdminApi:AcceptDatabase:Host"] = host ?? Host,
        ["AdminApi:AcceptDatabase:Port"] = (port ?? 5432).ToString(),
        ["AdminApi:AcceptDatabase:Name"] = _name,
        ["AdminApi:AcceptDatabase:Username"] = "agw_invite",
        ["AdminApi:AcceptDatabase:PasswordFile"] = InvitePasswordFile,
        ["AdminApi:AcceptDatabase:SslMode"] = "Disable",
        ["AdminApi:ResourceAuthorization:Audience"] = LabEnv.AuthzAudience,
        ["AdminApi:ResourceAuthorization:AllowedClientIds:0"] = LabEnv.ConsumerClient,
        ["AdminApi:ResourceAuthorization:Database:Host"] = host ?? Host,
        ["AdminApi:ResourceAuthorization:Database:Port"] = (port ?? 5432).ToString(),
        ["AdminApi:ResourceAuthorization:Database:Name"] = _name,
        ["AdminApi:ResourceAuthorization:Database:Username"] = "agw_authz",
        ["AdminApi:ResourceAuthorization:Database:PasswordFile"] = AuthzPasswordFile,
        ["AdminApi:ResourceAuthorization:Database:SslMode"] = "Disable",
        ["AdminApi:Profile:Audience"] = LabEnv.ProfileAudience,
        ["AdminApi:Profile:Clients:0:ClientId"] = LabEnv.ProfilePortalClient,
        ["AdminApi:Profile:Clients:0:Attributes:0"] = "cpf",
        ["AdminApi:Profile:Clients:0:Attributes:1"] = "cpf:write",
        ["AdminApi:Profile:Clients:1:ClientId"] = LabEnv.ProfileCpfClient,
        ["AdminApi:Profile:Clients:1:Attributes:0"] = "cpf",
        ["AdminApi:Profile:Clients:2:ClientId"] = LabEnv.ProfileBasicClient,
        ["AdminApi:Profile:Clients:3:ClientId"] = "gateway-admin-bff", // o portal real (BFF): token do Authelia com as duas audiences
        ["AdminApi:Profile:Clients:3:Attributes:0"] = "cpf",
        ["AdminApi:Profile:Clients:3:Attributes:1"] = "cpf:write",
        ["AdminApi:RateLimiting:AcceptPermitLimit"] = "100000", // os testes funcionais não são limitados
        ["AdminApi:RateLimiting:AcceptGlobalPermitLimit"] = "100000",
        ["AdminApi:Cpf:EncryptionKeysDirectory"] = Path.Combine(_dir, "cpf"),
        ["AdminApi:Cpf:ActiveKeyId"] = "k1",
        ["AdminApi:RateLimiting:ReadPermitLimit"] = "100000", // os testes funcionais não são limitados; os testes de limite usam valores baixos
        ["AdminApi:RateLimiting:WritePermitLimit"] = "100000",
        ["AdminApi:Cpf:HmacKeyFile"] = Path.Combine(_dir, "cpf-hmac.key"),
        ["AdminApi:Idempotency:HmacKeyFile"] = Path.Combine(_dir, "idempotency.key"),
    };

    public ApiFactory Factory(Dictionary<string, string?>? config = null, Action<IServiceCollection>? services = null) => new(config ?? Config(), services);

    private static string ReadSql(string name)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Directory.GetParent(dir)?.FullName)
        {
            var p = Path.Combine(dir, "scripts", "sql", name);
            if (File.Exists(p)) return File.ReadAllText(p);
        }

        throw new FileNotFoundException(name);
    }

    private static async Task Exec(string cs, string sql)
    {
        await using var c = new NpgsqlConnection(cs);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await cmd.ExecuteNonQueryAsync();
    }

    public async ValueTask DisposeAsync()
    {
        NpgsqlConnection.ClearAllPools();
        await Exec(_admin, $"DROP DATABASE IF EXISTS {_name} WITH (FORCE)");
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }
}

internal static class Http
{
    public static HttpRequestMessage Get(string path, string? token) => Req(HttpMethod.Get, path, token);

    public static HttpRequestMessage Req(HttpMethod m, string path, string? token)
    {
        var r = new HttpRequestMessage(m, path);
        if (token is not null) r.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return r;
    }

    public static async Task<(HttpStatusCode Status, string Body, HttpResponseMessage Response)> SendAsync(HttpClient c, HttpRequestMessage r)
    {
        var res = await c.SendAsync(r);
        return (res.StatusCode, await res.Content.ReadAsStringAsync(), res);
    }
}
