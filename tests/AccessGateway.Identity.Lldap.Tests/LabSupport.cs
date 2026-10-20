using AccessGateway.Identity.Application.Provisioning;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using AccessGateway.Identity.Application;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Protection;
using AccessGateway.Lldap;
using Npgsql;

namespace AccessGateway.Identity.Lldap.Tests;

/// <summary>Teste de integração: só roda no laboratório descartável (LLDAP_HOST definido por run.sh).</summary>
public sealed class LabFactAttribute : FactAttribute
{
    public LabFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("LLDAP_HOST") is null) Skip = "Sem laboratório LLDAP (LLDAP_HOST ausente).";
    }
}

[CollectionDefinition("lab")]
public sealed class LabCollection : ICollectionFixture<LdapLab>;

/// <summary>Modos de falha injetados na camada HTTP, DEPOIS de decidir se a requisição chega ao LLDAP real.</summary>
public enum Fault
{
    /// <summary>Falha de conexão antes de enviar: o LLDAP não recebe nada.</summary>
    NotSent,

    /// <summary>A requisição CHEGA ao LLDAP e é aplicada, mas a resposta se perde.</summary>
    ResponseLost,

    /// <summary>A requisição não chega ao LLDAP e o cliente estoura o prazo (do ponto de vista dele, pode ter sido enviada).</summary>
    TimeoutNotApplied,
}

/// <summary>Injeta falhas por trecho do corpo da requisição (por exemplo o nome do atributo de marca), sobre o LLDAP REAL.</summary>
public sealed class FaultHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    private readonly object _gate = new();
    private readonly List<(string Contains, Fault Fault, int Remaining)> _rules = [];

    public List<string> Hits { get; } = [];

    public void Add(string bodyContains, Fault fault, int times = 1) { lock (_gate) _rules.Add((bodyContains, fault, times)); }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
        Fault? fault = null;
        lock (_gate)
        {
            for (var i = 0; i < _rules.Count; i++)
            {
                var r = _rules[i];
                if (r.Remaining <= 0 || !body.Contains(r.Contains, StringComparison.Ordinal)) continue;
                _rules[i] = r with { Remaining = r.Remaining - 1 };
                fault = r.Fault;
                Hits.Add(r.Contains);
                break;
            }
        }

        switch (fault)
        {
            case Fault.NotSent:
                throw new HttpRequestException(HttpRequestError.ConnectionError, "falha simulada antes do envio");
            case Fault.TimeoutNotApplied:
                await Task.Delay(Timeout.Infinite, cancellationToken); // o prazo do cliente cancela
                throw new InvalidOperationException();
            case Fault.ResponseLost:
                using (await base.SendAsync(request, cancellationToken)) { } // o LLDAP aplicou
                throw new HttpRequestException(HttpRequestError.InvalidResponse, "resposta perdida (simulada)");
            default:
                return await base.SendAsync(request, cancellationToken);
        }
    }
}

/// <summary>
/// Prepara o LLDAP descartável (base DN de produção, para usar o <c>users_filter</c> real do Authelia): esquema com atributos de hífen, grupos
/// gateway-disabled / service-accounts / home-user e contas técnicas de laboratório. Só segredos fictícios gerados a cada execução.
/// </summary>
public sealed class LdapLab : IAsyncLifetime
{
    public const string BaseDn = "dc=home,dc=doublesilva,dc=com";
    private readonly List<string> _secrets = [];
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(20) };
    private Dictionary<string, int> _groups = [];

    public string Host { get; } = Environment.GetEnvironmentVariable("LLDAP_HOST") ?? "lldap";

    public string? AutheliaUrl { get; } = Environment.GetEnvironmentVariable("AUTHELIA_URL");

    public string ApiPassword { get; } = NewSecret("api");

    public string PwPassword { get; } = NewSecret("pw");

    public string AdminPassword { get; private set; } = "";

    public static string NewSecret(string label) => $"Lab!{Convert.ToHexString(RandomNumberGenerator.GetBytes(10)).ToLowerInvariant()}{label}Zz9";

    public static string Uid(string prefix) => $"{prefix}-{Guid.NewGuid().ToString("N")[..8]}";

    public string Fresh(string label)
    {
        var s = NewSecret(label);
        lock (_secrets) _secrets.Add(s);
        return s;
    }

    public LldapGraphQlOptions GraphQl(TimeSpan? timeout = null) => new()
    {
        BaseUri = new Uri($"http://{Host}:17170/"),
        UserName = "gateway-api",
        Password = new StaticSecretSource(ApiPassword),
        RequestTimeout = timeout ?? TimeSpan.FromSeconds(10),
        AllowInsecureTransport = true, // rede Docker interna do laboratório; HTTPS/LDAPS foram homologados nas T09.4.6–T09.4.8
    };

    public LdapPasswordOptions Ldap(string user, string password) => new()
    {
        Host = Host, Port = 3890, BaseDn = BaseDn, UserName = user, Password = new StaticSecretSource(password),
        UseTls = false, AllowInsecureTransport = true, Timeout = TimeSpan.FromSeconds(10),
    };

    /// <summary>Diretório real; com <paramref name="handler"/> as falhas são injetadas sobre ele.</summary>
    public LldapDirectory Api(FaultHandler? handler = null, TimeSpan? timeout = null)
        => new(LldapHttp.Create(handler is null ? null : handler), GraphQl(timeout));

    public FaultHandler Faults() => new(LldapHttp.CreateHandler());

    public LdapPasswordClient PasswordClient() => new(Ldap("gateway-pw", PwPassword));

    public async Task InitializeAsync()
    {
        AdminPassword = (await File.ReadAllTextAsync("/secrets/admin.pw")).Trim();
        _secrets.AddRange([AdminPassword, ApiPassword, PwPassword]);
        var token = (await (await _http.PostAsJsonAsync($"http://{Host}:17170/auth/simple/login", new { username = "admin", password = AdminPassword }))
            .Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!;
        _http.DefaultRequestHeaders.Authorization = new("Bearer", token);

        _groups = [];
        foreach (var g in (await Gql("{groups{id displayName}}")).GetProperty("groups").EnumerateArray())
            _groups[g.GetProperty("displayName").GetString()!] = g.GetProperty("id").GetInt32();
        foreach (var name in new[] { "gateway-disabled", "service-accounts", "home-user" })
            if (!_groups.ContainsKey(name)) _groups[name] = (await Gql($"mutation{{createGroup(name:\"{name}\"){{id}}}}")).GetProperty("createGroup").GetProperty("id").GetInt32();
        // GATEWAY_SCHEMA_PREAPPLIED=1: o esquema foi criado por scripts/lldap-identity-schema.sh (T09.5.11); o laboratório não o cria
        if (Environment.GetEnvironmentVariable("GATEWAY_SCHEMA_PREAPPLIED") != "1")
        foreach (var attr in new[] { "gateway-person-id", "gateway-profile-version", "gateway-access-version", "gateway-profile-applying", "gateway-access-applying", "phone" })
        {
            var marker = attr.StartsWith("gateway-", StringComparison.Ordinal); // contrato T09.5.11: marcadores invisíveis e não editáveis; phone visível/editável
            await Gql($"mutation{{addUserAttribute(name:\"{attr}\",attributeType:STRING,isList:false,isVisible:{(!marker).ToString().ToLowerInvariant()},isEditable:{(!marker).ToString().ToLowerInvariant()}){{ok}}}}");
        }

        using var adminLdap = new LdapPasswordClient(Ldap("admin", AdminPassword));
        foreach (var (user, pw, group) in new[] { ("gateway-api", ApiPassword, "lldap_admin"), ("gateway-pw", PwPassword, "lldap_password_manager") })
        {
            await Gql($"mutation{{createUser(user:{{id:\"{user}\",email:\"{user}@lab.test\"}}){{id}}}}");
            await adminLdap.SetPasswordAsync(user, pw);
            await Gql($"mutation{{addUserToGroup(userId:\"{user}\",groupId:{_groups[group]}){{ok}}}}");
            await Gql($"mutation{{addUserToGroup(userId:\"{user}\",groupId:{_groups["service-accounts"]}){{ok}}}}");
        }
    }

    public Task DisposeAsync()
    {
        if (Directory.Exists("/state")) File.WriteAllLines("/state/passwords.txt", _secrets.ToArray()); // run.sh procura estas senhas nos logs
        _http.Dispose();
        return Task.CompletedTask;
    }

    /// <summary>Cria, como ADMIN, uma conta humana comum SEM vínculo (simula uma conta preexistente).</summary>
    public async Task CreateForeignUserAsync(string id) => await Gql($"mutation{{createUser(user:{{id:\"{id}\",email:\"{id}@lab.test\"}}){{id}}}}");

    public async Task<JsonElement> Gql(string query)
    {
        var json = await (await _http.PostAsJsonAsync($"http://{Host}:17170/api/graphql", new { query })).Content.ReadFromJsonAsync<JsonElement>();
        if (json.TryGetProperty("errors", out _)) throw new InvalidOperationException($"Preparação do laboratório falhou: {json.GetProperty("errors")[0].GetProperty("message").GetString()}");
        return json.GetProperty("data");
    }

    /// <summary>Primeiro fator do Authelia (o mesmo que o portal usa). <c>true</c> só se autenticou.</summary>
    public async Task<bool> AutheliaLoginAsync(string username, string password)
    {
        if (AutheliaUrl is null) throw new InvalidOperationException("Authelia não configurado.");
        using var http = new HttpClient { BaseAddress = new Uri(AutheliaUrl), Timeout = TimeSpan.FromSeconds(20) };
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/firstfactor") { Content = JsonContent.Create(new { username, password, keepMeLoggedIn = false }) };
        req.Headers.Host = "auth.home.doublesilva.com";
        req.Headers.Add("X-Forwarded-Proto", "https");
        req.Headers.Add("X-Forwarded-Host", "auth.home.doublesilva.com");
        req.Headers.Add("X-Forwarded-For", "192.0.2.10");
        using var res = await http.SendAsync(req);
        return res.IsSuccessStatusCode && (await res.Content.ReadAsStringAsync()).Contains("\"OK\"", StringComparison.Ordinal);
    }
}

/// <summary>Um banco novo por teste (CREATE DATABASE) com o serviço de identidades sobre ele; chaves FICTÍCIAS.</summary>
public sealed class PgLab : IAsyncDisposable
{
    private readonly string _admin;
    private readonly string _name;

    private PgLab(string admin, string name, NpgsqlDataSource ds)
    {
        _admin = admin;
        _name = name;
        DataSource = ds;
        Queue = new ProvisioningStore(ds);
        var keys = new Dictionary<string, byte[]> { ["k2026a"] = Enumerable.Range(0, 32).Select(n => (byte)(n * 5 + 7)).ToArray() };
        Reader = new StoreProvisioningIdentityReader(new ProvisioningIdentityStore(ds));
        Service = new IdentityService(new IdentityStore(ds), new CpfProtector(CpfKeyring.Create(keys, "k2026a", Enumerable.Range(0, 32).Select(n => (byte)(n * 11 + 3)).ToArray())));
    }

    public NpgsqlDataSource DataSource { get; }

    public ProvisioningStore Queue { get; }

    public IdentityService Service { get; }

    public StoreProvisioningIdentityReader Reader { get; }

    public static async Task<PgLab> CreateAsync()
    {
        var host = Environment.GetEnvironmentVariable("IDENTITY_PG_HOST")!;
        var password = (await File.ReadAllTextAsync(Environment.GetEnvironmentVariable("IDENTITY_PG_PASSWORD_FILE")!)).Trim();
        var admin = new NpgsqlConnectionStringBuilder { Host = host, Username = "postgres", Password = password, Database = "postgres", Pooling = false }.ConnectionString;
        var name = "lldap_" + Guid.NewGuid().ToString("N")[..12];
        await using (var c = new NpgsqlConnection(admin))
        {
            await c.OpenAsync();
            await using var cmd = new NpgsqlCommand($"CREATE DATABASE {name}", c);
            await cmd.ExecuteNonQueryAsync();
        }

        var ds = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(admin) { Database = name, Pooling = true, MaxPoolSize = 32 }.ConnectionString);
        await IdentityDatabase.MigrateAsync(ds);
        return new PgLab(admin, name, ds);
    }

    public async Task<T> ScalarAsync<T>(string sql)
    {
        await using var cmd = DataSource.CreateCommand(sql);
        var r = await cmd.ExecuteScalarAsync();
        return r is null or DBNull ? default! : (T)r;
    }

    public async ValueTask DisposeAsync()
    {
        await DataSource.DisposeAsync();
        await using var c = new NpgsqlConnection(_admin);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand($"DROP DATABASE IF EXISTS {_name} WITH (FORCE)", c);
        await cmd.ExecuteNonQueryAsync();
    }
}

internal static class Data
{
    private static int _seq;

    public static string Cpf(int seed)
    {
        var rng = new Random(seed);
        var d = new char[11];
        for (var i = 0; i < 9; i++) d[i] = (char)('0' + rng.Next(10));
        if (d[..9].Distinct().Count() == 1) d[8] = (char)(d[8] == '9' ? '0' : d[8] + 1);
        d[9] = (char)('0' + Digit(d.AsSpan(0, 9)));
        d[10] = (char)('0' + Digit(d.AsSpan(0, 10)));
        return new string(d);

        static int Digit(ReadOnlySpan<char> p)
        {
            var sum = 0;
            for (var i = 0; i < p.Length; i++) sum += (p[i] - '0') * (p.Length + 1 - i);
            var r = sum % 11;
            return r < 2 ? 0 : 11 - r;
        }
    }

    public static CreateIdentityCommand Command(string? username = null, string? email = null, string? phone = "(51) 99999-0001")
    {
        var n = Interlocked.Increment(ref _seq);
        var tag = Guid.NewGuid().ToString("N")[..6];
        return new CreateIdentityCommand("Pessoa Ficticia " + string.Concat(n.ToString().Select(d => (char)('A' + (d - '0')))), username ?? $"p{tag}", email ?? $"p{tag}@example.test", Cpf(3000 + n), phone);
    }
}
