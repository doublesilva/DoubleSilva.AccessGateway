using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;

namespace AccessGateway.Lldap.Tests;

[CollectionDefinition("lab")]
public sealed class LabCollection : ICollectionFixture<LabFixture>;

/// <summary>
/// Prepara o LLDAP descartável. A conta <c>admin</c> nativa só prepara o laboratório (esquema, grupos, contas técnicas); os testes usam as contas
/// técnicas: gateway-api (lldap_admin) para o GraphQL, gateway-pw (lldap_password_manager) para senha e gateway-ro (lldap_strict_readonly).
/// </summary>
public sealed class LabFixture : IAsyncLifetime
{
    private readonly List<string> _secrets = [];
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(20) };

    public string Host { get; } = Environment.GetEnvironmentVariable("LLDAP_HOST") ?? "lldap";

    public string BaseDn => "dc=example,dc=test";

    public string ApiPassword { get; } = NewSecret("api");

    public string PwPassword { get; } = NewSecret("pw");

    public string RoPassword { get; } = NewSecret("ro");

    public string VictimPassword { get; } = NewSecret("victim");

    public string AdminPassword { get; private set; } = string.Empty;

    public IReadOnlyList<string> Secrets => _secrets;

    /// <summary>Senha nova, registrada para a varredura de vazamento.</summary>
    public string Fresh(string label)
    {
        var s = NewSecret(label);
        lock (_secrets) _secrets.Add(s);
        return s;
    }

    public static string Uid(string prefix) => $"{prefix}-{Guid.NewGuid().ToString("N")[..8]}";

    public static string NewSecret(string label) => $"Lab!{Convert.ToHexString(RandomNumberGenerator.GetBytes(10)).ToLowerInvariant()}{label}Zz9";

    public LldapGraphQlOptions GraphQl(string user, string password, TimeSpan? timeout = null, Uri? baseUri = null) => new()
    {
        BaseUri = baseUri ?? new Uri($"http://{Host}:17170/"),
        UserName = user,
        Password = new StaticSecretSource(password),
        RequestTimeout = timeout ?? TimeSpan.FromSeconds(10),
        AllowInsecureTransport = true,
    };

    public LdapPasswordOptions Ldap(string user, string password, TimeSpan? timeout = null, string? host = null, int port = 3890, int maxPending = 8) => new()
    {
        Host = host ?? Host,
        Port = port,
        BaseDn = BaseDn,
        UserName = user,
        Password = new StaticSecretSource(password),
        UseTls = false,
        AllowInsecureTransport = true,
        Timeout = timeout ?? TimeSpan.FromSeconds(10),
        MaxPendingOperations = maxPending,
    };

    public LldapDirectory Api(TimeProvider? clock = null, HttpMessageHandler? handler = null)
        => new(LldapHttp.Create(handler), GraphQl("gateway-api", ApiPassword), clock);

    public async Task InitializeAsync()
    {
        AdminPassword = (await File.ReadAllTextAsync("/secrets/admin.pw")).Trim();
        _secrets.AddRange([AdminPassword, ApiPassword, PwPassword, RoPassword, VictimPassword]);
        var token = (await (await _http.PostAsJsonAsync($"http://{Host}:17170/auth/simple/login", new { username = "admin", password = AdminPassword }))
            .Content.ReadFromJsonAsync<JsonElement>()).GetProperty("token").GetString()!;
        _http.DefaultRequestHeaders.Authorization = new("Bearer", token);

        var groups = new Dictionary<string, int>();
        foreach (var g in (await Gql("{groups{id displayName}}")).GetProperty("groups").EnumerateArray())
            groups[g.GetProperty("displayName").GetString()!] = g.GetProperty("id").GetInt32();
        groups["service-accounts"] = (await Gql("mutation{createGroup(name:\"service-accounts\"){id}}")).GetProperty("createGroup").GetProperty("id").GetInt32();
        await Gql("mutation{addUserAttribute(name:\"cpf\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}");
        await Gql("mutation{addUserAttribute(name:\"phone\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}");
        await Gql("mutation{addUserAttribute(name:\"roles-app\",attributeType:STRING,isList:true,isVisible:true,isEditable:true){ok}}");

        using var adminLdap = new LdapPasswordClient(Ldap("admin", AdminPassword));
        foreach (var (user, pw, group) in new[]
                 {
                     ("gateway-api", ApiPassword, "lldap_admin"), ("gateway-pw", PwPassword, "lldap_password_manager"),
                     ("gateway-ro", RoPassword, "lldap_strict_readonly"), ("lab-victim", VictimPassword, "lldap_admin"),
                 })
        {
            await Gql($"mutation{{createUser(user:{{id:\"{user}\",email:\"{user}@lab.test\"}}){{id}}}}");
            await adminLdap.SetPasswordAsync(user, pw);
            await Gql($"mutation{{addUserToGroup(userId:\"{user}\",groupId:{groups[group]}){{ok}}}}");
            if (user.StartsWith("gateway", StringComparison.Ordinal)) await Gql($"mutation{{addUserToGroup(userId:\"{user}\",groupId:{groups["service-accounts"]}){{ok}}}}");
        }
    }

    public Task DisposeAsync()
    {
        // Só no laboratório: as senhas geradas vão para um arquivo, para o run-integration.sh procurar nos logs do LLDAP.
        if (Directory.Exists("/state")) File.WriteAllLines("/state/passwords.txt", _secrets.ToArray());
        _http.Dispose();
        return Task.CompletedTask;
    }

    private async Task<JsonElement> Gql(string query)
    {
        var json = await (await _http.PostAsJsonAsync($"http://{Host}:17170/api/graphql", new { query })).Content.ReadFromJsonAsync<JsonElement>();
        if (json.TryGetProperty("errors", out _)) throw new InvalidOperationException($"Preparação do laboratório falhou: {json.GetProperty("errors")[0].GetProperty("message").GetString()}");
        return json.GetProperty("data");
    }
}
