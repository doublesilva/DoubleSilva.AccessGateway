using LldapDotnetSpike.Client;

namespace LldapDotnetSpike;

/// <summary>Ambiente do laboratório: a conta <c>admin</c> nativa SÓ prepara fixtures; os testes usam a conta <c>gateway-api</c>.</summary>
internal sealed class Lab : IDisposable
{
    public const string Gateway = "gateway-api";
    public static readonly string[] BuiltInGroups = ["lldap_admin", "lldap_password_manager", "lldap_strict_readonly"];

    public LldapOptions Options { get; }
    public LldapGraphQlClient AdminGql { get; }
    public LldapDirectory Admin { get; }
    public LldapLdapClient AdminLdap { get; }
    public string GatewayPassword { get; } = Out.NewPassword("gw");
    public Dictionary<string, int> Groups { get; } = [];

    public Lab(string host, TimeSpan timeout)
    {
        Options = new LldapOptions(host, 17170, 3890, Environment.GetEnvironmentVariable("LLDAP_BASE_DN") ?? "dc=example,dc=test", timeout);
        var adminPassword = File.ReadAllText("/secrets/admin.pw").Trim();
        Out.Register(adminPassword);
        AdminGql = new LldapGraphQlClient(Options, "admin", () => adminPassword);
        Admin = new LldapDirectory(AdminGql);
        AdminLdap = new LldapLdapClient(Options, "admin", () => adminPassword);
    }

    public LldapGraphQlClient NewGatewayGql() => new(Options, Gateway, () => GatewayPassword);
    public LldapLdapClient NewGatewayLdap() => new(Options, Gateway, () => GatewayPassword);

    /// <summary>Esquema, grupos e a conta gateway-api (em service-accounts, sem grupo privilegiado).</summary>
    public async Task BootstrapAsync()
    {
        foreach (var g in await Admin.ListGroupsAsync()) Groups[g.DisplayName] = g.Id;
        foreach (var name in new[] { "service-accounts", "gateway-disabled" })
        {
            if (!Groups.ContainsKey(name)) Groups[name] = await Admin.CreateGroupAsync(name);
        }

        await Admin.AddUserAttributeAsync("cpf", "STRING", false);
        await Admin.AddUserAttributeAsync("phone", "STRING", false);
        await Admin.AddUserAttributeAsync("roles-app", "STRING", true);

        await Admin.CreateUserAsync(Gateway, "gateway-api@lab.test", "Gateway API (lab)");
        AdminLdap.SetPassword(Gateway, GatewayPassword);
        await Admin.AddToGroupAsync(Gateway, Groups["service-accounts"]);
    }

    /// <summary>Deixa gateway-api em service-accounts + (opcionalmente) um único grupo embutido.</summary>
    public async Task SetProfileAsync(string? builtInGroup)
    {
        var user = await Admin.GetUserAsync(Gateway);
        foreach (var g in user.Groups.Where(g => BuiltInGroups.Contains(g.DisplayName))) await Admin.RemoveFromGroupAsync(Gateway, g.Id);
        if (builtInGroup is not null) await Admin.AddToGroupAsync(Gateway, Groups[builtInGroup]);
    }

    public void Dispose() => AdminGql.Dispose();
}
