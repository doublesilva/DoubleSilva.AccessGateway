using System.Net;
using AccessGateway.Lldap;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>Só roda com o LLDAP 0.6.3 + LDAPS descartáveis do laboratório (tests/admin-api/run.sh): sem eles o teste é ignorado e o laboratório reprova.</summary>
public sealed class LdapsFactAttribute : FactAttribute
{
    public LdapsFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("IDENTITY_PG_HOST") is null || Environment.GetEnvironmentVariable("AUTHELIA_URL") is null || Environment.GetEnvironmentVariable("LAB_LDAPS_HOST") is null)
            Skip = "Sem LLDAP/LDAPS descartáveis (LAB_LDAPS_HOST ausente).";
    }
}

/// <summary>
/// T09.7.3 — a definição da senha inicial contra um LLDAP REAL por LDAPS (Password Modify, conta técnica gateway-pw, certificado validado pela CA do laboratório).
/// O worker não roda: o CreateUser Succeeded é simulado em SQL e a conta de destino já existe no LLDAP descartável (labldapNN, sem senha).
/// </summary>
[Collection("api-lab")]
public class AdminApiPasswordSetupLdapsTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private static int _n;

    private static string Env(string name) => Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"{name} ausente");

    private static string NextUser() => $"labldap{Interlocked.Increment(ref _n):00}"; // contas 01–30 pré-criadas pelo laboratório

    private static LdapPasswordOptions Options(string? host = null, int? port = null, string? passwordFile = null, string? user = null, bool tls = true, bool insecure = false) => new()
    {
        Host = host ?? Env("LAB_LDAPS_HOST"), Port = port ?? int.Parse(Env("LAB_LDAPS_PORT")), BaseDn = Env("LAB_LDAPS_BASEDN"), UserName = user ?? "gateway-pw",
        Password = new FileSecretSource(passwordFile ?? Env("LAB_LDAPS_PW_FILE")), UseTls = tls, AllowInsecureTransport = insecure, Timeout = TimeSpan.FromSeconds(8),
    };

    private Dictionary<string, string?> Config(string? host = null, int? port = null, string? passwordFile = null)
    {
        var c = f.Lab.Config();
        c["AdminApi:PasswordSetup:Host"] = host ?? Env("LAB_LDAPS_HOST");
        c["AdminApi:PasswordSetup:Port"] = (port ?? int.Parse(Env("LAB_LDAPS_PORT"))).ToString();
        c["AdminApi:PasswordSetup:BaseDn"] = Env("LAB_LDAPS_BASEDN");
        c["AdminApi:PasswordSetup:UserName"] = "gateway-pw";
        c["AdminApi:PasswordSetup:PasswordFile"] = passwordFile ?? Env("LAB_LDAPS_PW_FILE");
        c["AdminApi:PasswordSetup:TimeoutSeconds"] = "8";
        return c;
    }

    private async Task<string> Scalar(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToString(await cmd.ExecuteScalarAsync())!;
    }

    private async Task<(string State, string LastCode, long Attempts)> Setup(Guid person)
        => (await Scalar($"SELECT state FROM identity.password_setups WHERE person_id = '{person}'"), await Scalar($"SELECT coalesce(last_code, '') FROM identity.password_setups WHERE person_id = '{person}'"),
            long.Parse(await Scalar($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'")));

    [LdapsFact]
    public async Task Senha_inicial_e_definida_no_LLDAP_real_por_LDAPS_e_a_conta_continua_bloqueada()
    {
        var helper = new AdminApiPasswordSetupTests(f);
        await using var factory = f.Lab.Factory(Config());
        using var client = factory.CreateClient();
        var user = NextUser();
        var (setup, _, person, _, _) = await helper.Accepted(client, username: user);
        using var verifier = new LdapPasswordClient(Options());
        Assert.False(await verifier.VerifyPasswordAsync(user, AdminApiPasswordSetupTests.GoodPassword)); // antes: a conta existe, mas sem esta senha

        var r = await AdminApiPasswordSetupTests.Send(client, AdminApiPasswordSetupTests.Post(AdminApiPasswordSetupTests.SetPath, new { token = setup, password = AdminApiPasswordSetupTests.GoodPassword }));
        Assert.Equal(HttpStatusCode.OK, r.Status);
        Assert.Equal("PasswordConfigured", r.Json.GetProperty("state").GetString());
        Assert.True(await verifier.VerifyPasswordAsync(user, AdminApiPasswordSetupTests.GoodPassword)); // o LLDAP aceita a senha definida
        Assert.False(await verifier.VerifyPasswordAsync(user, AdminApiPasswordSetupTests.GoodPassword + "x"));
        Assert.Equal(("PasswordConfigured", "", 1L), await Setup(person));
        Assert.Equal("Pending", await Scalar($"SELECT status FROM identity.identities WHERE id = '{person}'")); // sem ActivateAsync, sem liberação de acesso
        Assert.Equal("1", await Scalar($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword' AND person_id = '{person}'"));

        var again = await AdminApiPasswordSetupTests.Send(client, AdminApiPasswordSetupTests.Post(AdminApiPasswordSetupTests.SetPath, new { token = setup, password = "Outra-Senha-Lab-55!ab" }));
        Assert.Equal(HttpStatusCode.BadRequest, again.Status);
        Assert.True(await verifier.VerifyPasswordAsync(user, AdminApiPasswordSetupTests.GoodPassword)); // a segunda tentativa não alterou nada
        Assert.False(await verifier.VerifyPasswordAsync(user, "Outra-Senha-Lab-55!ab"));
    }

    [LdapsFact]
    public async Task Conta_ainda_nao_provisionada_nao_toca_no_LLDAP_e_conta_ausente_no_diretorio_nao_consome()
    {
        var helper = new AdminApiPasswordSetupTests(f);
        await using var factory = f.Lab.Factory(Config());
        using var client = factory.CreateClient();
        using var verifier = new LdapPasswordClient(Options());
        var user = NextUser();
        var (setup, _, person, _, _) = await helper.Accepted(client, created: false, username: user);
        var pending = await AdminApiPasswordSetupTests.Send(client, AdminApiPasswordSetupTests.Post(AdminApiPasswordSetupTests.SetPath, new { token = setup, password = AdminApiPasswordSetupTests.GoodPassword }));
        Assert.Equal(HttpStatusCode.Conflict, pending.Status);
        Assert.Equal("urn:accessgateway:problem:provisioning-pending", pending.Json.GetProperty("type").GetString());
        Assert.False(await verifier.VerifyPasswordAsync(user, AdminApiPasswordSetupTests.GoodPassword));
        Assert.Equal(("Pending", "", 0L), await Setup(person));

        // o banco diz "criada", mas o LLDAP não tem a conta: recusa comprovada, nada consumido
        var (setup2, _, person2, _, _) = await helper.Accepted(client, username: "naoexiste.lab");
        var missing = await AdminApiPasswordSetupTests.Send(client, AdminApiPasswordSetupTests.Post(AdminApiPasswordSetupTests.SetPath, new { token = setup2, password = AdminApiPasswordSetupTests.GoodPassword }));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, missing.Status);
        Assert.Equal("urn:accessgateway:problem:directory-unavailable", missing.Json.GetProperty("type").GetString());
        Assert.Equal(("Pending", "LdapNotFound", 1L), await Setup(person2));
    }

    [LdapsFact]
    public async Task Certificado_expirado_nome_errado_CA_desconhecida_e_porta_sem_TLS_recusam_a_conexao_antes_de_enviar_a_senha()
    {
        var helper = new AdminApiPasswordSetupTests(f);
        var cases = new (string Name, string Host, int Port)[]
        {
            ("certificado expirado", "lldap-expired", 6360), ("nome fora do certificado", "lldap-wrong", 6360), ("CA desconhecida", "lldap-rogue", 6360),
            ("porta LDAP em texto claro", "lldap", 3890), ("porta fechada", "lldap", 1),
        };
        foreach (var (name, host, port) in cases)
        {
            await using var factory = f.Lab.Factory(Config(host, port));
            using var client = factory.CreateClient();
            var (setup, _, person, _, _) = await helper.Accepted(client, username: NextUser());
            var r = await AdminApiPasswordSetupTests.Send(client, AdminApiPasswordSetupTests.Post(AdminApiPasswordSetupTests.SetPath, new { token = setup, password = AdminApiPasswordSetupTests.GoodPassword }));
            Assert.True(r.Status == HttpStatusCode.ServiceUnavailable, $"{name}: {(int)r.Status} {r.Body}");
            Assert.Equal("urn:accessgateway:problem:directory-unavailable", r.Json.GetProperty("type").GetString()); // recusa comprovada: NÃO é "resultado desconhecido"
            var s = await Setup(person);
            Assert.True(s.State == "Pending" && s.Attempts == 1 && s.LastCode.StartsWith("Ldap", StringComparison.Ordinal), $"{name}: {s}");
            Assert.DoesNotContain(AdminApiPasswordSetupTests.GoodPassword, r.Body);
            Assert.DoesNotContain(AdminApiPasswordSetupTests.GoodPassword, string.Join('\n', factory.Logs.Lines));
            Assert.Equal("0", await Scalar($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword' AND person_id = '{person}'"));
        }
    }

    [LdapsFact]
    public async Task A_conta_tecnica_gateway_pw_nao_redefine_a_senha_do_administrador_e_credencial_tecnica_errada_nao_aplica_nada()
    {
        using var pw = new LdapPasswordClient(Options());
        using var verifier = new LdapPasswordClient(Options());
        var ex = await Assert.ThrowsAsync<LldapException>(() => pw.SetPasswordAsync("admin", "Nova-Senha-Admin-Lab-1!"));
        Assert.Equal(WriteOutcome.NotApplied, ex.WriteOutcome);
        Assert.True(ex.Kind is LldapErrorKind.PermissionDenied or LldapErrorKind.Rejected, ex.Kind.ToString());
        Assert.True(await verifier.VerifyPasswordAsync("admin", Env("LAB_LDAPS_ADMIN_PW"))); // a senha do administrador do LLDAP segue a mesma
        Assert.False(await verifier.VerifyPasswordAsync("admin", "Nova-Senha-Admin-Lab-1!"));

        // credencial técnica errada: recusada pelo servidor, nada é aplicado, o público recebe só "indisponível"
        var wrong = Path.Combine(Path.GetTempPath(), "gw-wrong-" + Guid.NewGuid().ToString("N"));
        await File.WriteAllTextAsync(wrong, "senha-tecnica-errada-de-laboratorio");
        try
        {
            var helper = new AdminApiPasswordSetupTests(f);
            await using var factory = f.Lab.Factory(Config(passwordFile: wrong));
            using var client = factory.CreateClient();
            var user = NextUser();
            var (setup, _, person, _, _) = await helper.Accepted(client, username: user);
            var r = await AdminApiPasswordSetupTests.Send(client, AdminApiPasswordSetupTests.Post(AdminApiPasswordSetupTests.SetPath, new { token = setup, password = AdminApiPasswordSetupTests.GoodPassword }));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
            Assert.Equal(("Pending", "LdapInvalidCredentials", 1L), await Setup(person));
            Assert.False(await verifier.VerifyPasswordAsync(user, AdminApiPasswordSetupTests.GoodPassword));
            Assert.DoesNotContain("senha-tecnica-errada", r.Body + string.Join('\n', factory.Logs.Lines));
        }
        finally
        {
            File.Delete(wrong);
        }
    }

    [LdapsFact]
    public async Task Duas_requisicoes_simultaneas_contra_o_LLDAP_real_definem_uma_unica_senha()
    {
        var helper = new AdminApiPasswordSetupTests(f);
        await using var factory = f.Lab.Factory(Config());
        using var client = factory.CreateClient();
        using var verifier = new LdapPasswordClient(Options());
        var user = NextUser();
        var (setup, _, person, _, _) = await helper.Accepted(client, username: user);
        var passwords = Enumerable.Range(0, 6).Select(i => $"Senha-Corrida-{i}-Lab-31!").ToArray();
        var results = await Task.WhenAll(passwords.Select(p => Task.Run(() => AdminApiPasswordSetupTests.Send(client, AdminApiPasswordSetupTests.Post(AdminApiPasswordSetupTests.SetPath, new { token = setup, password = p })))));
        Assert.Equal(1, results.Count(x => x.Status == HttpStatusCode.OK));
        Assert.Equal(5, results.Count(x => x.Status == HttpStatusCode.BadRequest));
        var winners = 0;
        foreach (var p in passwords) if (await verifier.VerifyPasswordAsync(user, p)) winners++;
        Assert.Equal(1, winners); // exatamente uma das senhas vale no LLDAP
        Assert.Equal(("PasswordConfigured", "", 1L), await Setup(person));
    }
}
