using AccessGateway.Identity.Persistence;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using AccessGateway.Identity.Application;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.6.5 — POST /api/admin/users/{id}/activate e /disable. Banco novo por classe.</summary>
[Collection("api-lab")]
public class AdminApiStatusTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private static HttpRequestMessage Req(Guid id, string action, string raw, string? token)
    {
        var r = new HttpRequestMessage(HttpMethod.Post, $"/api/admin/users/{id}/{action}");
        if (token is not null) r.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        r.Content = new StringContent(raw, System.Text.Encoding.UTF8, "application/json");
        return r;
    }

    private static string J(object o) => JsonSerializer.Serialize(o);

    private async Task<(HttpStatusCode Status, string Body)> Do(Guid id, string action, long? version, string? token = null)
    {
        var (s, b, _) = await Http.SendAsync(f.Client, Req(id, action, version is null ? "{}" : J(new { expectedVersion = version }), token ?? f.AdminToken));
        return (s, b);
    }

    private async Task<(Guid Id, string Cpf, string Username)> NewUser()
    {
        var cpf = AdminApiCreateTests.Cpf();
        var n = Interlocked.Increment(ref AdminApiCreateTests._seq);
        var username = $"status.u{n}";
        var (status, body, _) = await Http.SendAsync(f.Client, AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: username, email: $"{username}@example.test", cpf: cpf, name: "Nome Para Status Silva"), f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, status);
        return (JsonDocument.Parse(body).RootElement.GetProperty("personId").GetGuid(), cpf, username);
    }

    private async Task<long> Count(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    private async Task<string> Text(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToString(await cmd.ExecuteScalarAsync()) ?? "";
    }

    private Task<long> Ops(Guid id) => Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND kind = 'SetAccessState'");

    private Task<string> StatusOf(Guid id) => Text($"SELECT status || ':' || version FROM identity.identities WHERE id = '{id}'");

    private async Task Admin(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await cmd.ExecuteNonQueryAsync();
    }

    private static void AssertSanitized(string body)
    {
        foreach (var forbidden in new[] { "Exception", "   at ", "Npgsql", "SELECT ", "identity.", "StackTrace", "password", "Host=" })
            Assert.DoesNotContain(forbidden, body, StringComparison.OrdinalIgnoreCase);
    }

    private static string Type(string body) => JsonDocument.Parse(body).RootElement.GetProperty("type").GetString()!;

    // ---------- transições ----------

    [LabFact]
    public async Task Pending_para_Active_devolve_200_com_os_sete_campos_changed_e_aviso_da_outbox_sem_afirmar_acesso()
    {
        var (id, cpf, username) = await NewUser();
        var (status, body) = await Do(id, "activate", 1);
        Assert.Equal(HttpStatusCode.OK, status);
        var j = JsonDocument.Parse(body).RootElement;
        Assert.Equal("Active", j.GetProperty("status").GetString());
        Assert.Equal(2, j.GetProperty("identityVersion").GetInt64());
        Assert.True(j.GetProperty("changed").GetBoolean());
        Assert.Equal("Pending", j.GetProperty("directoryProvisioning").GetString());
        Assert.Contains("outbox", j.GetProperty("message").GetString());
        Assert.Equal(id, j.GetProperty("personId").GetGuid());
        Assert.Equal(username, j.GetProperty("username").GetString());
        Assert.Equal(["changed", "directoryProvisioning", "email", "fullName", "identityVersion", "message", "personId", "phone", "status", "username"], j.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.False(body.Contains("accessEnabled", StringComparison.OrdinalIgnoreCase));
        foreach (var w in new[] { cpf, "cpf", "hmac", "cipher", "key" }) Assert.DoesNotContain(w, body, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("Active:2", await StatusOf(id));
        Assert.Equal(1, await Ops(id));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND kind = 'SetAccessState' AND state = 'Pending' AND attempts = 0 AND identity_version = 2"));
    }

    [LabFact]
    public async Task Todas_as_transicoes_validas_registram_uma_intencao_cada()
    {
        var (a, _, _) = await NewUser(); // Pending → Disabled → Active → Disabled
        Assert.Equal("Disabled", JsonDocument.Parse((await Do(a, "disable", 1)).Body).RootElement.GetProperty("status").GetString());
        Assert.Equal("Active", JsonDocument.Parse((await Do(a, "activate", 2)).Body).RootElement.GetProperty("status").GetString());
        var last = JsonDocument.Parse((await Do(a, "disable", 3)).Body).RootElement;
        Assert.Equal("Disabled", last.GetProperty("status").GetString());
        Assert.Equal(4, last.GetProperty("identityVersion").GetInt64());
        Assert.Equal(3, await Ops(a));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{a}' AND kind = 'CreateUser'"));

        var (b, _, _) = await NewUser(); // Active → Disabled
        Assert.Equal(HttpStatusCode.OK, (await Do(b, "activate", 1)).Status);
        Assert.Equal(HttpStatusCode.OK, (await Do(b, "disable", 2)).Status);
        Assert.Equal("Disabled:3", await StatusOf(b));
        Assert.Equal(2, await Ops(b));
    }

    // ---------- T10.1: sempre resta um administrador ativo ----------

    private static string AdminOf(string sub) => Forge.Token(d => d.Claims["sub"] = sub);

    private async Task<(Guid Id, string Token)> LinkedAdmin()
    {
        var (id, _, _) = await NewUser();
        Assert.Equal(HttpStatusCode.OK, (await Do(id, "activate", 1)).Status);
        var sub = $"admin-{Guid.NewGuid():N}";
        await Admin($"INSERT INTO identity.oidc_identity_links (link_id, issuer, subject, person_id) VALUES (gen_random_uuid(), '{LabEnv.Issuer}', '{sub}', '{id}')");
        return (id, AdminOf(sub));
    }

    [LabFact]
    public async Task Administrador_nao_desativa_a_propria_conta_mas_desativa_a_de_outro()
    {
        var (a, tokenA) = await LinkedAdmin();
        var (b, tokenB) = await LinkedAdmin();
        var (status, body) = await Do(a, "disable", 2, tokenA);
        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Equal("urn:accessgateway:problem:self-disable", Type(body));
        AssertSanitized(body);
        Assert.Equal("Active:2", await StatusOf(a));
        Assert.Equal(1, await Ops(a)); // só a ativação
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE person_id = '{a}' AND operation = 'DisableUser' AND error_code = 'SelfDisable' AND NOT confirmed_change"));

        Assert.Equal(HttpStatusCode.OK, (await Do(b, "disable", 2, tokenA)).Status);
        var (refused, why) = await Do(a, "disable", 2, tokenB); // B já foi desativado, mas o token dele ainda não venceu
        Assert.Equal(HttpStatusCode.Forbidden, refused);
        Assert.Equal("urn:accessgateway:problem:actor-disabled", Type(why));
        Assert.Equal("Active:2", await StatusOf(a));
    }

    [LabFact]
    public async Task Dois_administradores_desativando_um_ao_outro_ao_mesmo_tempo_um_sempre_continua_ativo()
    {
        for (var i = 0; i < 5; i++)
        {
            var (a, tokenA) = await LinkedAdmin();
            var (b, tokenB) = await LinkedAdmin();
            var results = await Task.WhenAll(Do(b, "disable", 2, tokenA), Do(a, "disable", 2, tokenB));
            Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Forbidden], results.Select(r => r.Status).Order());
            Assert.Equal(1, await Count($"SELECT count(*) FROM identity.identities WHERE id IN ('{a}', '{b}') AND status = 'Active'"));
        }
    }

    [LabFact]
    public async Task Repetir_com_o_estado_ja_alcancado_e_a_versao_atual_nao_gera_versao_nem_operacao()
    {
        var (id, _, _) = await NewUser();
        Assert.Equal(HttpStatusCode.OK, (await Do(id, "activate", 1)).Status);
        var (s1, b1) = await Do(id, "activate", 2);
        Assert.Equal(HttpStatusCode.OK, s1);
        var j1 = JsonDocument.Parse(b1).RootElement;
        Assert.False(j1.GetProperty("changed").GetBoolean());
        Assert.Equal(2, j1.GetProperty("identityVersion").GetInt64());
        Assert.Equal("NotRequired", j1.GetProperty("directoryProvisioning").GetString());

        Assert.Equal(HttpStatusCode.OK, (await Do(id, "disable", 2)).Status); // v3
        var (s2, b2) = await Do(id, "disable", 3);
        Assert.Equal(HttpStatusCode.OK, s2);
        Assert.False(JsonDocument.Parse(b2).RootElement.GetProperty("changed").GetBoolean());
        Assert.Equal("Disabled:3", await StatusOf(id));
        Assert.Equal(2, await Ops(id)); // só as duas alterações efetivas
    }

    [LabFact]
    public async Task Versao_antiga_e_conflito_inclusive_quando_o_estado_desejado_ja_foi_alcancado()
    {
        var (id, _, _) = await NewUser();
        Assert.Equal(HttpStatusCode.OK, (await Do(id, "activate", 1)).Status); // v2 Active
        var ops = await Ops(id);
        foreach (var (action, version) in new[] { ("activate", 1L), ("disable", 1L), ("activate", 7L) })
        {
            var (status, body) = await Do(id, action, version);
            Assert.Equal(HttpStatusCode.Conflict, status);
            Assert.Equal("urn:accessgateway:problem:version-conflict", Type(body));
            AssertSanitized(body);
        }

        Assert.Equal("Active:2", await StatusOf(id));
        Assert.Equal(ops, await Ops(id));
    }

    [LabFact]
    public async Task Transicoes_concorrentes_com_a_mesma_versao_aplicam_uma_so_e_nao_sobrescrevem()
    {
        var (id, _, _) = await NewUser();
        var tasks = Enumerable.Range(0, 10).Select(i => Do(id, i % 2 == 0 ? "activate" : "disable", 1)).ToArray();
        var results = await Task.WhenAll(tasks);
        Assert.Equal(1, results.Count(r => r.Status == HttpStatusCode.OK));
        Assert.Equal(9, results.Count(r => r.Status == HttpStatusCode.Conflict));
        Assert.All(results.Where(r => r.Status == HttpStatusCode.Conflict), r => Assert.Equal("urn:accessgateway:problem:version-conflict", Type(r.Body)));
        var winner = JsonDocument.Parse(results.Single(r => r.Status == HttpStatusCode.OK).Body).RootElement.GetProperty("status").GetString();
        Assert.Equal($"{winner}:2", await StatusOf(id));
        Assert.Equal(1, await Ops(id));
    }

    // ---------- entrada ----------

    [LabFact]
    public async Task Entrada_invalida_devolve_400_e_inexistente_404_sem_alterar_nada()
    {
        var (id, _, _) = await NewUser();
        Assert.Equal(HttpStatusCode.BadRequest, (await Do(id, "activate", null)).Status); // sem expectedVersion
        Assert.Equal(HttpStatusCode.BadRequest, (await Do(id, "activate", 0)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Http.SendAsync(f.Client, Req(id, "activate", J(new { expectedVersion = "1" }), f.AdminToken))).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Http.SendAsync(f.Client, Req(id, "activate", "{isto nao e json", f.AdminToken))).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Http.SendAsync(f.Client, Req(id, "activate", new string('x', 4000), f.AdminToken))).Status);
        var (sf, bf, _) = await Http.SendAsync(f.Client, Req(id, "activate", J(new { expectedVersion = 1, status = "Active" }), f.AdminToken));
        Assert.Equal(HttpStatusCode.BadRequest, sf);
        Assert.Equal("urn:accessgateway:problem:forbidden-field", Type(bf));
        Assert.Equal(HttpStatusCode.BadRequest, (await Http.SendAsync(f.Client, new HttpRequestMessage(HttpMethod.Post, "/api/admin/users/nao-e-guid/activate") { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent("{}") })).Status);
        var (s404, b404) = await Do(Guid.NewGuid(), "disable", 1);
        Assert.Equal(HttpStatusCode.NotFound, s404);
        AssertSanitized(b404);
        Assert.Equal("Pending:1", await StatusOf(id));
        Assert.Equal(0, await Ops(id));
    }

    [LabFact]
    public async Task O_PUT_de_perfil_nao_altera_status()
    {
        var (id, _, _) = await NewUser();
        var put = new HttpRequestMessage(HttpMethod.Put, $"/api/admin/users/{id}") { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent(J(new { status = "Active", expectedVersion = 1 }), System.Text.Encoding.UTF8, "application/json") };
        var (status, body, _) = await Http.SendAsync(f.Client, put);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("urn:accessgateway:problem:forbidden-field", Type(body));
        Assert.Equal("Pending:1", await StatusOf(id));
    }

    [Fact]
    public void Transicao_proibida_mapeia_para_409_com_codigo_proprio_e_o_dominio_a_define()
    {
        // com o domínio atual todo estado alcança Active e Disabled; a regra continua sendo exclusivamente do domínio
        Assert.True(AccessGateway.Identity.HumanIdentity.IsAllowed(AccessGateway.Identity.IdentityStatus.Disabled, AccessGateway.Identity.IdentityStatus.Active));
        Assert.False(AccessGateway.Identity.HumanIdentity.IsAllowed(AccessGateway.Identity.IdentityStatus.Active, AccessGateway.Identity.IdentityStatus.Pending));
        Assert.False(AccessGateway.Identity.HumanIdentity.IsAllowed(AccessGateway.Identity.IdentityStatus.Disabled, AccessGateway.Identity.IdentityStatus.Pending));
    }

    [LabFact]
    public async Task Transicao_proibida_devolvida_pelo_servico_vira_409_invalid_transition()
    {
        var stub = new StubService(ApplicationError.InvalidTransition, StorageOutcome.NotApplicable);
        await using var factory = f.Lab.Factory(services: s =>
        {
            s.RemoveAll<IIdentityService>();
            s.AddSingleton<IIdentityService>(stub);
        });
        using var client = factory.CreateClient();
        var (status, body, _) = await Http.SendAsync(client, Req(Guid.NewGuid(), "activate", J(new { expectedVersion = 1 }), f.AdminToken));
        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Equal("urn:accessgateway:problem:invalid-transition", Type(body));
        AssertSanitized(body);
    }

    // ---------- autenticação e autorização ----------

    [LabFact]
    public async Task Sem_token_token_invalido_ou_sem_gateway_admin_nao_altera_nada()
    {
        var (id, _, _) = await NewUser();
        var body = J(new { expectedVersion = 1 });
        foreach (var action in new[] { "activate", "disable" })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Req(id, action, body, null))).Status);
            Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Req(id, action, body, "lixo"))).Status);
            Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Req(id, action, body, f.OtherAppToken))).Status);
            var (s403, b403, _) = await Http.SendAsync(f.Client, Req(id, action, body, f.OwnerToken));
            Assert.Equal(HttpStatusCode.Forbidden, s403);
            AssertSanitized(b403);
            Assert.Equal(HttpStatusCode.Forbidden, (await Http.SendAsync(f.Client, Req(id, action, body, Forge.Token(groups: ["home-admin"])))).Status);
        }

        Assert.Equal("Pending:1", await StatusOf(id));
        Assert.Equal(0, await Ops(id));
    }

    // ---------- papéis, LDAP, atomicidade e falhas ----------

    [LabFact]
    public async Task GET_usa_agw_api_ro_e_os_endpoints_de_status_usam_agw_api()
    {
        var (id, _, _) = await NewUser();
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        async Task<Dictionary<int, string>> Conns(string app)
        {
            await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
            await c.OpenAsync();
            await using var cmd = new NpgsqlCommand($"SELECT pid, usename FROM pg_stat_activity WHERE application_name = '{app}' AND datname = '{f.Lab.DatabaseName}'", c);
            await using var r = await cmd.ExecuteReaderAsync();
            var l = new Dictionary<int, string>();
            while (await r.ReadAsync()) l[r.GetInt32(0)] = r.GetString(1);
            return l;
        }

        var writeBefore = await Conns("agw-admin-api-write");
        var readBefore = await Conns("agw-admin-api");
        Assert.Equal(HttpStatusCode.OK, (await Http.SendAsync(client, Http.Get($"/api/admin/users/{id}", f.AdminToken))).Status);
        Assert.Equal(writeBefore.Keys.Order(), (await Conns("agw-admin-api-write")).Keys.Order());
        Assert.All((await Conns("agw-admin-api")).Where(x => !readBefore.ContainsKey(x.Key)), x => Assert.Equal("agw_api_ro", x.Value));

        Assert.Equal(HttpStatusCode.OK, (await Http.SendAsync(client, Req(id, "activate", J(new { expectedVersion = 1 }), f.AdminToken))).Status);
        var writeAfter = await Conns("agw-admin-api-write");
        Assert.NotEmpty(writeAfter.Keys.Except(writeBefore.Keys));
        Assert.All(writeAfter.Where(x => !writeBefore.ContainsKey(x.Key)), x => Assert.Equal("agw_api", x.Value));
        Assert.All((await Conns("agw-admin-api")).Values, v => Assert.Equal("agw_api_ro", v));
    }

    [LabFact]
    public async Task Os_endpoints_de_status_nao_acessam_LDAP_e_a_intencao_fica_Pending_para_o_worker()
    {
        var (id, _, _) = await NewUser();
        Assert.Equal(HttpStatusCode.OK, (await Do(id, "activate", 1)).Status);
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND kind = 'SetAccessState' AND state = 'Pending' AND attempts = 0 AND lease_token IS NULL"));
        var refs = typeof(AdminApiApp).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        Assert.DoesNotContain(refs, n => n.Contains("Directory", StringComparison.OrdinalIgnoreCase)
            || n.Contains("Provisioning", StringComparison.OrdinalIgnoreCase) || n.Contains("Worker", StringComparison.OrdinalIgnoreCase));
    }

    [LabFact]
    public async Task Falha_na_outbox_desfaz_a_alteracao_de_status()
    {
        var (id, _, _) = await NewUser();
        await Admin("CREATE FUNCTION public.lab_fail_outbox_s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na outbox'; END $$; "
                    + "CREATE TRIGGER lab_fail_outbox_s BEFORE INSERT ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION public.lab_fail_outbox_s()");
        try
        {
            var (status, body) = await Do(id, "activate", 1);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            AssertSanitized(body);
            Assert.DoesNotContain("falha de laboratorio", body);
            Assert.DoesNotContain("outcome-unknown", body); // comprovado: nada gravado
            Assert.Equal("Pending:1", await StatusOf(id));
        }
        finally
        {
            await Admin("DROP TRIGGER lab_fail_outbox_s ON identity.provisioning_operations; DROP FUNCTION public.lab_fail_outbox_s()");
        }

        Assert.Equal(HttpStatusCode.OK, (await Do(id, "activate", 1)).Status); // a versão não foi consumida
        Assert.Equal("Active:2", await StatusOf(id));
        Assert.Equal(1, await Ops(id));
    }

    [LabFact]
    public async Task Resultado_desconhecido_nao_e_tratado_como_falha_nem_repetido()
    {
        var stub = new StubService(ApplicationError.StorageFailure, StorageOutcome.Unknown);
        await using var factory = f.Lab.Factory(services: s =>
        {
            s.RemoveAll<IIdentityService>();
            s.AddSingleton<IIdentityService>(stub);
        });
        using var client = factory.CreateClient();
        foreach (var action in new[] { "activate", "disable" })
        {
            var (status, body, _) = await Http.SendAsync(client, Req(Guid.NewGuid(), action, J(new { expectedVersion = 2 }), f.AdminToken));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            var j = JsonDocument.Parse(body).RootElement;
            Assert.Equal("urn:accessgateway:problem:outcome-unknown", j.GetProperty("type").GetString());
            Assert.Equal("unknown", j.GetProperty("outcome").GetString());
            Assert.Contains("identityVersion", j.GetProperty("detail").GetString());
            AssertSanitized(body);
        }

        Assert.Equal(2, stub.Calls); // uma chamada por requisição: nenhuma repetição automática
    }

    [LabFact]
    public async Task Banco_indisponivel_devolve_503_sem_detalhes()
    {
        var (id, _, _) = await NewUser();
        await using var down = f.Lab.Factory(f.Lab.Config(host: "banco-inexistente.invalid"));
        using var client = down.CreateClient();
        var (status, body, _) = await Http.SendAsync(client, Req(id, "activate", J(new { expectedVersion = 1 }), f.AdminToken));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        AssertSanitized(body);
        Assert.DoesNotContain("banco-inexistente", body);
        Assert.Matches("outcome-unknown|problem:unavailable", body); // sem banco não há como PROVAR que nada foi gravado
        Assert.Equal("Pending:1", await StatusOf(id));
    }

    // ---------- logs ----------

    [LabFact]
    public async Task Logs_de_status_nao_levam_dados_pessoais_nem_tokens()
    {
        var (id, cpf, username) = await NewUser();
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        await Http.SendAsync(client, Req(id, "activate", J(new { expectedVersion = 1 }), f.AdminToken));
        await Http.SendAsync(client, Req(id, "disable", J(new { expectedVersion = 1 }), f.AdminToken)); // 409
        await Http.SendAsync(client, Req(id, "disable", J(new { expectedVersion = 2 }), f.OwnerToken)); // 403
        await Http.SendAsync(client, Req(Guid.NewGuid(), "disable", J(new { expectedVersion = 2 }), f.AdminToken)); // 404
        string text;
        lock (factory.Logs.Lines) text = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("admin-activate", text);
        Assert.Contains("admin-disable", text);
        foreach (var secret in new[] { "Nome Para Status Silva", username, cpf, id.ToString(), f.AdminToken, f.OwnerToken, LabEnv.RolePassword, LabEnv.WritePassword })
            Assert.DoesNotContain(secret, text);
    }

    // ---------- util ----------

    private sealed class StubService(ApplicationError error, StorageOutcome outcome) : IIdentityService
    {
        public int Calls;

        private Task<IdentityResult<IdentityView>> Fail()
        {
            Interlocked.Increment(ref Calls);
            var failed = typeof(IdentityResult<IdentityView>).GetMethod("Failed", BindingFlags.NonPublic | BindingFlags.Static)!;
            return Task.FromResult((IdentityResult<IdentityView>)failed.Invoke(null, [error, outcome])!);
        }

        public Task<IdentityResult<IdentityView>> ActivateAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => Fail();

        public Task<IdentityResult<IdentityView>> DisableAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => Fail();

        public Task<IdentityResult<IdentityView>> CreateAsync(CreateIdentityCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> GetAsync(Guid personId, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => throw new NotSupportedException();
    }
}
