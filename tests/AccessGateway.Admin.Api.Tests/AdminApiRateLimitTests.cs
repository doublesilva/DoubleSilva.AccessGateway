using System.Net;
using System.Reflection;
using System.Text.Json;
using AccessGateway.Identity.Application;
using AccessGateway.Identity.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>Relógio manual: os testes avançam o tempo sem esperar a janela real.</summary>
internal sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset _now = start;

    public void Advance(TimeSpan by) => _now += by;

    public override DateTimeOffset GetUtcNow() => _now;
}

/// <summary>T09.6.10 — limite de frequência da API administrativa (janela fixa por iss+sub, em memória, sem fila).</summary>
[Collection("api-lab")]
public class AdminApiRateLimitTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 20, 12, 0, 0, TimeSpan.Zero);

    private (ApiFactory Factory, ManualClock Clock) Limited(int read, int write, int window = 60, int max = 1000, Action<IServiceCollection>? more = null, string? host = null)
    {
        var clock = new ManualClock(T0);
        var cfg = f.Lab.Config(host: host);
        cfg["AdminApi:RateLimiting:ReadPermitLimit"] = read.ToString();
        cfg["AdminApi:RateLimiting:WritePermitLimit"] = write.ToString();
        cfg["AdminApi:RateLimiting:WindowSeconds"] = window.ToString();
        cfg["AdminApi:RateLimiting:MaxPartitions"] = max.ToString();
        return (f.Lab.Factory(cfg, s =>
        {
            s.RemoveAll<TimeProvider>();
            s.AddSingleton<TimeProvider>(clock);
            more?.Invoke(s);
        }), clock);
    }

    private static HttpRequestMessage Get(string path, string? token) => Http.Get(path, token);

    private static HttpRequestMessage Body(HttpMethod m, string path, object body, string? token)
    {
        var r = new HttpRequestMessage(m, path) { Content = new StringContent(JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, "application/json") };
        if (m == HttpMethod.Post && path == "/api/admin/users") r.Headers.TryAddWithoutValidation("Idempotency-Key", Guid.NewGuid().ToString());
        if (token is not null) r.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return r;
    }

    private async Task<long> Count(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    private static string Tok(string sub) => Forge.Token(d => d.Claims["sub"] = sub);

    private string ById => $"/api/admin/users/{f.Lab.PersonId}";

    private async Task<HttpStatusCode> Status(HttpClient c, HttpRequestMessage r) => (await Http.SendAsync(c, r)).Status;

    // ---------- limites, 429 e janela ----------

    [LabFact]
    public async Task Abaixo_do_limite_passa_a_primeira_acima_retorna_429_com_Retry_After_coerente_e_recupera_apos_a_janela()
    {
        var (factory, clock) = Limited(read: 3, write: 3);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        var token = Tok("admin-janela");
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, token)));
        var (status, body, res) = await Http.SendAsync(client, Get(ById, token));
        Assert.Equal(HttpStatusCode.TooManyRequests, status);
        Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
        var j = JsonDocument.Parse(body).RootElement;
        Assert.Equal("urn:accessgateway:problem:rate-limit-exceeded", j.GetProperty("type").GetString());
        Assert.Equal(429, j.GetProperty("status").GetInt32());
        Assert.Equal("60", res.Headers.GetValues("Retry-After").Single()); // a janela abriu agora
        clock.Advance(TimeSpan.FromSeconds(20));
        var (_, _, res2) = await Http.SendAsync(client, Get(ById, token));
        Assert.Equal("40", res2.Headers.GetValues("Retry-After").Single()); // 60 − 20
        clock.Advance(TimeSpan.FromSeconds(39));
        Assert.Equal("1", (await Http.SendAsync(client, Get(ById, token))).Response.Headers.GetValues("Retry-After").Single());
        clock.Advance(TimeSpan.FromSeconds(1)); // fim da janela
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, token))); // cota renovada
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Get(ById, token)));
    }

    [LabFact]
    public async Task Todos_os_endpoints_de_consulta_dividem_a_cota_de_leitura_e_todos_os_de_comando_a_de_escrita()
    {
        var (factory, _) = Limited(read: 5, write: 4);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        var token = Tok("admin-endpoints");
        var id = f.Lab.PersonId;
        var reads = new[] { "/api/admin/users", ById, "/api/admin/users/by-username/maria.souza", $"/api/admin/users/{id}/provisioning", "/api/admin/audit-events" };
        foreach (var path in reads) Assert.Equal(HttpStatusCode.OK, await Status(client, Get(path, token)));
        foreach (var path in reads) Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Get(path, token))); // as cinco consumiram a mesma cota

        // escrita: cota própria (as leituras esgotadas não a afetam)
        var cpf = AdminApiCreateTests.Cpf();
        var n = Interlocked.Increment(ref AdminApiCreateTests._seq);
        var created = await Http.SendAsync(client, Body(HttpMethod.Post, "/api/admin/users", AdminApiCreateTests.Body(username: $"limite.u{n}", email: $"limite.u{n}@example.test", cpf: cpf), token));
        Assert.Equal(HttpStatusCode.Created, created.Status);
        var newId = JsonDocument.Parse(created.Body).RootElement.GetProperty("personId").GetGuid();
        Assert.Equal(HttpStatusCode.OK, await Status(client, Body(HttpMethod.Put, $"/api/admin/users/{newId}", new { fullName = "Nome Limitado Silva", expectedVersion = 1 }, token)));
        Assert.Equal(HttpStatusCode.OK, await Status(client, Body(HttpMethod.Post, $"/api/admin/users/{newId}/activate", new { expectedVersion = 2 }, token)));
        Assert.Equal(HttpStatusCode.OK, await Status(client, Body(HttpMethod.Post, $"/api/admin/users/{newId}/disable", new { expectedVersion = 3 }, token)));
        foreach (var r in new[]
                 {
                     Body(HttpMethod.Post, "/api/admin/users", AdminApiCreateTests.Body(), token), Body(HttpMethod.Put, $"/api/admin/users/{newId}", new { fullName = "Outro Nome Silva", expectedVersion = 4 }, token),
                     Body(HttpMethod.Post, $"/api/admin/users/{newId}/activate", new { expectedVersion = 4 }, token), Body(HttpMethod.Post, $"/api/admin/users/{newId}/disable", new { expectedVersion = 4 }, token),
                 })
            Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, r));
    }

    [LabFact]
    public async Task Leitura_e_escrita_tem_cotas_independentes_nos_dois_sentidos()
    {
        var (factory, _) = Limited(read: 2, write: 2);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        var token = Tok("admin-separado");
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, token)));
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, token)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Get(ById, token)));
        // leituras esgotadas, escritas intactas (recusadas pelo domínio, mas admitidas pelo limitador: 400 e não 429)
        Assert.Equal(HttpStatusCode.BadRequest, await Status(client, Body(HttpMethod.Put, $"/api/admin/users/{f.Lab.PersonId}", new { expectedVersion = 1 }, token)));
        Assert.Equal(HttpStatusCode.BadRequest, await Status(client, Body(HttpMethod.Put, $"/api/admin/users/{f.Lab.PersonId}", new { expectedVersion = 1 }, token)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Body(HttpMethod.Put, $"/api/admin/users/{f.Lab.PersonId}", new { expectedVersion = 1 }, token)));
        // e o contrário, com outro administrador
        var other = Tok("admin-separado-2");
        Assert.Equal(HttpStatusCode.BadRequest, await Status(client, Body(HttpMethod.Put, $"/api/admin/users/{f.Lab.PersonId}", new { expectedVersion = 1 }, other)));
        Assert.Equal(HttpStatusCode.BadRequest, await Status(client, Body(HttpMethod.Put, $"/api/admin/users/{f.Lab.PersonId}", new { expectedVersion = 1 }, other)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Body(HttpMethod.Put, $"/api/admin/users/{f.Lab.PersonId}", new { expectedVersion = 1 }, other)));
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, other)));
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, other)));
    }

    // ---------- partições ----------

    [LabFact]
    public async Task Administradores_diferentes_tem_limites_independentes_e_a_mesma_identidade_com_tokens_diferentes_compartilha_a_cota()
    {
        var (factory, _) = Limited(read: 2, write: 2);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        var a1 = Tok("admin-a");
        var a2 = Forge.Token(d => { d.Claims["sub"] = "admin-a"; d.Claims["jti"] = Guid.NewGuid().ToString(); }); // outro token (outro jti) da mesma identidade
        var b = Tok("admin-b");
        Assert.NotEqual(a1, a2);
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, a1)));
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, a2)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Get(ById, a1)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Get(ById, a2)));
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, b))); // admin-b intacto
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, b)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Get(ById, b)));

        // dois logins reais do mesmo administrador no Authelia (mesmo sub) também compartilham a cota
        var real1 = f.AdminToken;
        var real2 = await Authelia.AccessTokenAsync("gateway-admin", LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"), LabEnv.PortalClient);
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, real1)));
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, real2)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Get(ById, real1)));
    }

    [Fact]
    public void A_particao_usa_issuer_e_sub_emissores_diferentes_nao_compartilham_e_nada_vem_do_cliente()
    {
        var clock = new ManualClock(T0);
        var limiter = new AdminRateLimiter(clock, 2, 2, TimeSpan.FromSeconds(60), 100);
        Assert.NotEqual(AdminRateLimiter.PartitionKey("https://a.test", "mesmo-sub"), AdminRateLimiter.PartitionKey("https://b.test", "mesmo-sub"));
        Assert.NotEqual(AdminRateLimiter.PartitionKey("https://a.test", "x"), AdminRateLimiter.PartitionKey("https://a.test", "y"));
        Assert.NotEqual(AdminRateLimiter.PartitionKey("https://a.test", "bc"), AdminRateLimiter.PartitionKey("https://a.testb", "c")); // separador evita colisões por concatenação
        Assert.True(limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://a.test", "mesmo-sub").Allowed);
        Assert.True(limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://a.test", "mesmo-sub").Allowed);
        Assert.False(limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://a.test", "mesmo-sub").Allowed);
        Assert.True(limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://b.test", "mesmo-sub").Allowed); // outro emissor: cota própria
        Assert.True(limiter.TryAcquire(AdminRatePolicy.AdminWrite, "https://a.test", "mesmo-sub").Allowed); // outra política: cota própria
        Assert.DoesNotContain("mesmo-sub", limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://a.test", "mesmo-sub").PartitionTag);
    }

    [Fact]
    public void Particoes_sao_limitadas_e_janelas_vencidas_sao_descartadas()
    {
        var clock = new ManualClock(T0);
        var limiter = new AdminRateLimiter(clock, 5, 5, TimeSpan.FromSeconds(60), 10);
        for (var i = 0; i < 10; i++) Assert.True(limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://i.test", $"s{i}").Allowed);
        Assert.Equal(10, limiter.PartitionCount);
        var full = limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://i.test", "novo");
        Assert.False(full.Allowed);
        Assert.True(full.CapacityExceeded); // todas as janelas vigentes: falha fechada
        Assert.Equal(60, full.RetryAfterSeconds);
        Assert.True(limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://i.test", "s3").Allowed); // quem já tem partição continua sendo atendido
        Assert.Equal(10, limiter.PartitionCount); // a recusa não cria partição

        clock.Advance(TimeSpan.FromSeconds(60)); // retenção = janela
        Assert.True(limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://i.test", "novo").Allowed);
        Assert.True(limiter.PartitionCount <= 10);
        for (var i = 0; i < 1000; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(61));
            limiter.TryAcquire(AdminRatePolicy.AdminWrite, "https://i.test", $"r{i}");
        }

        Assert.True(limiter.PartitionCount <= 10); // a memória nunca passa de MaxPartitions
        clock.Advance(TimeSpan.FromSeconds(120));
        limiter.TryAcquire(AdminRatePolicy.AdminRead, "https://i.test", "ultimo");
        Assert.Equal(1, limiter.PartitionCount); // vencidas descartadas
    }

    [LabFact]
    public async Task Capacidade_de_particoes_esgotada_recusa_novo_administrador_com_429()
    {
        var (factory, _) = Limited(read: 10, write: 10, max: 10);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        for (var i = 0; i < 10; i++) Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, Tok($"cap-{i}"))));
        var (status, body, res) = await Http.SendAsync(client, Get(ById, Tok("cap-novo")));
        Assert.Equal(HttpStatusCode.TooManyRequests, status);
        Assert.Contains("rate-limit-exceeded", body);
        Assert.Equal("60", res.Headers.GetValues("Retry-After").Single());
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, Tok("cap-3")))); // administrador já conhecido segue atendido
    }

    // ---------- pipeline: 401/403 antes do limite ----------

    [LabFact]
    public async Task Requisicoes_sem_jwt_ou_sem_gateway_admin_mantem_401_e_403_e_nao_consomem_cota()
    {
        var (factory, _) = Limited(read: 2, write: 2);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        for (var i = 0; i < 12; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, await Status(client, Get(ById, null)));
            Assert.Equal(HttpStatusCode.Unauthorized, await Status(client, Get(ById, "lixo")));
            Assert.Equal(HttpStatusCode.Unauthorized, await Status(client, Get(ById, f.OtherAppToken)));
            Assert.Equal(HttpStatusCode.Forbidden, await Status(client, Get(ById, f.OwnerToken)));
            Assert.Equal(HttpStatusCode.Forbidden, await Status(client, Body(HttpMethod.Put, ById, new { fullName = "Nome Silva X", expectedVersion = 1 }, f.OwnerToken)));
            Assert.Equal(HttpStatusCode.Forbidden, await Status(client, Get(ById, Forge.Token(groups: ["home-admin"]))));
        }

        // nada disso consumiu a cota do administrador (nem a do próprio dono do token recusado)
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, f.AdminToken)));
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get(ById, f.AdminToken)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(client, Get(ById, f.AdminToken)));
        Assert.Equal(HttpStatusCode.Forbidden, await Status(client, Get(ById, f.OwnerToken))); // o 403 permanece 403, nunca vira 429
        Assert.Equal(HttpStatusCode.Unauthorized, await Status(client, Get(ById, null)));
    }

    [LabFact]
    public async Task Ator_sem_sub_utilizavel_falha_fechado_e_saude_nao_e_limitada()
    {
        var (factory, _) = Limited(read: 1, write: 1);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        var (status, body, _2) = await Http.SendAsync(client, Get(ById, Forge.Token(d => d.Claims.Remove("sub"))));
        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Contains("actor-unidentified", body);
        for (var i = 0; i < 10; i++)
        {
            Assert.Equal(HttpStatusCode.OK, await Status(client, Get("/health", null)));
            Assert.Equal(HttpStatusCode.OK, await Status(client, Get("/health/ready", null)));
        }
    }

    // ---------- nada executa depois do bloqueio ----------

    [LabFact]
    public async Task Apos_o_bloqueio_nao_ha_servico_nem_PostgreSQL_nem_auditoria_nem_LDAP()
    {
        var stub = new CountingService();
        var (stubFactory, _) = Limited(read: 100, write: 2, more: s =>
        {
            s.RemoveAll<IIdentityService>();
            s.AddSingleton<IIdentityService>(stub);
        });
        await using (stubFactory)
        {
            using var client = stubFactory.CreateClient();
            var token = Tok("admin-servico");
            for (var i = 0; i < 8; i++)
            {
                await Http.SendAsync(client, Body(HttpMethod.Post, "/api/admin/users", AdminApiCreateTests.Body(), token));
                await Http.SendAsync(client, Body(HttpMethod.Put, ById, new { fullName = "Nome Silva Y", expectedVersion = 1 }, token));
                await Http.SendAsync(client, Body(HttpMethod.Post, ById + "/activate", new { expectedVersion = 1 }, token));
            }

            Assert.Equal(2, stub.Calls); // 24 pedidos, só 2 admitidos chegaram ao serviço de aplicação
        }

        // banco real: a mutação bloqueada não cria identidade, outbox nem evento de auditoria
        var (factory, _) = Limited(read: 100, write: 1);
        await using var _f = factory;
        using var real = factory.CreateClient();
        var t2 = Tok("admin-auditoria");
        var before = (await Count("SELECT count(*) FROM identity.identities"), await Count("SELECT count(*) FROM identity.provisioning_operations"), await Count("SELECT count(*) FROM identity.admin_audit_events"));
        var first = await Http.SendAsync(real, Body(HttpMethod.Post, "/api/admin/users", AdminApiCreateTests.Body(username: "limite.auditado"), t2));
        Assert.Equal(HttpStatusCode.Created, first.Status); // admitido: auditoria normal (evento confirmado)
        var mid = (await Count("SELECT count(*) FROM identity.identities"), await Count("SELECT count(*) FROM identity.provisioning_operations"), await Count("SELECT count(*) FROM identity.admin_audit_events"));
        Assert.Equal((before.Item1 + 1, before.Item2 + 1, before.Item3 + 1), mid);
        for (var i = 0; i < 5; i++) Assert.Equal(HttpStatusCode.TooManyRequests, (await Http.SendAsync(real, Body(HttpMethod.Post, "/api/admin/users", AdminApiCreateTests.Body(username: $"limite.bloqueado{i}"), t2))).Status);
        Assert.Equal(mid, (await Count("SELECT count(*) FROM identity.identities"), await Count("SELECT count(*) FROM identity.provisioning_operations"), await Count("SELECT count(*) FROM identity.admin_audit_events")));
        Assert.Equal(0, await Count("SELECT count(*) FROM identity.admin_audit_events WHERE result IN ('ValidationRejected', 'Failed', 'OutcomeUnknown') AND correlation_id IS NULL"));

        // e sem tocar no banco: com o PostgreSQL inacessível, a 1ª requisição admitida falha com 503 e as bloqueadas respondem 429 (não 503)
        var (down, _) = Limited(read: 1, write: 1, host: "banco-inexistente.invalid");
        await using var _d = down;
        using var dc = down.CreateClient();
        var t3 = Tok("admin-sem-banco");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, await Status(dc, Get(ById, t3)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(dc, Get(ById, t3)));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Status(dc, Get("/api/admin/audit-events", t3)));
        var refs = typeof(AdminApiApp).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        Assert.DoesNotContain(refs, n => n.Contains("Ldap", StringComparison.OrdinalIgnoreCase) || n.Contains("Lldap", StringComparison.OrdinalIgnoreCase)
            || n.Contains("Provisioning", StringComparison.OrdinalIgnoreCase) || n.Contains("Worker", StringComparison.OrdinalIgnoreCase));
    }

    [LabFact]
    public async Task Concorrencia_nao_ultrapassa_o_limite_e_nao_enfileira()
    {
        var (factory, _) = Limited(read: 10, write: 10);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        var token = Tok("admin-concorrente");
        var results = await Task.WhenAll(Enumerable.Range(0, 50).Select(i => Http.SendAsync(client, Get(ById, token))));
        Assert.Equal(10, results.Count(r => r.Status == HttpStatusCode.OK));
        Assert.Equal(40, results.Count(r => r.Status == HttpStatusCode.TooManyRequests));
        Assert.All(results.Where(r => r.Status == HttpStatusCode.TooManyRequests), r => Assert.True(r.Response.Headers.Contains("Retry-After")));
    }

    // ---------- sanitização ----------

    [LabFact]
    public async Task Respostas_e_logs_do_bloqueio_nao_expoem_claims_tokens_ou_a_chave_da_particao()
    {
        var (factory, _) = Limited(read: 1, write: 1);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        var token = Tok("sub-muito-sensivel-123");
        await Http.SendAsync(client, Get(ById, token));
        var (status, body, res) = await Http.SendAsync(client, Get(ById, token));
        Assert.Equal(HttpStatusCode.TooManyRequests, status);
        foreach (var secret in new[] { "sub-muito-sensivel-123", LabEnv.Issuer, token, "eyJ", "Exception", "Npgsql", "   at ", "identity." }) Assert.DoesNotContain(secret, body);
        Assert.DoesNotContain("sub-muito-sensivel-123", string.Join(',', res.Headers.SelectMany(h => h.Value)));
        string text;
        lock (factory.Logs.Lines) text = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("rate-limited", text);
        var fullKey = AdminRateLimiter.PartitionKey(LabEnv.Issuer, "sub-muito-sensivel-123");
        foreach (var secret in new[] { "sub-muito-sensivel-123", token, fullKey, fullKey[..16], f.AdminToken, LabEnv.RolePassword }) Assert.DoesNotContain(secret, text);
        Assert.Contains(fullKey[..8], text); // só o prefixo curto, para correlacionar
    }

    // ---------- configuração ----------

    [LabFact]
    public async Task Configuracao_invalida_do_limite_impede_a_API_de_iniciar_e_os_padroes_sao_120_20_60()
    {
        var defaults = new AdminApiOptions.RateLimitOptions();
        Assert.Equal((120, 20, 60, 1000), (defaults.ReadPermitLimit, defaults.WritePermitLimit, defaults.WindowSeconds, defaults.MaxPartitions));
        foreach (var (key, value) in new[]
                 {
                     ("ReadPermitLimit", "0"), ("ReadPermitLimit", "-1"), ("ReadPermitLimit", "100001"), ("ReadPermitLimit", "muitos"),
                     ("WritePermitLimit", "0"), ("WritePermitLimit", "100001"), ("WritePermitLimit", "x"),
                     ("WindowSeconds", "0"), ("WindowSeconds", "3601"), ("WindowSeconds", "um minuto"),
                     ("MaxPartitions", "9"), ("MaxPartitions", "100001"), ("MaxPartitions", "-5"),
                 })
        {
            var cfg = f.Lab.Config();
            cfg[$"AdminApi:RateLimiting:{key}"] = value;
            await using var factory = f.Lab.Factory(cfg);
            var e = Record.Exception(() => factory.CreateClient());
            Assert.True(e is not null, $"{key}={value} deveria impedir a partida");
            Assert.DoesNotContain(LabEnv.RolePassword, e!.ToString());
        }

        var ok = f.Lab.Config();
        ok.Remove("AdminApi:RateLimiting:ReadPermitLimit");
        ok.Remove("AdminApi:RateLimiting:WritePermitLimit"); // sem valores: padrões seguros 120/20
        await using var withDefaults = f.Lab.Factory(ok);
        using var client = withDefaults.CreateClient();
        Assert.Equal(HttpStatusCode.OK, await Status(client, Get("/health", null)));
    }

    // ---------- util ----------

    private sealed class CountingService : IIdentityService
    {
        public int Calls;

        private Task<IdentityResult<IdentityView>> Fail()
        {
            Interlocked.Increment(ref Calls);
            var failed = typeof(IdentityResult<IdentityView>).GetMethod("Failed", BindingFlags.NonPublic | BindingFlags.Static)!;
            return Task.FromResult((IdentityResult<IdentityView>)failed.Invoke(null, [ApplicationError.NotFound, StorageOutcome.NotApplicable])!);
        }

        public Task<IdentityResult<IdentityView>> CreateAsync(CreateIdentityCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null) => Fail();

        public Task<IdentityResult<IdentityView>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => Fail();

        public Task<IdentityResult<IdentityView>> ActivateAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => Fail();

        public Task<IdentityResult<IdentityView>> DisableAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => Fail();

        public Task<IdentityResult<IdentityView>> GetAsync(Guid personId, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
