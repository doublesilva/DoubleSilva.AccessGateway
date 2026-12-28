using System.Net;
using System.Text.Json;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.6.9 — GET /api/admin/audit-events. Banco novo por classe; eventos criados pela API e inseridos como dono com carimbos controlados.</summary>
[Collection("api-lab")]
public class AdminApiAuditQueryTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private const string Path = "/api/admin/audit-events";

    private static readonly string[] Keys = ["actorIssuer", "actorSubject", "confirmedChange", "correlationId", "errorCode", "eventId", "occurredAt", "operation", "personId", "result"];

    private async Task<(HttpStatusCode Status, JsonElement Json, string Body)> Get(string query, string? token = null)
    {
        var (s, b, _) = await Http.SendAsync(f.Client, Http.Get(Path + query, token ?? f.AdminToken));
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b);
    }

    private async Task<long> Count(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    private async Task Admin(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await cmd.ExecuteNonQueryAsync();
    }

    private async Task<Guid> Insert(string issuer, string subject, string operation, string result, DateTimeOffset at, Guid? person = null, string? corr = null, Guid? id = null, string? error = null)
    {
        id ??= Guid.NewGuid();
        await Admin($"INSERT INTO identity.admin_audit_events (event_id, occurred_at, actor_issuer, actor_subject, person_id, operation, result, correlation_id, error_code, confirmed_change) VALUES ('{id}', '{at:O}', '{issuer}', '{subject}', {(person is null ? "NULL" : $"'{person}'")}, '{operation}', '{result}', '{corr ?? "c-" + Guid.NewGuid().ToString("N")[..12]}', {(error is null ? "NULL" : $"'{error}'")}, {(result == "Succeeded" ? "true" : "false")})");
        return id.Value;
    }

    private static string[] Ids(JsonElement j) => j.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("eventId").GetString()!).ToArray();

    private static void AssertSanitized(string body)
    {
        foreach (var forbidden in new[] { "Exception", "   at ", "Npgsql", "SELECT ", "identity.", "StackTrace", "password", "Host=" })
            Assert.DoesNotContain(forbidden, body, StringComparison.OrdinalIgnoreCase);
    }

    private static readonly DateTimeOffset T = new(2026, 3, 10, 12, 0, 0, TimeSpan.Zero);

    private static readonly DateTimeOffset F0 = new(2025, 6, 1, 8, 0, 0, TimeSpan.Zero); // janela só dos eventos do teste de filtros

    // ---------- contrato ----------

    [LabFact]
    public async Task Historico_sem_eventos_do_filtro_devolve_200_com_zero()
    {
        var (s, j, _) = await Get($"?personId={Guid.NewGuid()}");
        Assert.Equal(HttpStatusCode.OK, s);
        Assert.Equal(["items", "page", "pageSize", "totalCount", "totalPages"], j.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal((1, 20, 0L, 0), (j.GetProperty("page").GetInt32(), j.GetProperty("pageSize").GetInt32(), j.GetProperty("totalCount").GetInt64(), j.GetProperty("totalPages").GetInt32()));
        Assert.Empty(Ids(j));
    }

    [LabFact]
    public async Task Eventos_reais_da_API_aparecem_com_exatamente_os_campos_do_contrato_e_sem_dados_pessoais()
    {
        var cpf = AdminApiCreateTests.Cpf();
        var (cs, cb, cr) = await Http.SendAsync(f.Client, AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: "audit.leitura", email: "audit.leitura@example.test", cpf: cpf, name: "Nome Para Leitura Silva"), f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, cs);
        var id = JsonDocument.Parse(cb).RootElement.GetProperty("personId").GetGuid();
        var put = new HttpRequestMessage(HttpMethod.Put, $"/api/admin/users/{id}") { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent("{\"fullName\":\"Outro Nome Para Leitura\",\"expectedVersion\":9}", System.Text.Encoding.UTF8, "application/json") };
        await Http.SendAsync(f.Client, put); // VersionConflict (tentativa)
        var (s, j, body) = await Get($"?personId={id}");
        Assert.Equal(HttpStatusCode.OK, s);
        Assert.Equal(2, j.GetProperty("totalCount").GetInt64());
        var items = j.GetProperty("items").EnumerateArray().ToArray();
        foreach (var i in items) Assert.Equal(Keys, i.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        // mais recente primeiro: a tentativa VersionConflict, depois a criação confirmada
        Assert.Equal(("UpdateUser", "VersionConflict", false, "VersionConflict"), (items[0].GetProperty("operation").GetString(), items[0].GetProperty("result").GetString(), items[0].GetProperty("confirmedChange").GetBoolean(), items[0].GetProperty("errorCode").GetString()));
        Assert.Equal(("CreateUser", "Succeeded", true), (items[1].GetProperty("operation").GetString(), items[1].GetProperty("result").GetString(), items[1].GetProperty("confirmedChange").GetBoolean()));
        Assert.Equal(JsonValueKind.Null, items[1].GetProperty("errorCode").ValueKind);
        Assert.Equal(cr.Headers.GetValues("X-Correlation-Id").Single(), items[1].GetProperty("correlationId").GetString());
        Assert.Equal(LabEnv.Issuer, items[1].GetProperty("actorIssuer").GetString());
        Assert.Equal(id, items[1].GetProperty("personId").GetGuid());
        Assert.True(DateTimeOffset.TryParse(items[1].GetProperty("occurredAt").GetString(), out var at) && at.Offset == TimeSpan.Zero);
        foreach (var secret in new[] { cpf, "Nome Para Leitura", "Outro Nome", "audit.leitura", "@example.test", "cpf", "hmac", f.AdminToken, "eyJ" }) Assert.DoesNotContain(secret, body, StringComparison.OrdinalIgnoreCase);
        AssertSanitized(body);
    }

    // ---------- paginação e ordenação ----------

    [LabFact]
    public async Task Paginacao_total_pagina_alem_do_fim_e_ordenacao_estavel_com_desempate_por_event_id()
    {
        const string iss = "https://paginacao.test", sub = "pg-actor-1";
        var ids = new List<Guid>();
        for (var i = 0; i < 20; i++) ids.Add(await Insert(iss, sub, "UpdateUser", "NoChanges", T.AddMinutes(i)));
        var tie = T.AddHours(5);
        var tieIds = new List<Guid>();
        for (var i = 0; i < 5; i++) tieIds.Add(await Insert(iss, sub, "UpdateUser", "NoChanges", tie)); // mesmo instante
        var all = new List<string>();
        foreach (var (page, expected) in new[] { (1, 10), (2, 10), (3, 5), (4, 0) })
        {
            var (s, j, _) = await Get($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject={sub}&page={page}&pageSize=10");
            Assert.Equal(HttpStatusCode.OK, s);
            Assert.Equal((25L, 3, page, expected), (j.GetProperty("totalCount").GetInt64(), j.GetProperty("totalPages").GetInt32(), j.GetProperty("page").GetInt32(), Ids(j).Length)); // página vazia ainda traz o total
            all.AddRange(Ids(j));
        }

        Assert.Equal(25, all.Distinct().Count());
        // decrescente por data; os 5 do mesmo instante vêm primeiro, em event_id crescente
        Assert.Equal(tieIds.Select(g => g.ToString()).Order(StringComparer.Ordinal), all.Take(5));
        Assert.Equal(ids.AsEnumerable().Reverse().Select(g => g.ToString()), all.Skip(5));
        var again = new List<string>();
        for (var p = 1; p <= 3; p++) again.AddRange(Ids((await Get($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject={sub}&page={p}&pageSize=10")).Json));
        Assert.Equal(all, again); // repetível
        var (_, big, _) = await Get($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject={sub}&pageSize=100");
        Assert.Equal(all, Ids(big));
    }

    // ---------- filtros ----------

    [LabFact]
    public async Task Filtros_por_identidade_ator_operacao_resultado_e_periodo_utc_e_combinacoes()
    {
        var p1 = Guid.NewGuid();
        var p2 = Guid.NewGuid();
        const string iss = "https://filtros.test";
        var e1 = await Insert(iss, "a-1", "CreateUser", "Succeeded", F0.AddDays(1), p1);
        var e2 = await Insert(iss, "a-1", "UpdateUser", "Conflict", F0.AddDays(2), p1);
        var e3 = await Insert(iss, "a-2", "UpdateUser", "Succeeded", F0.AddDays(3), p2);
        var e4 = await Insert("https://outro-emissor.test", "a-1", "DisableUser", "Failed", F0.AddDays(4), p2); // mesmo subject, outro emissor
        var e5 = await Insert(iss, "a-2", "ActivateUser", "OutcomeUnknown", F0.AddDays(5), null);
        async Task<string[]> Q(string q) => Ids((await Get(q)).Json);
        string[] S(params Guid[] g) => g.Select(x => x.ToString()).ToArray();

        Assert.Equal(S(e2, e1), await Q($"?personId={p1}"));
        Assert.Equal(S(e4, e3), await Q($"?personId={p2}"));
        Assert.Equal(S(e2, e1), await Q($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject=a-1")); // o e4 (outro emissor) não entra
        Assert.Equal(S(e4), await Q($"?actorIssuer={Uri.EscapeDataString("https://outro-emissor.test")}&actorSubject=a-1"));
        Assert.Equal(S(e5, e3), await Q($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject=a-2"));
        Assert.Equal(S(e3, e2), await Q($"?operation=UpdateUser&from={F0.AddDays(1):yyyy-MM-ddTHH:mm:ss}Z&through={F0.AddDays(6):yyyy-MM-ddTHH:mm:ss}Z"));
        Assert.Equal(S(e5), await Q($"?result=OutcomeUnknown&from={F0:yyyy-MM-ddTHH:mm:ss}Z&through={F0.AddDays(10):yyyy-MM-ddTHH:mm:ss}Z"));
        Assert.Equal(S(e3, e1), await Q($"?result=Succeeded&from={F0:yyyy-MM-ddTHH:mm:ss}Z&through={F0.AddDays(10):yyyy-MM-ddTHH:mm:ss}Z"));

        // limites do período são inclusivos e em UTC
        Assert.Equal(S(e3), await Q($"?from={F0.AddDays(3):yyyy-MM-ddTHH:mm:ss}Z&through={F0.AddDays(3):yyyy-MM-ddTHH:mm:ss}Z"));
        Assert.Equal(S(e3), await Q($"?from={F0.AddDays(3):yyyy-MM-ddTHH:mm:ss}%2B00:00&through={F0.AddDays(3):yyyy-MM-ddTHH:mm:ss}.000Z"));
        Assert.Empty(await Q($"?from={F0.AddDays(3).AddSeconds(1):yyyy-MM-ddTHH:mm:ss}Z&through={F0.AddDays(3).AddSeconds(2):yyyy-MM-ddTHH:mm:ss}Z"));
        // combinação sem interseção
        Assert.Empty(await Q($"?personId={p1}&result=OutcomeUnknown"));
        Assert.Equal(S(e1), await Q($"?personId={p1}&operation=CreateUser&result=Succeeded&actorIssuer={Uri.EscapeDataString(iss)}&actorSubject=a-1&from={F0:yyyy-MM-ddTHH:mm:ss}Z&through={F0.AddDays(1):yyyy-MM-ddTHH:mm:ss}Z"));
        // comparação exata: sem prefixo, sem caixa diferente, sem curinga
        Assert.Empty(await Q($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject=a-"));
        Assert.Empty(await Q($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject=A-1"));
        Assert.Empty(await Q($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject=a-%25"));
        Assert.Empty(await Q($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject=a-_"));
    }

    // ---------- parâmetros inválidos ----------

    [LabFact]
    public async Task Parametros_invalidos_repetidos_ou_desconhecidos_devolvem_400_sem_ecoar_valores()
    {
        var cases = new (string Query, string Parameter)[]
        {
            ("?page=0", "page"), ("?page=abc", "page"), ("?page=100001", "page"), ("?page=-1", "page"),
            ("?pageSize=0", "pageSize"), ("?pageSize=101", "pageSize"), ("?pageSize=x", "pageSize"),
            ("?personId=nao-guid", "personId"), ($"?personId={Guid.Empty}", "personId"), ("?personId=", "personId"),
            ("?actorSubject=so-o-subject", "actorSubject"), ("?actorIssuer=https://so-o-emissor", "actorIssuer"),
            ("?actorIssuer=https://a&actorSubject=" + new string('x', 257), "actorSubject"), ("?actorIssuer=https://a&actorSubject=com%20espaco", "actorSubject"), ("?actorIssuer=https://a&actorSubject=acentua%C3%A7%C3%A3o", "actorSubject"),
            ("?operation=createuser", "operation"), ("?operation=0", "operation"), ("?operation=DeleteUser", "operation"), ("?operation=", "operation"),
            ("?result=succeeded", "result"), ("?result=1", "result"), ("?result=Inventado", "result"),
            ("?from=2026-03-10", "from"), ("?from=2026-03-10T12:00:00", "from"), ("?from=2026-03-10T12:00:00%2B03:00", "from"), ("?from=lixo", "from"), ("?through=10/03/2026", "through"), ("?through=2026-03-10T12:00:00-03:00", "through"),
            ("?from=2019-12-31T23:59:59Z", "from"),
            ("?page=1&page=2", "page"), ("?operation=CreateUser&operation=UpdateUser", "operation"), ("?campoSecretoQualquer=1", "unknownParameter"), ("?sort=occurredAt", "unknownParameter"),
        };
        foreach (var (query, parameter) in cases)
        {
            var (status, j, body) = await Get(query);
            Assert.True(status == HttpStatusCode.BadRequest, $"{query} devolveu {(int)status}");
            Assert.Equal("urn:accessgateway:problem:invalid-query", j.GetProperty("type").GetString());
            Assert.Contains(parameter, j.GetProperty("parameters").EnumerateArray().Select(x => x.GetString()).ToArray());
            foreach (var echoed in new[] { "campoSecretoQualquer", "so-o-subject", "com espaco", "DeleteUser", "Inventado", "lixo" }) Assert.DoesNotContain(echoed, body);
            AssertSanitized(body);
        }

        // intervalo invertido e longo demais
        foreach (var q in new[] { "?from=2026-03-10T12:00:00Z&through=2026-03-09T12:00:00Z", "?from=2025-01-01T00:00:00Z&through=2026-03-01T00:00:00Z" })
        {
            var (status, j, _) = await Get(q);
            Assert.Equal(HttpStatusCode.BadRequest, status);
            Assert.Equal(["from", "through"], j.GetProperty("parameters").EnumerateArray().Select(x => x.GetString()!).ToArray());
        }

        Assert.Equal(HttpStatusCode.OK, (await Get("?from=2025-03-10T00:00:00Z&through=2026-03-10T00:00:00Z")).Status); // 365 dias: dentro do limite
    }

    // ---------- autenticação, autorização e somente leitura ----------

    [LabFact]
    public async Task Sem_token_token_invalido_ou_sem_gateway_admin_nao_ve_o_historico()
    {
        await Insert("https://auth.test", "visivel-so-ao-admin", "CreateUser", "Succeeded", T);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get(Path, null))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get(Path, "lixo"))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get(Path, f.OtherAppToken))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get(Path, Forge.Token(d => d.Expires = DateTime.UtcNow.AddHours(-1))))).Status);
        var (s403, b403, _) = await Http.SendAsync(f.Client, Http.Get(Path, f.OwnerToken));
        Assert.Equal(HttpStatusCode.Forbidden, s403);
        Assert.DoesNotContain("visivel-so-ao-admin", b403);
        Assert.DoesNotContain("items", b403);
        Assert.Equal(HttpStatusCode.Forbidden, (await Http.SendAsync(f.Client, Http.Get(Path, Forge.Token(groups: ["home-admin"])))).Status);
    }

    [LabFact]
    public async Task A_rota_e_somente_leitura_e_consultar_nao_gera_evento()
    {
        var before = await Count("SELECT count(*) FROM identity.admin_audit_events");
        await Get("");
        await Get("?result=Failed");
        foreach (var m in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch })
        {
            var (status, _, _) = await Http.SendAsync(f.Client, Http.Req(m, Path, f.AdminToken));
            Assert.True((int)status is 404 or 405, $"{m} devolveu {(int)status}");
        }

        Assert.Equal(before, await Count("SELECT count(*) FROM identity.admin_audit_events"));
    }

    // ---------- privilégios ----------

    [LabFact]
    public async Task Consulta_como_agw_api_ro_pela_visao_sem_acesso_a_tabela_e_matriz_de_privilegios()
    {
        await Insert("https://auth.test", "priv", "CreateUser", "Failed", T);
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
        Assert.Equal(HttpStatusCode.OK, (await Http.SendAsync(client, Http.Get(Path + "?actorSubject=priv&actorIssuer=https://auth.test", f.AdminToken))).Status);
        var readAfter = await Conns("agw-admin-api");
        Assert.NotEmpty(readAfter.Keys.Except(readBefore.Keys));
        Assert.All(readAfter.Where(x => !readBefore.ContainsKey(x.Key)), x => Assert.Equal("agw_api_ro", x.Value));
        Assert.Equal(writeBefore.Keys.Order(), (await Conns("agw-admin-api-write")).Keys.Order()); // nenhuma conexão de escrita

        NpgsqlDataSource For(string role, string pw) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = role, Password = pw }.ConnectionString);
        await using var ro = For("agw_api_ro", LabEnv.RolePassword);
        await using var api = For("agw_api", LabEnv.WritePassword);
        static async Task<string?> Err(NpgsqlDataSource ds, string sql)
        {
            await using var cmd = ds.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        const string view = "identity.admin_audit_events_for_read", table = "identity.admin_audit_events";
        Assert.Null(await Err(ro, $"SELECT * FROM {view}"));
        foreach (var sql in new[] { $"SELECT * FROM {table}", $"SELECT count(*) FROM {table}", $"SELECT event_id FROM {table}", $"UPDATE {view} SET result = 'Failed'", $"DELETE FROM {view}", $"TRUNCATE {table}", $"DROP VIEW {view}" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(ro, sql));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, $"SELECT * FROM {table}")); // agw_api: INSERT sem SELECT
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, $"SELECT * FROM {view}"));
        Assert.Null(await Err(api, $"INSERT INTO {table} (event_id, actor_issuer, actor_subject, operation, result, correlation_id, confirmed_change) VALUES (gen_random_uuid(), 'https://i', 's', 'CreateUser', 'Failed', 'c', false)"));

        // worker, monitor e um papel sem nenhum privilégio (via SET ROLE a partir do dono): sem acesso a tabela e visão
        await using var c2 = new NpgsqlConnection(f.Lab.AdminConnection);
        await c2.OpenAsync();
        await Admin("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_nobody') THEN CREATE ROLE agw_nobody NOLOGIN; END IF; END $$");
        foreach (var role in new[] { "agw_worker", "agw_monitor", "agw_nobody" })
        foreach (var obj in new[] { table, view })
        {
            await using var cmd = new NpgsqlCommand($"SET ROLE {role}; SELECT count(*) FROM {obj}", c2);
            var e = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync());
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, e.SqlState);
            await using var reset = new NpgsqlCommand("RESET ROLE", c2);
            await reset.ExecuteNonQueryAsync();
        }

        async Task<string[]> Grants(string tableName, string grantee)
        {
            await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
            await c.OpenAsync();
            await using var cmd = new NpgsqlCommand($"SELECT DISTINCT privilege_type FROM information_schema.role_table_grants WHERE table_schema = 'identity' AND table_name = '{tableName}' AND grantee = '{grantee}' ORDER BY 1", c);
            await using var r = await cmd.ExecuteReaderAsync();
            var l = new List<string>();
            while (await r.ReadAsync()) l.Add(r.GetString(0));
            return l.ToArray();
        }

        Assert.Equal(["SELECT"], await Grants("admin_audit_events_for_read", "agw_api_ro"));
        Assert.Empty(await Grants("admin_audit_events", "agw_api_ro"));
        Assert.Equal(["INSERT"], await Grants("admin_audit_events", "agw_api"));
        Assert.Empty(await Grants("admin_audit_events_for_read", "agw_api"));
        foreach (var role in new[] { "agw_worker", "agw_monitor", "PUBLIC" })
        foreach (var t in new[] { "admin_audit_events", "admin_audit_events_for_read" })
            Assert.Empty(await Grants(t, role));

        // a visão pertence ao dono da tabela (executa com os privilégios dele) e não é security_invoker
        Assert.Equal(1, await Count("SELECT count(*) FROM pg_class v JOIN pg_class t ON t.oid = 'identity.admin_audit_events'::regclass WHERE v.oid = 'identity.admin_audit_events_for_read'::regclass AND v.relowner = t.relowner AND v.relowner NOT IN (SELECT oid FROM pg_roles WHERE rolname LIKE 'agw\\_%') AND (v.reloptions IS NULL OR NOT 'security_invoker=true' = ANY (v.reloptions))"));
    }

    // ---------- falhas, consistência e logs ----------

    [LabFact]
    public async Task Banco_indisponivel_devolve_503_e_nunca_historico_vazio()
    {
        await using var down = f.Lab.Factory(f.Lab.Config(host: "banco-inexistente.invalid"));
        using var client = down.CreateClient();
        var (status, body, res) = await Http.SendAsync(client, Http.Get(Path + "?result=Failed", f.AdminToken));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
        Assert.DoesNotContain("items", body);
        Assert.DoesNotContain("totalCount", body);
        AssertSanitized(body);
        Assert.DoesNotContain("banco-inexistente", body);
    }

    [LabFact]
    public async Task Contagem_e_itens_sao_consistentes_sob_escrita_concorrente()
    {
        const string iss = "https://concorrente.test", sub = "cc";
        using var stop = new CancellationTokenSource();
        var writer = Task.Run(async () =>
        {
            try
            {
                for (var i = 0; i < 60; i++) await Insert(iss, sub, "UpdateUser", "NoChanges", DateTimeOffset.UtcNow);
            }
            finally
            {
                stop.Cancel();
            }
        });

        var bad = new List<string>();
        var reads = 0;
        var lastTotal = -1L;
        while (!stop.IsCancellationRequested)
        {
            foreach (var page in new[] { 1, 2 })
            {
                var (s, j, _) = await Get($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject={sub}&page={page}&pageSize=5");
                Assert.Equal(HttpStatusCode.OK, s);
                reads++;
                var total = j.GetProperty("totalCount").GetInt64();
                var expected = (int)Math.Clamp(total - ((page - 1) * 5), 0, 5);
                if (Ids(j).Length != expected) bad.Add($"page {page}: {Ids(j).Length} itens para total {total}"); // total e itens do MESMO snapshot
                if (page == 1 && total < lastTotal) bad.Add("total regrediu");
                if (page == 1) lastTotal = total;
            }
        }

        await writer;
        Assert.True(reads > 4);
        Assert.Empty(bad);
        Assert.Equal(60, (await Get($"?actorIssuer={Uri.EscapeDataString(iss)}&actorSubject={sub}")).Json.GetProperty("totalCount").GetInt64());
    }

    [LabFact]
    public async Task Logs_nao_levam_valores_dos_filtros_nem_dados_dos_eventos()
    {
        var person = Guid.NewGuid();
        await Insert("https://logs.test", "ator-sensivel-xyz", "CreateUser", "Succeeded", T, person, "corr-sensivel-xyz");
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        await Http.SendAsync(client, Http.Get(Path + $"?personId={person}&actorIssuer={Uri.EscapeDataString("https://logs.test")}&actorSubject=ator-sensivel-xyz&operation=CreateUser", f.AdminToken));
        await Http.SendAsync(client, Http.Get(Path + "?actorSubject=ator-sensivel-xyz", f.AdminToken)); // 400
        await Http.SendAsync(client, Http.Get(Path + $"?personId={person}", f.OwnerToken)); // 403
        string text;
        lock (factory.Logs.Lines) text = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("admin-audit-query", text);
        foreach (var secret in new[] { person.ToString(), "ator-sensivel-xyz", "logs.test", "corr-sensivel-xyz", f.AdminToken, f.OwnerToken, LabEnv.RolePassword, LabEnv.WritePassword }) Assert.DoesNotContain(secret, text);
    }
}
