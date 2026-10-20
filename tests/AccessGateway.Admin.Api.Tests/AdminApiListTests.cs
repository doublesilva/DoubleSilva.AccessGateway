using System.Net;
using System.Text.Json;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.6.6 — GET /api/admin/users (listagem paginada e pesquisa). Banco novo por classe (2 identidades semeadas + as criadas aqui).</summary>
[Collection("api-lab")]
public class AdminApiListTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private bool _seeded;
    private readonly List<(Guid Id, string Username, string Cpf)> _users = [];

    /// <summary>10 usuários "lista.NN" com nomes/e-mails previsíveis, criados pela API (uma vez por classe).</summary>
    private async Task EnsureSeeded()
    {
        await Gate.WaitAsync();
        try
        {
            if (_seeded || SharedState.Seeded.Contains(f.Lab.DatabaseName)) { _seeded = true; return; }
            for (var i = 0; i < 10; i++)
            {
                var cpf = AdminApiCreateTests.Cpf();
                var username = $"lista.{i:00}";
                var name = i % 2 == 0 ? "Zélia Pereira Lista" : "Aurora Pereira Lista";
                var (status, _, _) = await Http.SendAsync(f.Client, AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: username, email: $"{username}@listagem.test", cpf: cpf, name: name), f.AdminToken));
                Assert.Equal(HttpStatusCode.Created, status);
            }

            SharedState.Seeded.Add(f.Lab.DatabaseName);
            SharedState.Cpf = AdminApiCreateTests.Cpf();
            _seeded = true;
        }
        finally
        {
            Gate.Release();
        }
    }

    private static class SharedState
    {
        public static readonly HashSet<string> Seeded = [];

        public static string Cpf = "";
    }

    private async Task<(HttpStatusCode Status, JsonElement Json, string Body)> List(string query, string? token = null)
    {
        await EnsureSeeded();
        var (s, b, _) = await Http.SendAsync(f.Client, Http.Get("/api/admin/users" + query, token ?? f.AdminToken));
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b);
    }

    private static string[] Names(JsonElement j) => j.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("username").GetString()!).ToArray();

    private static void AssertSanitized(string body)
    {
        foreach (var forbidden in new[] { "Exception", "   at ", "Npgsql", "SELECT ", "identity.", "StackTrace", "password", "Host=" })
            Assert.DoesNotContain(forbidden, body, StringComparison.OrdinalIgnoreCase);
    }

    // ---------- contrato ----------

    [LabFact]
    public async Task Contrato_defaults_e_itens_com_os_mesmos_sete_campos_sem_nada_criptografico()
    {
        var (status, j, body) = await List("");
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(["items", "page", "pageSize", "totalCount", "totalPages"], j.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal(1, j.GetProperty("page").GetInt32());
        Assert.Equal(20, j.GetProperty("pageSize").GetInt32());
        Assert.Equal(12, j.GetProperty("totalCount").GetInt64()); // 2 semeadas pelo laboratório + 10
        Assert.Equal(1, j.GetProperty("totalPages").GetInt32());
        var names = Names(j);
        Assert.Equal(names.Order(StringComparer.OrdinalIgnoreCase), names); // padrão: username asc
        foreach (var item in j.GetProperty("items").EnumerateArray())
            Assert.Equal(["email", "fullName", "identityVersion", "personId", "phone", "status", "username"], item.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        foreach (var w in new[] { "cpf", "hmac", "cipher", "key", ApiLab.SeededCpf }) Assert.DoesNotContain(w, body, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("application/json", (await Http.SendAsync(f.Client, Http.Get("/api/admin/users", f.AdminToken))).Response.Content.Headers.ContentType?.MediaType);
    }

    [LabFact]
    public async Task Paginacao_total_paginas_pagina_alem_do_fim_e_limite_maximo()
    {
        var all = new List<string>();
        for (var p = 1; p <= 4; p++)
        {
            var (s, j, _) = await List($"?page={p}&pageSize=5");
            Assert.Equal(HttpStatusCode.OK, s);
            Assert.Equal(12, j.GetProperty("totalCount").GetInt64());
            Assert.Equal(3, j.GetProperty("totalPages").GetInt32());
            Assert.Equal(p, j.GetProperty("page").GetInt32());
            all.AddRange(Names(j));
        }

        Assert.Equal(12, all.Count);
        Assert.Equal(12, all.Distinct().Count()); // sem repetição entre páginas
        var (_, last, _) = await List("?page=3&pageSize=5");
        Assert.Equal(2, Names(last).Length);
        var (sb, beyond, _) = await List("?page=4&pageSize=5");
        Assert.Equal(HttpStatusCode.OK, sb);
        Assert.Empty(Names(beyond));
        Assert.Equal(12, beyond.GetProperty("totalCount").GetInt64());

        var (s100, j100, _) = await List("?pageSize=100");
        Assert.Equal(HttpStatusCode.OK, s100);
        Assert.Equal(100, j100.GetProperty("pageSize").GetInt32());
        Assert.Equal(HttpStatusCode.BadRequest, (await List("?pageSize=101")).Status);
    }

    [LabFact]
    public async Task Lista_vazia_pelo_filtro_devolve_200_com_zero()
    {
        var (s, j, _) = await List("?status=Disabled&search=nao-existe-ninguem-assim");
        Assert.Equal(HttpStatusCode.OK, s);
        Assert.Equal(0, j.GetProperty("totalCount").GetInt64());
        Assert.Equal(0, j.GetProperty("totalPages").GetInt32());
        Assert.Empty(Names(j));
        var (_, none, _) = await List("?search=nao-existe-ninguem-assim");
        Assert.Equal(0, none.GetProperty("totalCount").GetInt64());
    }

    // ---------- pesquisa ----------

    [LabFact]
    public async Task Pesquisa_por_username_nome_e_email_sem_diferenciar_caixa()
    {
        Assert.Equal(["lista.07"], Names((await List("?search=lista.07")).Json));
        Assert.Equal(["lista.07"], Names((await List("?search=LISTA.07")).Json));
        Assert.Equal(["lista.07"], Names((await List("?search=lista.07%40listagem.test")).Json)); // e-mail
        Assert.Equal(10, (await List("?search=pereira%20lista")).Json.GetProperty("totalCount").GetInt64()); // nome
        Assert.Equal(5, (await List("?search=AURORA")).Json.GetProperty("totalCount").GetInt64());
        Assert.Equal(5, (await List("?search=zélia")).Json.GetProperty("totalCount").GetInt64());
        Assert.Equal(1, (await List("?search=maria.souza")).Json.GetProperty("totalCount").GetInt64());
        var (s, j, _) = await List("?search=aurora&page=2&pageSize=2");
        Assert.Equal(HttpStatusCode.OK, s);
        Assert.Equal(5, j.GetProperty("totalCount").GetInt64()); // total dos filtrados
        Assert.Equal(3, j.GetProperty("totalPages").GetInt32());
        Assert.Equal(2, Names(j).Length);
    }

    [LabFact]
    public async Task Curingas_SQL_e_caracteres_especiais_sao_literais()
    {
        foreach (var q in new[] { "%25", "_", "lista_", "lista%25", "%25%25%25", "a_a", "%5C", "'%20OR%201%3D1%20--", "%22", ";%20DROP%20TABLE%20identity.identities", "lista.0%25" })
        {
            var (s, j, body) = await List("?search=" + q);
            Assert.Equal(HttpStatusCode.OK, s);
            Assert.Equal(0, j.GetProperty("totalCount").GetInt64()); // nenhum curinga: nada casa (inclusive "lista_" não casa "lista.")
            AssertSanitized(body);
        }

        Assert.Equal(12, (await List("")).Json.GetProperty("totalCount").GetInt64()); // a tabela segue intacta
    }

    [LabFact]
    public async Task Pesquisa_por_CPF_ou_dado_criptografico_nao_encontra_nada()
    {
        await EnsureSeeded();
        Assert.Equal(0, (await List("?search=" + ApiLab.SeededCpf)).Json.GetProperty("totalCount").GetInt64());
        Assert.Equal(0, (await List("?search=k1")).Json.GetProperty("totalCount").GetInt64()); // id de chave
        Assert.Equal(0, (await List("?search=gateway-api")).Json.GetProperty("totalCount").GetInt64()); // contas técnicas do LLDAP não estão nesta visão
        Assert.Equal(0, (await List("?search=service-accounts")).Json.GetProperty("totalCount").GetInt64());
    }

    // ---------- filtros e ordenação ----------

    [LabFact]
    public async Task Filtro_por_cada_status_e_total()
    {
        await EnsureSeeded();
        // ativa 3 e desativa 2 das criadas (pela API de status; versão atual = 1)
        var ids = new List<Guid>();
        var (_, all, _) = await List("?search=lista.&pageSize=100");
        foreach (var item in all.GetProperty("items").EnumerateArray()) ids.Add(item.GetProperty("personId").GetGuid());
        async Task Act(Guid id, string action)
        {
            var r = new HttpRequestMessage(HttpMethod.Post, $"/api/admin/users/{id}/{action}") { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent("{\"expectedVersion\":1}", System.Text.Encoding.UTF8, "application/json") };
            Assert.Equal(HttpStatusCode.OK, (await Http.SendAsync(f.Client, r)).Status);
        }

        if (all.GetProperty("items").EnumerateArray().All(i => i.GetProperty("status").GetString() == "Pending"))
        {
            foreach (var id in ids.Take(3)) await Act(id, "activate");
            foreach (var id in ids.Skip(3).Take(2)) await Act(id, "disable");
        }

        var active = await List("?status=Active&pageSize=100");
        var disabled = await List("?status=Disabled&pageSize=100");
        var pending = await List("?status=Pending&pageSize=100");
        Assert.Equal((3L, 2L, 7L), (active.Json.GetProperty("totalCount").GetInt64(), disabled.Json.GetProperty("totalCount").GetInt64(), pending.Json.GetProperty("totalCount").GetInt64()));
        Assert.All(active.Json.GetProperty("items").EnumerateArray(), i => Assert.Equal("Active", i.GetProperty("status").GetString()));
        Assert.All(disabled.Json.GetProperty("items").EnumerateArray(), i => Assert.Equal("Disabled", i.GetProperty("status").GetString()));
        Assert.All(pending.Json.GetProperty("items").EnumerateArray(), i => Assert.Equal("Pending", i.GetProperty("status").GetString()));
        Assert.Equal(12, (await List("")).Json.GetProperty("totalCount").GetInt64()); // sem filtro: todos
        Assert.Equal(1, (await List("?status=Active&search=" + Uri.EscapeDataString("lista.") + "&pageSize=1")).Json.GetProperty("items").GetArrayLength()); // status + pesquisa + página
    }

    [LabFact]
    public async Task Ordenacao_asc_e_desc_por_cada_campo_com_desempate_deterministico()
    {
        foreach (var (sort, key) in new[] { ("username", "username"), ("fullName", "fullName"), ("email", "email") })
        {
            var asc = (await List($"?sortBy={sort}&sortDirection=asc&pageSize=100")).Json.GetProperty("items").EnumerateArray().Select(i => i.GetProperty(key).GetString()!).ToArray();
            var desc = (await List($"?sortBy={sort}&sortDirection=desc&pageSize=100")).Json.GetProperty("items").EnumerateArray().Select(i => i.GetProperty(key).GetString()!).ToArray();
            Assert.Equal(asc.OrderBy(x => x, StringComparer.OrdinalIgnoreCase), asc);
            Assert.Equal(asc.OrderByDescending(x => x, StringComparer.OrdinalIgnoreCase), desc);
        }

        // nome repetido (5 "Aurora…" e 5 "Zélia…"): a ordem entre iguais é por id e não muda entre chamadas nem entre páginas
        var one = (await List("?sortBy=fullName&pageSize=100")).Json.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("personId").GetGuid()).ToArray();
        var two = (await List("?sortBy=fullName&pageSize=100")).Json.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("personId").GetGuid()).ToArray();
        Assert.Equal(one, two);
        var paged = new List<Guid>();
        for (var p = 1; p <= 4; p++) paged.AddRange((await List($"?sortBy=fullName&page={p}&pageSize=3")).Json.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("personId").GetGuid()));
        Assert.Equal(one, paged);
        var aurora = (await List("?sortBy=fullName&search=aurora&pageSize=100")).Json.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("personId").GetGuid()).ToArray();
        Assert.Equal(aurora.Order(), aurora);
        Assert.Equal(aurora, (await List("?sortBy=fullName&sortDirection=desc&search=aurora&pageSize=100")).Json.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("personId").GetGuid())); // desempate sempre crescente
    }

    // ---------- parâmetros inválidos ----------

    [LabFact]
    public async Task Parametros_invalidos_devolvem_400_com_os_nomes_sem_ecoar_valores()
    {
        var cases = new (string Query, string Parameter)[]
        {
            ("?page=0", "page"), ("?page=-1", "page"), ("?page=abc", "page"), ("?page=100001", "page"), ("?page=1.5", "page"),
            ("?pageSize=0", "pageSize"), ("?pageSize=101", "pageSize"), ("?pageSize=x", "pageSize"), ("?pageSize=99999999999", "pageSize"),
            ("?sortBy=cpf", "sortBy"), ("?sortBy=password_hash;DROP", "sortBy"), ("?sortBy=createdAt", "sortBy"),
            ("?sortDirection=up", "sortDirection"), ("?sortDirection=asc;--", "sortDirection"),
            ("?status=active", "status"), ("?status=1", "status"), ("?status=ZZZsecreto", "status"), ("?status=", "status"),
            ("?search=" + new string('x', 101), "search"), ("?search=a%00b", "search"), ("?search=a%0Ab", "search"),
            ("?page=1&page=2", "page"), ("?search=a&search=b", "search"),
        };
        foreach (var (query, parameter) in cases)
        {
            var (status, j, body) = await List(query);
            Assert.True(status == HttpStatusCode.BadRequest, $"{query} devolveu {(int)status}");
            Assert.Equal("urn:accessgateway:problem:invalid-query", j.GetProperty("type").GetString());
            Assert.Contains(parameter, j.GetProperty("parameters").EnumerateArray().Select(x => x.GetString()).ToArray());
            foreach (var echoed in new[] { "ZZZsecreto", "DROP", "password_hash" }) Assert.DoesNotContain(echoed, body);
            AssertSanitized(body);
        }

        var (_, multi, _) = await List("?page=0&pageSize=0&sortBy=zz");
        Assert.Equal(["page", "pageSize", "sortBy"], multi.GetProperty("parameters").EnumerateArray().Select(x => x.GetString()!).ToArray());
    }

    // ---------- autenticação e autorização ----------

    [LabFact]
    public async Task Sem_token_token_invalido_ou_sem_gateway_admin_nao_lista()
    {
        await EnsureSeeded();
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get("/api/admin/users", null))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get("/api/admin/users", "lixo"))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get("/api/admin/users", f.OtherAppToken))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get("/api/admin/users", Forge.Token(d => d.Expires = DateTime.UtcNow.AddHours(-1)) ))).Status);
        var (s403, b403, _) = await Http.SendAsync(f.Client, Http.Get("/api/admin/users?search=maria", f.OwnerToken));
        Assert.Equal(HttpStatusCode.Forbidden, s403);
        AssertSanitized(b403);
        Assert.DoesNotContain("maria", b403, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(HttpStatusCode.Forbidden, (await Http.SendAsync(f.Client, Http.Get("/api/admin/users", Forge.Token(groups: ["home-admin"])))).Status);
    }

    // ---------- papel, falhas e logs ----------

    [LabFact]
    public async Task A_listagem_usa_somente_conexoes_agw_api_ro_e_nunca_abre_conexao_de_escrita()
    {
        await EnsureSeeded();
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
        Assert.Equal(HttpStatusCode.OK, (await Http.SendAsync(client, Http.Get("/api/admin/users?search=pereira&sortBy=email&pageSize=3", f.AdminToken))).Status);
        var readAfter = await Conns("agw-admin-api");
        Assert.NotEmpty(readAfter.Keys.Except(readBefore.Keys));
        Assert.All(readAfter.Where(x => !readBefore.ContainsKey(x.Key)), x => Assert.Equal("agw_api_ro", x.Value));
        Assert.Equal(writeBefore.Keys.Order(), (await Conns("agw-admin-api-write")).Keys.Order());

        // o mesmo papel, direto no banco, não alcança a tabela completa nem o CPF
        await using var ro = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = "agw_api_ro", Password = LabEnv.RolePassword }.ConnectionString);
        foreach (var sql in new[] { "SELECT cpf_hmac FROM identity.identities", "SELECT count(*) FROM identity.identities" })
        {
            await using var cmd = ro.CreateCommand(sql);
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync())).SqlState);
        }
    }

    [LabFact]
    public async Task Banco_indisponivel_devolve_503_generico_e_nao_uma_lista_vazia()
    {
        await EnsureSeeded();
        await using var down = f.Lab.Factory(f.Lab.Config(host: "banco-inexistente.invalid"));
        using var client = down.CreateClient();
        var (status, body, res) = await Http.SendAsync(client, Http.Get("/api/admin/users?search=maria", f.AdminToken));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
        Assert.Contains("problem:unavailable", body);
        Assert.DoesNotContain("items", body);
        AssertSanitized(body);
        Assert.DoesNotContain("banco-inexistente", body);
    }

    [LabFact]
    public async Task Logs_da_listagem_nao_levam_termo_pesquisado_dados_pessoais_nem_tokens()
    {
        await EnsureSeeded();
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        await Http.SendAsync(client, Http.Get("/api/admin/users?search=aurora%20pereira&status=Pending&sortBy=fullName", f.AdminToken));
        await Http.SendAsync(client, Http.Get("/api/admin/users?search=maria.souza", f.AdminToken));
        await Http.SendAsync(client, Http.Get("/api/admin/users?search=segredo-na-busca&page=0", f.AdminToken)); // 400
        await Http.SendAsync(client, Http.Get("/api/admin/users?search=maria.souza", f.OwnerToken)); // 403
        string text;
        lock (factory.Logs.Lines) text = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("admin-list", text);
        foreach (var secret in new[] { "aurora", "Aurora", "maria", "Maria", "segredo-na-busca", "lista.0", ApiLab.SeededCpf, f.AdminToken, f.OwnerToken, LabEnv.RolePassword, LabEnv.WritePassword })
            Assert.DoesNotContain(secret, text);
    }

    [LabFact]
    public async Task Nao_ha_escrita_pela_rota_de_colecao_alem_do_cadastro_ja_existente()
    {
        await EnsureSeeded();
        foreach (var m in new[] { HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch })
        {
            var (status, _, _) = await Http.SendAsync(f.Client, Http.Req(m, "/api/admin/users", f.AdminToken));
            Assert.True((int)status is 404 or 405, $"{m} devolveu {(int)status}");
        }
    }
}
