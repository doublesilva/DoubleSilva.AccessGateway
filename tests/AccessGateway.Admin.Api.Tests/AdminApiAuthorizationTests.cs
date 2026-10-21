using System.Net;
using System.Text;
using System.Text.Json;
using AccessGateway.Identity;
using AccessGateway.Identity.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>
/// Exemplo FUNCIONAL de backend consumidor (T09.9.2). O consumidor recebe o access token do PRÓPRIO usuário (audience de autorização), pergunta ao Access Gateway e só libera
/// com 200 + allowed=true + nível suficiente. Qualquer outra coisa — 401, 403, 429, 503, corpo estranho, exceção, prazo — é NEGADO. Nunca confia em decisão vinda do frontend.
/// </summary>
internal sealed class ConsumerBackendExample(HttpClient authorizationApi, string applicationKey)
{
    public async Task<bool> IsAllowedAsync(string? usersAccessToken, string minimumLevel = "User", CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(usersAccessToken)) return false;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/authorization/me/applications/{Uri.EscapeDataString(applicationKey)}?minimumLevel={minimumLevel}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", usersAccessToken);
            using var response = await authorizationApi.SendAsync(request, ct);
            if (response.StatusCode != HttpStatusCode.OK) return false; // 401/403/429/503…: negado
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;
            return root.ValueKind == JsonValueKind.Object
                && root.TryGetProperty("applicationKey", out var key) && key.GetString() == applicationKey // a resposta é sobre a aplicação perguntada
                && root.TryGetProperty("allowed", out var allowed) && allowed.ValueKind == JsonValueKind.True
                && root.TryGetProperty("accessLevel", out var level) && level.GetString() is "User" or "Admin";
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return false; // falha de rede, JSON inválido…: negado
        }
    }
}

/// <summary>T09.9.2 — GET /api/authorization/me/applications/{applicationKey} e os vínculos OIDC ↔ PersonId. Banco novo por classe.</summary>
[Collection("api-lab")]
public class AdminApiAuthorizationTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private static int _seq = 8000;

    private static string Sub() => $"sub-{Guid.NewGuid():N}";

    private static async Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Send(HttpClient c, HttpRequestMessage r)
    {
        var (s, b, res) = await Http.SendAsync(c, r);
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b, res);
    }

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> AdminCall(HttpMethod m, string path, object? body = null, HttpClient? client = null)
    {
        var r = Http.Req(m, path, f.AdminToken);
        if (body is not null) r.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        return Send(client ?? f.Client, r);
    }

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Ask(string? token, string key, string query = "", HttpClient? client = null)
        => Send(client ?? f.Client, Http.Get($"/api/authorization/me/applications/{key}{query}", token));

    private static string Authz(string sub, string client = LabEnv.ConsumerClient, string aud = LabEnv.AuthzAudience, string typ = "at+jwt", Action<Microsoft.IdentityModel.Tokens.SecurityTokenDescriptor>? more = null)
        => Forge.Token(d =>
        {
            d.Audience = aud;
            d.Claims["sub"] = sub;
            if (client.Length > 0) d.Claims["client_id"] = client; else d.Claims.Remove("client_id");
            more?.Invoke(d);
        }, typ: typ);

    private async Task<string> Text(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToString(await cmd.ExecuteScalarAsync())!;
    }

    private async Task<long> Count(string sql) => long.Parse(await Text(sql));

    private async Task Admin(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await cmd.ExecuteNonQueryAsync();
    }

    private async Task<string[]> Strings(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await using var r = await cmd.ExecuteReaderAsync();
        var l = new List<string>();
        while (await r.ReadAsync()) l.Add(r.GetString(0));
        return l.ToArray();
    }

    private async Task<Guid> NewPerson(string status = "Active")
    {
        var username = $"authz{Interlocked.Increment(ref _seq)}";
        var r = await Send(f.Client, AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: username, email: $"{username}@example.test", cpf: AdminApiCreateTests.Cpf(), name: "Pessoa Autorizacao Silva"), f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, r.Status);
        var id = r.Json.GetProperty("personId").GetGuid();
        if (status != "Pending") await Admin($"UPDATE identity.identities SET status = '{status}' WHERE id = '{id}'");
        return id;
    }

    private async Task<(Guid Id, string Key, long Version)> NewApp(bool enabled = true)
    {
        var key = $"cons{Interlocked.Increment(ref _seq)}";
        var r = await AdminCall(HttpMethod.Post, "/api/admin/applications", new { key, name = "App " + key, isEnabled = enabled });
        Assert.Equal(HttpStatusCode.Created, r.Status);
        var a = r.Json.GetProperty("application");
        return (a.GetProperty("applicationId").GetGuid(), key, a.GetProperty("version").GetInt64());
    }

    /// <summary>Pessoa + identidade OIDC vinculada (explicitamente) + token do consumidor para ela.</summary>
    private async Task<(Guid Person, string Sub, string Token)> Linked(string status = "Active")
    {
        var person = await NewPerson(status);
        var sub = Sub();
        var link = await AdminCall(HttpMethod.Put, $"/api/admin/users/{person}/oidc-link", new { issuer = LabEnv.Issuer, subject = sub });
        Assert.Equal(HttpStatusCode.Created, link.Status);
        return (person, sub, Authz(sub));
    }

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Grant(Guid person, Guid app, string level, long version = 0)
        => AdminCall(HttpMethod.Put, $"/api/admin/users/{person}/applications/{app}", new { accessLevel = level, expectedVersion = version });

    private static (bool Allowed, string? Level) Decision(JsonElement j) => (j.GetProperty("allowed").GetBoolean(), j.GetProperty("accessLevel").GetString());

    // ---------- decisões ----------

    [LabFact]
    public async Task Identidade_Active_com_User_ou_Admin_e_permitida_com_o_nivel_e_sem_cache()
    {
        var (person, _, token) = await Linked();
        var app = await NewApp();
        var other = await NewApp();
        await Grant(person, app.Id, "User");
        await Grant(person, other.Id, "Admin");
        var u = await Ask(token, app.Key);
        Assert.Equal(HttpStatusCode.OK, u.Status);
        Assert.Equal(["accessLevel", "allowed", "applicationKey"], u.Json.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray()); // exatamente o contrato
        Assert.Equal((true, "User", app.Key), (u.Json.GetProperty("allowed").GetBoolean(), u.Json.GetProperty("accessLevel").GetString(), u.Json.GetProperty("applicationKey").GetString()!));
        Assert.Contains("no-store", u.Res.Headers.CacheControl!.ToString());
        Assert.Equal("Authorization", u.Res.Headers.Vary.Single());
        Assert.Equal((true, "Admin"), Decision((await Ask(token, other.Key)).Json));
        // Admin satisfaz User da MESMA aplicação; User não satisfaz Admin; e o nível não vaza para outra aplicação
        Assert.Equal((true, "Admin"), Decision((await Ask(token, other.Key, "?minimumLevel=User")).Json));
        Assert.Equal((true, "Admin"), Decision((await Ask(token, other.Key, "?minimumLevel=Admin")).Json));
        Assert.Equal((true, "User"), Decision((await Ask(token, app.Key, "?minimumLevel=User")).Json));
        Assert.Equal((false, null), Decision((await Ask(token, app.Key, "?minimumLevel=Admin")).Json));
    }

    [LabFact]
    public async Task Sem_vinculo_Pending_Disabled_aplicacao_desabilitada_ou_inexistente_e_revogacao_negam()
    {
        var active = await Linked();
        var app = await NewApp();
        var noBinding = await Ask(active.Token, app.Key);
        Assert.Equal((HttpStatusCode.OK, false, (string?)null), (noBinding.Status, noBinding.Json.GetProperty("allowed").GetBoolean(), noBinding.Json.GetProperty("accessLevel").GetString()));
        Assert.Equal((false, null), Decision((await Ask(active.Token, "naoexiste")).Json)); // aplicação inexistente: 200 + false
        await Grant(active.Person, app.Id, "User");
        Assert.True((await Ask(active.Token, app.Key)).Json.GetProperty("allowed").GetBoolean());
        foreach (var status in new[] { "Pending", "Disabled" })
        {
            await Admin($"UPDATE identity.identities SET status = '{status}' WHERE id = '{active.Person}'");
            Assert.Equal((false, null), Decision((await Ask(active.Token, app.Key)).Json)); // vínculo guardado, mas a identidade não está Active
        }

        await Admin($"UPDATE identity.identities SET status = 'Active' WHERE id = '{active.Person}'");
        Assert.True((await Ask(active.Token, app.Key)).Json.GetProperty("allowed").GetBoolean());
        // aplicação desabilitada nega; reabilitada volta
        Assert.Equal(HttpStatusCode.OK, (await AdminCall(HttpMethod.Put, $"/api/admin/applications/{app.Id}", new { isEnabled = false, expectedVersion = app.Version })).Status);
        Assert.False((await Ask(active.Token, app.Key)).Json.GetProperty("allowed").GetBoolean());
        Assert.Equal(HttpStatusCode.OK, (await AdminCall(HttpMethod.Put, $"/api/admin/applications/{app.Id}", new { isEnabled = true, expectedVersion = app.Version + 1 })).Status);
        Assert.True((await Ask(active.Token, app.Key)).Json.GetProperty("allowed").GetBoolean());
        // revogação refletida na PRÓXIMA consulta, com o mesmo token
        Assert.Equal(HttpStatusCode.OK, (await AdminCall(HttpMethod.Delete, $"/api/admin/users/{active.Person}/applications/{app.Id}?expectedVersion=1")).Status);
        Assert.Equal((false, null), Decision((await Ask(active.Token, app.Key)).Json));
        // remover o vínculo OIDC também retira tudo
        await Grant(active.Person, app.Id, "Admin");
        Assert.True((await Ask(active.Token, app.Key)).Json.GetProperty("allowed").GetBoolean());
        Assert.Equal(HttpStatusCode.OK, (await AdminCall(HttpMethod.Delete, $"/api/admin/users/{active.Person}/oidc-link?issuer={Uri.EscapeDataString(LabEnv.Issuer)}")).Status);
        Assert.False((await Ask(active.Token, app.Key)).Json.GetProperty("allowed").GetBoolean());
    }

    [LabFact]
    public async Task Identidade_OIDC_desconhecida_ou_de_outro_emissor_nao_tem_acesso_e_nada_nasce_de_email_ou_username()
    {
        var app = await NewApp();
        var (person, sub, _) = await Linked();
        await Grant(person, app.Id, "Admin");
        Assert.False((await Ask(Authz(Sub()), app.Key)).Json.GetProperty("allowed").GetBoolean()); // subject nunca visto
        // as credenciais reais do Authelia (gateway-admin) não estão vinculadas a ninguém: sem vínculo explícito não há acesso, mesmo existindo identidade com e-mail parecido
        var real = await Authelia.AccessTokenAsync("gateway-admin", LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"), LabEnv.ConsumerClient);
        var realRes = await Ask(real, app.Key);
        Assert.Equal((HttpStatusCode.OK, false), (realRes.Status, realRes.Json.GetProperty("allowed").GetBoolean()));
        // o mesmo subject vinculado a OUTRO emissor não vale para o emissor do token
        Assert.Equal(HttpStatusCode.OK, (await AdminCall(HttpMethod.Delete, $"/api/admin/users/{person}/oidc-link?issuer={Uri.EscapeDataString(LabEnv.Issuer)}")).Status);
        Assert.Equal(HttpStatusCode.Created, (await AdminCall(HttpMethod.Put, $"/api/admin/users/{person}/oidc-link", new { issuer = "https://outro-emissor.example.test", subject = sub })).Status);
        Assert.False((await Ask(Authz(sub), app.Key)).Json.GetProperty("allowed").GetBoolean());
        Assert.Equal(0, await Count("SELECT count(*) FROM identity.oidc_identity_links WHERE issuer = '" + LabEnv.Issuer + "' AND subject = '" + sub + "'"));
    }

    [LabFact]
    public async Task Fluxo_real_com_token_do_Authelia_para_o_cliente_consumidor()
    {
        var real = await Authelia.AccessTokenAsync("gateway-admin", LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"), LabEnv.ConsumerClient);
        var jwt = new JsonWebTokenHandler().ReadJsonWebToken(real);
        Assert.Contains(LabEnv.AuthzAudience, jwt.Audiences);
        var person = await NewPerson();
        var app = await NewApp();
        Assert.Equal(HttpStatusCode.Created, (await AdminCall(HttpMethod.Put, $"/api/admin/users/{person}/oidc-link", new { issuer = jwt.Issuer, subject = jwt.Subject })).Status);
        await Grant(person, app.Id, "User");
        var res = await Ask(real, app.Key);
        Assert.Equal((HttpStatusCode.OK, true, "User"), (res.Status, res.Json.GetProperty("allowed").GetBoolean(), res.Json.GetProperty("accessLevel").GetString()));
        // exemplo de backend consumidor
        var consumer = new ConsumerBackendExample(f.Client, app.Key);
        Assert.True(await consumer.IsAllowedAsync(real));
        Assert.False(await consumer.IsAllowedAsync(real, "Admin")); // exige Admin: User não basta
        Assert.False(await consumer.IsAllowedAsync(null));
        Assert.False(await consumer.IsAllowedAsync(f.AdminToken)); // token administrativo (audience errada) não serve
        await AdminCall(HttpMethod.Delete, $"/api/admin/users/{person}/applications/{app.Id}?expectedVersion=1");
        Assert.False(await consumer.IsAllowedAsync(real));
        // limpa o vínculo para não interferir nos demais testes da classe
        await AdminCall(HttpMethod.Delete, $"/api/admin/users/{person}/oidc-link?issuer={Uri.EscapeDataString(jwt.Issuer)}");
    }

    // ---------- autenticação e clientes ----------

    [LabFact]
    public async Task Tokens_invalidos_audiencia_errada_id_token_e_cliente_nao_permitido()
    {
        var (person, sub, token) = await Linked();
        var app = await NewApp();
        await Grant(person, app.Id, "Admin");
        Assert.Equal(HttpStatusCode.OK, (await Ask(token, app.Key)).Status);
        var wrong = new Dictionary<string, string?>
        {
            ["sem token"] = null,
            ["lixo"] = "lixo.lixo.lixo",
            ["sem assinatura"] = Forge.Unsigned(),
            ["audiência administrativa"] = f.AdminToken,
            ["audiência de outra API"] = Authz(sub, aud: LabEnv.OtherAudience),
            ["audiência administrativa forjada"] = Authz(sub, aud: LabEnv.Audience),
            ["token de outra app do Authelia"] = f.OtherAppToken,
            ["expirado"] = Authz(sub, more: d => { d.IssuedAt = DateTime.UtcNow.AddHours(-3); d.NotBefore = DateTime.UtcNow.AddHours(-3); d.Expires = DateTime.UtcNow.AddHours(-2); }),
            ["emissor errado"] = Authz(sub, more: d => d.Issuer = "https://outro.example.test"),
            ["tipo JWT (não é token de acesso)"] = Authz(sub, typ: "JWT"),
        };
        foreach (var (name, t) in wrong)
        {
            var r = await Ask(t, app.Key);
            Assert.True(r.Status == HttpStatusCode.Unauthorized, $"{name}: {(int)r.Status}");
            Assert.DoesNotContain("allowed", r.Body);
        }

        // id_token real do Authelia não é aceito como token de acesso
        var login = await Authelia.LoginAsync("gateway-admin", LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"), LabEnv.ConsumerClient);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Ask(login.GetProperty("id_token").GetString(), app.Key)).Status);
        // cliente com a audiência certa, mas fora da lista permitida, ou sem identificação de cliente: 403
        var otherClient = await Authelia.AccessTokenAsync("gateway-admin", LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"), LabEnv.OtherConsumerClient);
        Assert.Equal(HttpStatusCode.Forbidden, (await Ask(otherClient, app.Key)).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await Ask(Authz(sub, client: "cliente-desconhecido"), app.Key)).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await Ask(Authz(sub, client: ""), app.Key)).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await Ask(Authz(sub, client: "", more: d => d.Claims["azp"] = "outro"), app.Key)).Status);
        Assert.Equal(HttpStatusCode.OK, (await Ask(Authz(sub, client: "", more: d => d.Claims["azp"] = LabEnv.ConsumerClient), app.Key)).Status); // azp do cliente permitido
        Assert.Equal(HttpStatusCode.Forbidden, (await Ask(Authz("", client: LabEnv.ConsumerClient), app.Key)).Status); // sem subject utilizável
        // o token de autorização não abre a administração, e o token administrativo não abre a autorização
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(f.Client, Http.Get("/api/admin/users", token))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(f.Client, Http.Get("/api/admin/applications", token))).Status);
    }

    [LabFact]
    public async Task Nao_ha_como_consultar_terceiros_chaves_invalidas_e_parametros_estranhos()
    {
        var (person, _, token) = await Linked();
        var app = await NewApp();
        await Grant(person, app.Id, "User");
        var other = await NewPerson();
        foreach (var query in new[] { $"?personId={other}", "?username=maria.souza", "?email=a%40example.test", "?minimumLevel=Owner", "?minimumLevel=User&minimumLevel=Admin", "?minimumLevel=" })
            Assert.Equal(HttpStatusCode.BadRequest, (await Ask(token, app.Key, query)).Status);
        foreach (var key in new[] { "Chave", "chave%20com%20espaco", "1chave", "a", new string('a', 33), "ch_ave" })
            Assert.Equal(HttpStatusCode.BadRequest, (await Ask(token, key)).Status);
        foreach (var path in new[] { $"/api/authorization/users/{other}/applications/{app.Key}", $"/api/authorization/applications/{app.Key}", $"/api/authorization/me/applications", $"/api/authorization/me/applications/{app.Key}/extra" })
            Assert.Equal(HttpStatusCode.NotFound, (await Send(f.Client, Http.Get(path, token))).Status);
        foreach (var m in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete })
            Assert.True((int)(await Send(f.Client, Http.Req(m, $"/api/authorization/me/applications/{app.Key}", token))).Status is 404 or 405);
    }

    // ---------- falhas ----------

    [LabFact]
    public async Task Banco_indisponivel_e_503_nunca_negado_silencioso_e_o_consumidor_nega()
    {
        var (person, _, token) = await Linked();
        var app = await NewApp();
        await Grant(person, app.Id, "User");
        var cfg = f.Lab.Config();
        cfg["AdminApi:ResourceAuthorization:Database:Port"] = "1"; // PostgreSQL de autorização inalcançável
        await using var down = f.Lab.Factory(cfg);
        using var client = down.CreateClient();
        var r = await Ask(token, app.Key, client: client);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
        Assert.Equal("urn:accessgateway:problem:unavailable", r.Json.GetProperty("type").GetString());
        Assert.DoesNotContain("allowed", r.Body);
        foreach (var leak in new[] { "Npgsql", "Host=", "Exception", "   at ", "agw_authz" }) Assert.DoesNotContain(leak, r.Body);
        Assert.False(await new ConsumerBackendExample(client, app.Key).IsAllowedAsync(token)); // o exemplo trata 503 como NEGADO
        Assert.True(await new ConsumerBackendExample(f.Client, app.Key).IsAllowedAsync(token)); // com a API saudável, é permitido
    }

    [LabFact]
    public async Task Consumidor_nega_em_qualquer_resposta_que_nao_seja_200_permitido()
    {
        var (person, _, token) = await Linked();
        var app = await NewApp();
        await Grant(person, app.Id, "User");
        foreach (var (status, body) in new (HttpStatusCode, string)[]
                 {
                     (HttpStatusCode.OK, "{\"applicationKey\":\"" + app.Key + "\",\"allowed\":false,\"accessLevel\":null}"), (HttpStatusCode.OK, "{\"applicationKey\":\"outra\",\"allowed\":true,\"accessLevel\":\"User\"}"),
                     (HttpStatusCode.OK, "{\"applicationKey\":\"" + app.Key + "\",\"allowed\":true,\"accessLevel\":null}"), (HttpStatusCode.OK, "isto não é json"), (HttpStatusCode.OK, "[]"), (HttpStatusCode.OK, ""),
                     (HttpStatusCode.Unauthorized, "{}"), (HttpStatusCode.Forbidden, "{}"), (HttpStatusCode.TooManyRequests, "{}"), (HttpStatusCode.ServiceUnavailable, "{}"), (HttpStatusCode.InternalServerError, "{\"allowed\":true}"),
                 })
        {
            using var http = new HttpClient(new FixedHandler(status, body)) { BaseAddress = new Uri("http://authz.test") };
            Assert.False(await new ConsumerBackendExample(http, app.Key).IsAllowedAsync(token), $"{(int)status} {body}");
        }

        using var broken = new HttpClient(new ThrowHandler()) { BaseAddress = new Uri("http://authz.test") };
        Assert.False(await new ConsumerBackendExample(broken, app.Key).IsAllowedAsync(token));
    }

    private sealed class FixedHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
    }

    private sealed class ThrowHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => throw new HttpRequestException("rede");
    }

    [LabFact]
    public async Task Limite_de_requisicoes_responde_429_e_o_consumidor_trata_como_negado()
    {
        var (person, _, token) = await Linked();
        var app = await NewApp();
        await Grant(person, app.Id, "User");
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:ReadPermitLimit"] = "2";
        await using var factory = f.Lab.Factory(cfg);
        using var client = factory.CreateClient();
        Assert.Equal(HttpStatusCode.OK, (await Ask(token, app.Key, client: client)).Status);
        Assert.Equal(HttpStatusCode.OK, (await Ask(token, app.Key, client: client)).Status);
        var blocked = await Ask(token, app.Key, client: client);
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.Status);
        Assert.NotNull(blocked.Res.Headers.RetryAfter);
        Assert.DoesNotContain("allowed", blocked.Body);
        Assert.False(await new ConsumerBackendExample(client, app.Key).IsAllowedAsync(token));
    }

    // ---------- segredos, privilégios, LDAP ----------

    [LabFact]
    public async Task Respostas_e_logs_sem_dados_pessoais_tokens_subject_emissor_ou_chave_e_sem_chamadas_LDAP()
    {
        var fake = new AdminApiPasswordSetupTests.FakeLdap();
        await using var factory = f.Lab.Factory(f.Lab.Config(), s => { s.RemoveAll<PasswordDirectory>(); s.AddSingleton(new PasswordDirectory(fake)); });
        using var client = factory.CreateClient();
        var (person, sub, token) = await Linked();
        var app = await NewApp();
        await Grant(person, app.Id, "Admin");
        var ops = await Count("SELECT count(*) FROM identity.provisioning_operations");
        var responses = new[] { await Ask(token, app.Key, client: client), await Ask(Authz(Sub()), app.Key, client: client), await Ask("lixo.lixo.lixo", app.Key, client: client), await Ask(token, "naoexiste", client: client) };
        Assert.Equal(ops, await Count("SELECT count(*) FROM identity.provisioning_operations")); // consulta não escreve
        Assert.Equal(0, fake.Calls); // nenhuma chamada LDAP
        var logs = string.Join('\n', factory.Logs.Lines);
        foreach (var secret in new[] { token, token[..30], sub, LabEnv.Issuer, app.Key, ApiLab.SeededCpf })
        {
            foreach (var r in responses) Assert.DoesNotContain(secret, r.Body.Replace($"\"applicationKey\":\"{app.Key}\"", "").Replace("\"applicationKey\":\"naoexiste\"", ""));
            Assert.DoesNotContain(secret, logs);
        }

        foreach (var r in responses.Take(1)) foreach (var field in new[] { "email", "cpf", "username", "fullName", "personId", "phone" }) Assert.DoesNotContain(field, r.Body, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("authz-decision allowed=True", logs);
    }

    [LabFact]
    public async Task O_papel_agw_authz_le_so_a_visao_e_a_API_de_autorizacao_nao_usa_os_papeis_da_administracao()
    {
        NpgsqlDataSource For(string role, string pw) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = role, Password = pw }.ConnectionString);
        await using var authz = For("agw_authz", LabEnv.AuthzPassword);
        static async Task<string?> Err(NpgsqlDataSource ds, string sql)
        {
            await using var cmd = ds.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        Assert.Null(await Err(authz, "SELECT issuer, subject, person_id, identity_status, application_key, application_enabled, access_level FROM identity.authorization_decision_source WHERE false"));
        foreach (var sql in new[]
                 {
                     "SELECT count(*) FROM identity.identities", "SELECT count(*) FROM identity.applications", "SELECT count(*) FROM identity.application_accesses", "SELECT count(*) FROM identity.oidc_identity_links",
                     "SELECT count(*) FROM identity.admin_audit_events", "SELECT count(*) FROM identity.invitations", "SELECT count(*) FROM identity.password_setups", "SELECT count(*) FROM identity.identities_for_admin_read",
                     "SELECT count(*) FROM identity.provisioning_operations", "SELECT count(*) FROM identity.admin_idempotency_keys",
                     "INSERT INTO identity.oidc_identity_links (link_id, issuer, subject, person_id) VALUES (gen_random_uuid(), 'https://x.example.test', 'x', gen_random_uuid())",
                     "UPDATE identity.application_accesses SET access_level = 'Admin' WHERE false", "DELETE FROM identity.application_accesses WHERE false", "TRUNCATE identity.oidc_identity_links",
                     "CREATE TABLE identity.intruso (id int)", "SET ROLE agw_api",
                 })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(authz, sql));
        Assert.Equal(["issuer", "subject", "person_id", "identity_status", "application_key", "application_enabled", "access_level"],
            await Strings("SELECT column_name FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'authorization_decision_source' ORDER BY ordinal_position"));
        Assert.Equal(["identity.authorization_decision_source"], await Strings("SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'identity' AND c.relkind IN ('r','v') AND (has_table_privilege('agw_authz', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR has_any_column_privilege('agw_authz', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')) ORDER BY 1"));
        // a conexão da consulta usa o papel agw_authz — e só ele
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT usename FROM pg_stat_activity WHERE application_name = 'agw-admin-api-authz'", c);
        var users = new List<string>();
        await using (var r = await cmd.ExecuteReaderAsync()) while (await r.ReadAsync()) users.Add(r.GetString(0));
        Assert.All(users, u => Assert.Equal("agw_authz", u));
        Assert.Empty(await Strings("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee IN ('agw_worker', 'agw_monitor', 'agw_invite', 'PUBLIC') AND table_name IN ('authorization_decision_source', 'oidc_identity_links')"));
    }

    // ---------- vínculos OIDC (administração) ----------

    [LabFact]
    public async Task Vinculo_OIDC_exige_emissor_e_subject_explicitos_unicos_e_sem_dados_pessoais()
    {
        var person = await NewPerson();
        var other = await NewPerson();
        var sub = Sub();
        var created = await AdminCall(HttpMethod.Put, $"/api/admin/users/{person}/oidc-link", new { issuer = LabEnv.Issuer, subject = sub });
        Assert.Equal(HttpStatusCode.Created, created.Status);
        Assert.Contains("no-store", created.Res.Headers.CacheControl!.ToString());
        Assert.Equal(HttpStatusCode.OK, (await AdminCall(HttpMethod.Put, $"/api/admin/users/{person}/oidc-link", new { issuer = LabEnv.Issuer, subject = sub })).Status); // repetido
        Assert.Equal("urn:accessgateway:problem:oidc-identity-in-use", (await AdminCall(HttpMethod.Put, $"/api/admin/users/{other}/oidc-link", new { issuer = LabEnv.Issuer, subject = sub })).Json.GetProperty("type").GetString());
        Assert.Equal("urn:accessgateway:problem:person-already-linked", (await AdminCall(HttpMethod.Put, $"/api/admin/users/{person}/oidc-link", new { issuer = LabEnv.Issuer, subject = Sub() })).Json.GetProperty("type").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await AdminCall(HttpMethod.Put, $"/api/admin/users/{Guid.NewGuid()}/oidc-link", new { issuer = LabEnv.Issuer, subject = Sub() })).Status);
        foreach (var body in new object[] { new { issuer = "nao-url", subject = "x" }, new { issuer = LabEnv.Issuer, subject = "com espaço" }, new { issuer = LabEnv.Issuer }, new { subject = "x" }, new { issuer = "https://x?y=1", subject = "x" } })
            Assert.Equal("urn:accessgateway:problem:validation", (await AdminCall(HttpMethod.Put, $"/api/admin/users/{other}/oidc-link", body)).Json.GetProperty("type").GetString());
        // nada de e-mail, username, CPF ou personId no corpo: o vínculo é só emissor + subject
        foreach (var body in new object[] { new { issuer = LabEnv.Issuer, subject = Sub(), email = "a@example.test" }, new { issuer = LabEnv.Issuer, subject = Sub(), username = "x" }, new { issuer = LabEnv.Issuer, subject = Sub(), cpf = "1" }, new { issuer = LabEnv.Issuer, subject = Sub(), personId = person } })
            Assert.Equal("urn:accessgateway:problem:forbidden-field", (await AdminCall(HttpMethod.Put, $"/api/admin/users/{other}/oidc-link", body)).Json.GetProperty("type").GetString());
        var list = await AdminCall(HttpMethod.Get, $"/api/admin/users/{person}/oidc-links");
        Assert.Equal(sub, list.Json.GetProperty("items")[0].GetProperty("subject").GetString());
        Assert.Equal(0, (await AdminCall(HttpMethod.Get, $"/api/admin/users/{other}/oidc-links")).Json.GetProperty("items").GetArrayLength());
        Assert.Equal(HttpStatusCode.NotFound, (await AdminCall(HttpMethod.Get, $"/api/admin/users/{Guid.NewGuid()}/oidc-links")).Status);
        // desvincular: sem emissor → 400; inexistente → 200 changed:false
        Assert.Equal(HttpStatusCode.BadRequest, (await AdminCall(HttpMethod.Delete, $"/api/admin/users/{person}/oidc-link")).Status);
        Assert.False((await AdminCall(HttpMethod.Delete, $"/api/admin/users/{other}/oidc-link?issuer={Uri.EscapeDataString(LabEnv.Issuer)}")).Json.GetProperty("changed").GetBoolean());
        Assert.True((await AdminCall(HttpMethod.Delete, $"/api/admin/users/{person}/oidc-link?issuer={Uri.EscapeDataString(LabEnv.Issuer)}")).Json.GetProperty("changed").GetBoolean());
        // auditoria: confirmada com a pessoa, sem o subject
        Assert.Equal((1L, 1L), (await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'LinkOidcIdentity' AND confirmed_change AND person_id = '{person}'"), await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'UnlinkOidcIdentity' AND confirmed_change AND person_id = '{person}'")));
        Assert.DoesNotContain(sub, string.Join('\n', await Strings("SELECT row_to_json(e)::text FROM identity.admin_audit_events e")));
        // só o administrador mexe nos vínculos
        foreach (var (m, p) in new[] { (HttpMethod.Put, $"/api/admin/users/{person}/oidc-link"), (HttpMethod.Get, $"/api/admin/users/{person}/oidc-links"), (HttpMethod.Delete, $"/api/admin/users/{person}/oidc-link?issuer=x") })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(f.Client, Http.Req(m, p, null))).Status);
            Assert.Equal(HttpStatusCode.Forbidden, (await Send(f.Client, Http.Req(m, p, f.OwnerToken))).Status);
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(f.Client, Http.Req(m, p, Authz(Sub())))).Status); // token de autorização não administra
        }
    }

    [LabFact]
    public async Task Falha_na_auditoria_desfaz_o_vinculo()
    {
        var person = await NewPerson();
        await Admin("CREATE FUNCTION public.lab_fail_link_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio'; END $$; "
                    + "CREATE TRIGGER lab_fail_link_audit BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW WHEN (NEW.confirmed_change AND NEW.operation = 'LinkOidcIdentity') EXECUTE FUNCTION public.lab_fail_link_audit()");
        try
        {
            var r = await AdminCall(HttpMethod.Put, $"/api/admin/users/{person}/oidc-link", new { issuer = LabEnv.Issuer, subject = Sub() });
            Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
            Assert.DoesNotContain("falha de laboratorio", r.Body);
            Assert.Equal(0, await Count($"SELECT count(*) FROM identity.oidc_identity_links WHERE person_id = '{person}'"));
        }
        finally
        {
            await Admin("DROP TRIGGER lab_fail_link_audit ON identity.admin_audit_events; DROP FUNCTION public.lab_fail_link_audit()");
        }

        Assert.Equal(HttpStatusCode.Created, (await AdminCall(HttpMethod.Put, $"/api/admin/users/{person}/oidc-link", new { issuer = LabEnv.Issuer, subject = Sub() })).Status);
    }

    [LabFact]
    public async Task Configuracao_da_consulta_de_autorizacao_ausente_ou_insegura_impede_a_partida()
    {
        var cases = new Dictionary<string, Action<Dictionary<string, string?>>>
        {
            ["sem clientes permitidos"] = c => c.Remove("AdminApi:ResourceAuthorization:AllowedClientIds:0"),
            ["cliente inválido"] = c => c["AdminApi:ResourceAuthorization:AllowedClientIds:0"] = "cliente com espaço",
            ["audience administrativa"] = c => c["AdminApi:ResourceAuthorization:Audience"] = LabEnv.Audience,
            ["sem audience"] = c => c["AdminApi:ResourceAuthorization:Audience"] = "",
            ["papel de escrita"] = c => c["AdminApi:ResourceAuthorization:Database:Username"] = "agw_api",
            ["papel da aceitação"] = c => c["AdminApi:ResourceAuthorization:Database:Username"] = "agw_invite",
            ["superusuário"] = c => c["AdminApi:ResourceAuthorization:Database:Username"] = "postgres",
            ["senha da escrita"] = c => c["AdminApi:ResourceAuthorization:Database:PasswordFile"] = c["AdminApi:WriteDatabase:PasswordFile"],
            ["senha inexistente"] = c => c["AdminApi:ResourceAuthorization:Database:PasswordFile"] = "/nao/existe.pw",
            ["sem host"] = c => c.Remove("AdminApi:ResourceAuthorization:Database:Host"),
        };
        foreach (var (name, mutate) in cases)
        {
            var cfg = f.Lab.Config();
            mutate(cfg);
            await using var factory = f.Lab.Factory(cfg);
            Assert.True(Record.Exception(() => factory.CreateClient()) is not null, $"'{name}' deveria impedir a partida");
        }

        await Task.CompletedTask;
    }
}
