using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using AccessGateway.Admin.Api;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

public sealed class AdminApiFixture : IAsyncLifetime
{
    internal ApiLab Lab { get; private set; } = null!;

    internal ApiFactory Factory { get; private set; } = null!;

    internal HttpClient Client { get; private set; } = null!;

    internal string AdminToken { get; private set; } = "";

    internal string OwnerToken { get; private set; } = "";

    internal string OtherAppToken { get; private set; } = "";

    internal string AdminIdToken { get; private set; } = "";

    public async Task InitializeAsync()
    {
        if (Environment.GetEnvironmentVariable("IDENTITY_PG_HOST") is null || Environment.GetEnvironmentVariable("AUTHELIA_URL") is null) return;
        Lab = await ApiLab.CreateAsync();
        Factory = Lab.Factory();
        Client = Factory.CreateClient();
        var adminPw = LabEnv.Secret("LAB_GATEWAY_ADMIN_PW");
        var login = await Authelia.LoginAsync("gateway-admin", adminPw, LabEnv.PortalClient);
        AdminToken = login.GetProperty("access_token").GetString()!;
        AdminIdToken = login.GetProperty("id_token").GetString()!;
        OwnerToken = await Authelia.AccessTokenAsync("family-owner", LabEnv.Secret("LAB_FAMILY_OWNER_PW"), LabEnv.PortalClient);
        OtherAppToken = await Authelia.AccessTokenAsync("gateway-admin", adminPw, LabEnv.OtherClient);
    }

    public async Task DisposeAsync()
    {
        Client?.Dispose();
        if (Factory is not null) await Factory.DisposeAsync();
        if (Lab is not null) await Lab.DisposeAsync();
    }
}

[Collection("api-lab")] // papéis do PostgreSQL são globais no cluster: as classes que os configuram não rodam em paralelo
public class AdminApiTests(AdminApiFixture f) : IClassFixture<AdminApiFixture>
{
    private string ById => $"/api/admin/users/{f.Lab.PersonId}";

    private const string ByName = "/api/admin/users/by-username/maria.souza";

    private async Task<(HttpStatusCode Status, string Body, HttpResponseMessage Res)> Call(string path, string? token) => await Http.SendAsync(f.Client, Http.Get(path, token));

    // ---------- consulta ----------

    [LabFact]
    public async Task Administrador_do_Gateway_consulta_por_id_e_por_username_sem_nenhum_dado_de_CPF()
    {
        foreach (var path in new[] { ById, ByName })
        {
            var (status, body, res) = await Call(path, f.AdminToken);
            Assert.Equal(HttpStatusCode.OK, status);
            Assert.Equal("application/json", res.Content.Headers.ContentType?.MediaType);
            var j = JsonDocument.Parse(body).RootElement;
            Assert.Equal(f.Lab.PersonId, j.GetProperty("personId").GetGuid());
            Assert.Equal("maria.souza", j.GetProperty("username").GetString());
            Assert.Equal("Maria de Souza Ficticia", j.GetProperty("fullName").GetString());
            Assert.Equal("maria.souza@example.test", j.GetProperty("email").GetString());
            Assert.False(string.IsNullOrEmpty(j.GetProperty("phone").GetString()));
            Assert.Equal("Pending", j.GetProperty("status").GetString());
            Assert.Equal(1, j.GetProperty("identityVersion").GetInt64());
            var names = j.EnumerateObject().Select(p => p.Name).Order().ToArray();
            Assert.Equal(["email", "fullName", "identityVersion", "personId", "phone", "status", "username"], names);
            Assert.DoesNotContain(ApiLab.SeededCpf, body);
            Assert.DoesNotContain("cpf", body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("hmac", body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("cipher", body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("key", body, StringComparison.OrdinalIgnoreCase);
        }
    }

    [LabFact]
    public async Task Telefone_e_opcional_e_a_resposta_mantem_os_mesmos_sete_campos()
    {
        var (status, body, _) = await Call($"/api/admin/users/{f.Lab.PersonIdNoPhone}", f.AdminToken);
        Assert.Equal(HttpStatusCode.OK, status);
        var j = JsonDocument.Parse(body).RootElement;
        Assert.Equal(JsonValueKind.Null, j.GetProperty("phone").ValueKind);
        Assert.Equal(7, j.EnumerateObject().Count());
        Assert.Equal("joao.semfone", j.GetProperty("username").GetString());
        Assert.DoesNotContain("11144477735", body);
        Assert.Equal(f.Lab.PersonIdNoPhone, JsonDocument.Parse((await Call("/api/admin/users/by-username/joao.semfone", f.AdminToken)).Body).RootElement.GetProperty("personId").GetGuid());
    }

    [LabFact]
    public async Task Inexistente_vira_404_e_entrada_invalida_vira_400_em_problem_json_sem_detalhes()
    {
        foreach (var (path, expected) in new[]
                 {
                     ($"/api/admin/users/{Guid.NewGuid()}", HttpStatusCode.NotFound),
                     ("/api/admin/users/by-username/ninguem.aqui", HttpStatusCode.NotFound),
                     ("/api/admin/users/nao-e-guid", HttpStatusCode.BadRequest),
                     ($"/api/admin/users/{Guid.Empty}", HttpStatusCode.BadRequest),
                     ("/api/admin/users/by-username/A%20B!", HttpStatusCode.BadRequest),
                 })
        {
            var (status, body, res) = await Call(path, f.AdminToken);
            Assert.Equal(expected, status);
            Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
            AssertSanitized(body);
        }
    }

    [LabFact]
    public async Task Nao_existe_exclusao_nem_patch_e_a_rota_de_um_usuario_nao_aceita_POST()
    {
        foreach (var m in new[] { HttpMethod.Post, HttpMethod.Delete, HttpMethod.Patch }) // PUT existe desde a T09.6.4 (coberto em AdminApiUpdateTests)
        {
            var (status, _, _) = await Http.SendAsync(f.Client, Http.Req(m, ById, f.AdminToken));
            Assert.True((int)status is 404 or 405, $"{m} devolveu {(int)status}");
        }

        Assert.Equal(2, await Scalar("SELECT count(*) FROM identity.identities WHERE version = 1"));
        Assert.Equal(2, await Scalar("SELECT count(*) FROM identity.provisioning_operations")); // só as duas intenções da semeadura
    }

    // ---------- autenticação ----------

    [LabFact]
    public async Task Sem_token_ou_com_lixo_responde_401_com_desafio_Bearer()
    {
        var (status, body, res) = await Call(ById, null);
        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.Contains("Bearer", res.Headers.WwwAuthenticate.ToString());
        AssertSanitized(body);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Call(ById, "isto-nao-e-um-jwt")).Status);
    }

    [LabFact]
    public async Task Token_forjado_com_a_chave_do_laboratorio_e_aceito_controle_dos_testes_seguintes()
    {
        var (status, _, _) = await Call(ById, Forge.Token());
        string diag;
        lock (f.Factory.Logs.Lines) diag = string.Join(" | ", f.Factory.Logs.Lines.Where(l => l.Contains("token-rejected") || l.Contains("Error") || l.Contains("Warning")).TakeLast(3));
        Assert.True(status == HttpStatusCode.OK, $"status {(int)status}: {diag}");
    }

    [LabFact]
    public async Task Tokens_com_um_unico_defeito_sao_recusados_com_401()
    {
        var bad = new Dictionary<string, string>
        {
            ["expirado"] = Forge.Token(d => { d.IssuedAt = DateTime.UtcNow.AddHours(-2); d.NotBefore = DateTime.UtcNow.AddHours(-2); d.Expires = DateTime.UtcNow.AddHours(-1); }),
            ["emissor-errado"] = Forge.Token(d => d.Issuer = "https://auth.outro.test"),
            ["audiencia-errada"] = Forge.Token(d => d.Audience = LabEnv.OtherAudience),
            ["sem-audiencia"] = Forge.Token(d => d.Audience = null),
            ["assinatura-invalida"] = Forge.Token(key: RSA.Create(2048)),
            ["sem-assinatura-alg-none"] = Forge.Unsigned(),
            ["id-token-nao-e-de-acesso"] = Forge.Token(typ: "JWT"),
            ["ainda-nao-valido"] = Forge.Token(d => { d.NotBefore = DateTime.UtcNow.AddHours(1); d.IssuedAt = DateTime.UtcNow; d.Expires = DateTime.UtcNow.AddHours(2); }),
        };
        foreach (var (name, token) in bad)
        {
            var (status, body, _) = await Call(ById, token);
            Assert.True(status == HttpStatusCode.Unauthorized, $"{name}: esperado 401, veio {(int)status}");
            AssertSanitized(body);
        }
    }

    [LabFact]
    public async Task Token_real_do_Authelia_de_outro_cliente_ou_o_id_token_do_portal_nao_servem_a_API()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await Call(ById, f.OtherAppToken)).Status); // mesmo usuário gateway-admin, audiência de outra aplicação
        Assert.Equal(HttpStatusCode.Unauthorized, (await Call(ById, f.AdminIdToken)).Status); // id_token do portal: não é token de acesso
    }

    // ---------- autorização ----------

    [LabFact]
    public async Task Autenticacao_valida_nao_implica_autorizacao_home_admin_e_dono_de_familia_nao_sao_admin_do_Gateway()
    {
        var (status, body, res) = await Call(ById, f.OwnerToken); // token REAL do Authelia, audiência correta, grupos home-admin/home-user
        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
        AssertSanitized(body);
        Assert.Equal(HttpStatusCode.Forbidden, (await Call(ById, Forge.Token(groups: ["home-admin", "saldo360-owner"]))).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await Call(ById, Forge.Token(groups: []))).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await Call(ById, Forge.Token(groups: ["Gateway-Admin"]))).Status); // comparação exata
        Assert.Equal(HttpStatusCode.OK, (await Call(ById, f.AdminToken)).Status);
    }

    [LabFact]
    public void Toda_rota_administrativa_exige_a_politica_e_o_unico_anonimo_e_a_saude()
    {
        var endpoints = f.Factory.Services.GetServices<EndpointDataSource>().SelectMany(e => e.Endpoints).OfType<RouteEndpoint>().ToList();
        var api = endpoints.Where(e => e.RoutePattern.RawText!.StartsWith("/api", StringComparison.Ordinal) && !e.RoutePattern.RawText.StartsWith("/api/invitations/", StringComparison.Ordinal) && !e.RoutePattern.RawText.StartsWith("/api/authorization/", StringComparison.Ordinal) && !e.RoutePattern.RawText.StartsWith("/api/me", StringComparison.Ordinal)).ToList();
        // T09.9.2: a consulta de autorização NÃO usa a política administrativa: exige a sua própria (esquema, audience e cliente próprios)
        var authz = endpoints.Single(e => e.RoutePattern.RawText == "/api/authorization/me/applications/{applicationKey}");
        Assert.Contains(authz.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AdminApiPolicies.Authorization);
        Assert.DoesNotContain(authz.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AdminApiPolicies.Admin);
        // T09.10.8: o perfil do usuário autenticado (/api/me) também tem política PRÓPRIA (esquema, audience e cliente de perfil), nunca a administrativa, e é limitado por iss+sub
        var me = endpoints.Where(e => e.RoutePattern.RawText!.StartsWith("/api/me", StringComparison.Ordinal)).ToList();
        Assert.Equal(["/api/me", "/api/me/cpf"], me.Select(e => e.RoutePattern.RawText!).Order().ToArray());
        Assert.All(me, e =>
        {
            Assert.Contains(e.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AdminApiPolicies.Profile);
            Assert.DoesNotContain(e.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AdminApiPolicies.Admin);
            Assert.NotNull(e.Metadata.GetMetadata<AdminRateLimitedMarker>());
        });
        Assert.NotNull(endpoints.Single(e => e.RoutePattern.RawText == "/api/invitations/accept").Metadata.GetMetadata<PublicRateLimitedMarker>()); // público, mas limitado por origem e no total
        Assert.NotNull(endpoints.Single(e => e.RoutePattern.RawText == "/api/invitations/set-password").Metadata.GetMetadata<PublicRateLimitedMarker>()); // T09.7.3: mesma proteção
        Assert.NotEmpty(api);
        Assert.All(api, e => Assert.Contains(e.Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == AdminApiPolicies.Admin));
        var anonymous = endpoints.Where(e => e.Metadata.GetMetadata<IAllowAnonymous>() is not null).Select(e => e.RoutePattern.RawText!).Order().ToArray();
        Assert.Equal(["/api/invitations/accept", "/api/invitations/set-password", "/health", "/health/ready"], anonymous); // os únicos endpoints /api anônimos: aceitação de convite e definição da senha inicial
    }

    // ---------- saúde, erros, CORS ----------

    [LabFact]
    public async Task Saude_responde_sem_autenticacao_e_sem_dados_sensiveis()
    {
        foreach (var path in new[] { "/health", "/health/ready" })
        {
            var (status, body, _) = await Call(path, null);
            Assert.Equal(HttpStatusCode.OK, status);
            Assert.Equal("""{"status":"ok"}""", body);
        }
    }

    [LabFact]
    public async Task Banco_indisponivel_vira_503_generico_sem_host_sql_ou_credenciais()
    {
        await using var down = f.Lab.Factory(f.Lab.Config(host: "banco-inexistente.invalid"));
        using var client = down.CreateClient();
        var (status, body, res) = await Http.SendAsync(client, Http.Get(ById, f.AdminToken));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
        AssertSanitized(body);
        Assert.DoesNotContain("banco-inexistente", body);
        var (rs, rb, _) = await Http.SendAsync(client, Http.Get("/health/ready", null));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, rs);
        Assert.Equal("""{"status":"unavailable"}""", rb);
        Assert.Equal(HttpStatusCode.OK, (await Http.SendAsync(client, Http.Get("/health", null))).Status); // vivo, mesmo sem banco
    }

    [LabFact]
    public async Task Sem_CORS_pre_voo_de_origem_externa_nao_recebe_permissao()
    {
        var req = Http.Req(HttpMethod.Options, ById, null);
        req.Headers.Add("Origin", "https://site-malicioso.example");
        req.Headers.Add("Access-Control-Request-Method", "GET");
        var (_, _, res) = await Http.SendAsync(f.Client, req);
        Assert.False(res.Headers.Contains("Access-Control-Allow-Origin"));
        var (_, _, res2) = await Call(ById, f.AdminToken);
        Assert.False(res2.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [LabFact]
    public async Task Logs_nao_levam_dados_pessoais_nem_tokens()
    {
        var before = f.Factory.Logs.Lines.Count;
        await Call(ById, f.AdminToken);
        await Call(ByName, f.AdminToken);
        await Call("/api/admin/users/by-username/ninguem.aqui", f.AdminToken);
        await Call(ById, Forge.Token(d => d.Audience = LabEnv.OtherAudience));
        await Call(ById, f.OwnerToken);
        string[] all;
        lock (f.Factory.Logs.Lines) all = f.Factory.Logs.Lines.ToArray();
        var text = string.Join('\n', all);
        Assert.Contains("admin-lookup", text);
        Assert.Contains("token-rejected", text);
        foreach (var secret in new[] { "maria.souza", "Maria", ApiLab.SeededCpf, f.Lab.PersonId.ToString(), f.AdminToken, f.OwnerToken, LabEnv.RolePassword, LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"), "ninguem.aqui" })
            Assert.DoesNotContain(secret, text);
        Assert.True(f.Factory.Logs.Lines.Count > before);
    }

    // ---------- falha fechada ----------

    [LabFact]
    public async Task Configuracao_ausente_ou_insegura_impede_a_API_de_iniciar()
    {
        var cases = new Dictionary<string, Action<Dictionary<string, string?>>>
        {
            ["sem emissor"] = c => c.Remove("AdminApi:Authentication:Issuer"),
            ["emissor http"] = c => c["AdminApi:Authentication:Issuer"] = "http://auth.example.test",
            ["sem audiencia"] = c => c.Remove("AdminApi:Authentication:Audience"),
            ["metadados sem https sem confirmacao"] = c => c["AdminApi:Authentication:AllowInsecureMetadata"] = "false",
            ["grupo home-admin"] = c => c["AdminApi:Authorization:AdminGroup"] = "home-admin",
            ["grupo vazio"] = c => c["AdminApi:Authorization:AdminGroup"] = "",
            ["usuario do banco postgres"] = c => c["AdminApi:Database:Username"] = "postgres",
            ["usuario agw_api (escrita)"] = c => c["AdminApi:Database:Username"] = "agw_api",
            ["usuario do worker"] = c => c["AdminApi:Database:Username"] = "agw_worker",
            ["sem arquivo de senha"] = c => c["AdminApi:Database:PasswordFile"] = "/nao/existe.pw",
            ["sem banco"] = c => c.Remove("AdminApi:Database:Name"),
            ["escrita com o papel de leitura"] = c => c["AdminApi:WriteDatabase:Username"] = "agw_api_ro",
            ["leitura com o papel de escrita"] = c => c["AdminApi:Database:Username"] = "agw_api",
            ["mesmo arquivo de senha nos dois papeis"] = c => c["AdminApi:WriteDatabase:PasswordFile"] = c["AdminApi:Database:PasswordFile"],
            ["sem conexao de escrita"] = c => c.Remove("AdminApi:WriteDatabase:Host"),
            ["sem diretorio de chaves de CPF"] = c => c["AdminApi:Cpf:EncryptionKeysDirectory"] = "/nao/existe",
            ["chave ativa invalida"] = c => c["AdminApi:Cpf:ActiveKeyId"] = "../x",
            ["chave ativa inexistente no diretorio"] = c => c["AdminApi:Cpf:ActiveKeyId"] = "k9",
            ["sem chave HMAC"] = c => c["AdminApi:Cpf:HmacKeyFile"] = "/nao/existe.key",
        };
        foreach (var (name, mutate) in cases)
        {
            var config = f.Lab.Config();
            mutate(config);
            await using var factory = f.Lab.Factory(config);
            var e = Record.Exception(() => factory.CreateClient());
            Assert.True(e is not null, $"'{name}' deveria impedir a partida");
            Assert.DoesNotContain(LabEnv.RolePassword, e!.ToString());
        }
    }

    // ---------- PostgreSQL ----------

    [LabFact]
    public async Task A_API_conecta_apenas_como_agw_api_ro_que_so_le_a_visao_administrativa()
    {
        await Call(ById, f.AdminToken); // garante uma conexão da API aberta
        Assert.Equal(["agw_api_ro"], await Strings($"SELECT DISTINCT usename FROM pg_stat_activity WHERE application_name = 'agw-admin-api' AND datname = '{f.Lab.DatabaseName}'"));

        await using var ds = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = "agw_api_ro", Password = LabEnv.RolePassword }.ConnectionString);
        await using (var ok = ds.CreateCommand("SELECT count(*) FROM identity.identities_for_admin_read")) Assert.Equal(2L, await ok.ExecuteScalarAsync()); // a única leitura permitida
        foreach (var sql in new[]
                 {
                     "SELECT * FROM identity.identities", // CPF cifrado e HMAC vivem aqui
                     "SELECT cpf_hmac FROM identity.identities",
                     "SELECT id FROM identity.identities",
                     "SELECT * FROM identity.provisioning_operations",
                     "SELECT * FROM identity.username_reservations",
                     "SELECT * FROM identity.identities_for_directory",
                     "INSERT INTO identity.identities (id) VALUES (gen_random_uuid())",
                     "UPDATE identity.identities SET full_name = 'x'",
                     "DELETE FROM identity.identities",
                     "TRUNCATE identity.identities",
                     "INSERT INTO identity.provisioning_operations (operation_id) VALUES (gen_random_uuid())",
                     "UPDATE identity.provisioning_operations SET state = 'Failed'",
                     "DELETE FROM identity.provisioning_operations",
                     "UPDATE identity.identities_for_admin_read SET full_name = 'x'",
                     "SELECT nextval('identity.provisioning_operations_sequence_seq')",
                     "CREATE TABLE identity.intruso (id int)",
                     "CREATE VIEW identity.intruso AS SELECT 1",
                     "ALTER TABLE identity.identities DISABLE TRIGGER ALL",
                     "DROP VIEW identity.identities_for_admin_read",
                     "CREATE ROLE intruso",
                     "SET ROLE agw_api",
                     "SET ROLE agw_worker",
                     "SELECT 1 FROM pg_authid",
                 })
        {
            await using var cmd = ds.CreateCommand(sql);
            var e = await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync());
            Assert.True(e.SqlState == PostgresErrorCodes.InsufficientPrivilege, $"'{sql}' devolveu {e.SqlState}");
        }

        await using (var col = ds.CreateCommand("SELECT cpf_hmac FROM identity.identities_for_admin_read"))
            Assert.Equal(PostgresErrorCodes.UndefinedColumn, (await Assert.ThrowsAsync<PostgresException>(() => col.ExecuteNonQueryAsync())).SqlState); // a visão nem tem a coluna

        Assert.Equal("false", (await Strings("SELECT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit)::text FROM pg_roles WHERE rolname = 'agw_api_ro'")).Single());
        Assert.Equal(0, await Scalar("SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid IN (m.member, m.roleid) WHERE r.rolname = 'agw_api_ro'")); // sem herança de/para nenhum papel
        Assert.Equal("false", (await Strings("SELECT (pg_has_role('agw_api_ro', 'agw_api', 'USAGE') OR pg_has_role('agw_api_ro', 'agw_worker', 'USAGE') OR pg_has_role('agw_api_ro', 'agw_monitor', 'USAGE'))::text")).Single());
        Assert.Equal(["identity.admin_audit_events_for_read", "identity.application_accesses", "identity.applications", "identity.identities_for_admin_read", "identity.invitations_for_admin_read", "identity.oidc_identity_links", "identity.provisioning_status_for_admin_read"], await Strings("SELECT c.oid::regclass::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'identity' AND c.relkind IN ('r','v','S') AND has_table_privilege('agw_api_ro', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') OR (n.nspname = 'identity' AND c.relkind IN ('r','v','S') AND has_any_column_privilege('agw_api_ro', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')) ORDER BY 1")); // os únicos objetos com algum privilégio (as duas visões sem CPF) // o único objeto com algum privilégio
        Assert.Equal(["SELECT"], await Strings("SELECT DISTINCT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'agw_api_ro'"));
        Assert.Equal("false", (await Strings("SELECT (has_schema_privilege('agw_api_ro', 'identity', 'CREATE') OR has_schema_privilege('agw_api_ro', 'public', 'CREATE') OR has_database_privilege('agw_api_ro', current_database(), 'CREATE'))::text")).Single());
    }

    [Fact]
    public void A_API_nao_referencia_provisionamento_LLDAP_nem_worker()
    {
        var refs = typeof(AdminApiApp).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        Assert.DoesNotContain(refs, n => n.Contains("Provisioning", StringComparison.OrdinalIgnoreCase) || n.Contains("Worker", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Validador_de_opcoes_nao_repete_valores_nas_mensagens()
    {
        var o = new AdminApiOptions();
        o.Authentication.Issuer = "http://segredo-no-issuer.example";
        o.Database.PasswordFile = "/caminho/secreto.pw";
        var r = new AdminApiOptionsValidator().Validate(null, o);
        Assert.True(r.Failed);
        Assert.DoesNotContain("segredo-no-issuer", string.Join('|', r.Failures!));
        Assert.DoesNotContain("secreto", string.Join('|', r.Failures!));
    }

    // ---------- util ----------

    private static void AssertSanitized(string body)
    {
        foreach (var forbidden in new[] { "Exception", "   at ", "Npgsql", "SELECT ", "identity.", "StackTrace", "password", "Host=", "Stack" })
            Assert.DoesNotContain(forbidden, body, StringComparison.OrdinalIgnoreCase);
        var j = JsonDocument.Parse(body).RootElement;
        Assert.True(j.TryGetProperty("status", out _));
        Assert.True(j.TryGetProperty("title", out _));
    }

    private async Task<long> Scalar(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    private async Task<string[]> Strings(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await using var r = await cmd.ExecuteReaderAsync();
        var list = new List<string>();
        while (await r.ReadAsync()) list.Add(r.GetString(0));
        return list.ToArray();
    }
}
