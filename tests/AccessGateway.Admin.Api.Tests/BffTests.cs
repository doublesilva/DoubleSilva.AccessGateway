using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AccessGateway.Web.Bff;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

internal sealed class BffFactory : WebApplicationFactory<BffMarker>
{
    private readonly Dictionary<string, string?> _config;

    private readonly Action<IServiceCollection> _services;

    public BffFactory(Dictionary<string, string?> config, Action<IServiceCollection> services)
    {
        _config = config;
        _services = services;
    }

    public CaptureLoggerProvider Logs { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseContentRoot(AppContext.BaseDirectory);
        builder.UseEnvironment("Production");
        builder.ConfigureAppConfiguration(c => c.AddInMemoryCollection(_config));
        builder.ConfigureLogging(l => l.AddProvider(Logs));
        builder.ConfigureTestServices(s =>
        {
            s.Configure<OpenIdConnectOptions>(BffApp.OidcScheme, o => o.BackchannelHttpHandler = new AutheliaForwardingHandler()); // metadados, JWKS e troca do code no Authelia do laboratório
            _services(s);
        });
    }
}

/// <summary>Jarro de cookies mínimo: o navegador de mentira guarda exatamente o que o servidor mandou.</summary>
internal sealed class Jar
{
    public Dictionary<string, string> Cookies { get; } = new();

    public List<string> Raw { get; } = [];

    public void Absorb(HttpResponseMessage r)
    {
        if (!r.Headers.TryGetValues("Set-Cookie", out var values)) return;
        foreach (var raw in values)
        {
            Raw.Add(raw);
            var first = raw.Split(';')[0];
            var i = first.IndexOf('=');
            var (name, value) = (first[..i], first[(i + 1)..]);
            var expired = Regex.IsMatch(raw, @"expires=[^;]*1970", RegexOptions.IgnoreCase) || raw.Contains("max-age=0", StringComparison.OrdinalIgnoreCase);
            if (value.Length == 0 || expired) Cookies.Remove(name);
            else Cookies[name] = value;
        }
    }

    public string Header => string.Join("; ", Cookies.Select(c => $"{c.Key}={c.Value}"));

    public string? Session => Cookies.TryGetValue("__Host-agw.session", out var v) ? v : null;
}

/// <summary>T09.8.1 — BFF do portal administrativo: OIDC (Authorization Code + PKCE) contra o Authelia descartável, sessão por cookie, CSRF e encaminhamento à Admin API real.</summary>
[Collection("api-lab")]
public class BffTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private const string Host = "https://admin.example.test";

    private static int _seq = 7000;

    private static string? _webRoot;

    private static string WebRoot()
    {
        if (_webRoot is not null) return _webRoot;
        var dir = Directory.CreateTempSubdirectory("bffweb").FullName;
        File.WriteAllText(System.IO.Path.Combine(dir, "index.html"), "<!doctype html><html><head><title>Portal</title></head><body><div id=\"root\"></div></body></html>");
        Directory.CreateDirectory(System.IO.Path.Combine(dir, "assets"));
        File.WriteAllText(System.IO.Path.Combine(dir, "assets", "app.js"), "console.log(1)");
        return _webRoot = dir;
    }

    private static Dictionary<string, string?> Config(string? webRoot = null) => new()
    {
        ["Bff:Authority"] = LabEnv.Issuer,
        ["Bff:MetadataAddress"] = LabEnv.AutheliaUrl.TrimEnd('/') + "/.well-known/openid-configuration",
        ["Bff:RequireHttpsMetadata"] = "false",
        ["Bff:AllowInsecureMetadata"] = "true", // rede interna do laboratório
        ["Bff:ClientId"] = "gateway-admin-bff",
        ["Bff:ClientSecretFile"] = LabEnv.Secret("LAB_BFF_SECRET_FILE"),
        ["Bff:AdminApiBaseUrl"] = "http://admin-api.test",
        ["Bff:PublicBaseUrl"] = "https://admin.example.test",
        ["Bff:WebRoot"] = webRoot ?? WebRoot(),
    };

    private BffFactory NewBff(ApiFactory api, Dictionary<string, string?>? cfg = null, Func<HttpMessageHandler>? upstream = null)
        => new(cfg ?? Config(), s => s.AddHttpClient(BffApp.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => upstream?.Invoke() ?? api.Server.CreateHandler()));

    private static HttpClient Browser(BffFactory bff) => bff.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri(Host), AllowAutoRedirect = false, HandleCookies = false });

    private static async Task<HttpResponseMessage> Send(HttpClient c, HttpMethod m, string path, Jar? jar = null, object? body = null, Action<HttpRequestMessage>? tweak = null)
    {
        var r = new HttpRequestMessage(m, path);
        if (jar is { Cookies.Count: > 0 }) r.Headers.Add("Cookie", jar.Header);
        if (body is not null) r.Content = new StringContent(body as string ?? JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        tweak?.Invoke(r);
        var res = await c.SendAsync(r);
        jar?.Absorb(res);
        return res;
    }

    private static string Loc(HttpResponseMessage r) => r.Headers.Location!.IsAbsoluteUri ? r.Headers.Location.PathAndQuery : r.Headers.Location.OriginalString;

    /// <summary>Passos do navegador: /bff/login → Authelia (primeiro fator + autorização) → /bff/callback. Devolve a resposta do callback.</summary>
    private static async Task<HttpResponseMessage> Login(HttpClient bff, Jar jar, string user, string password, Func<string, string>? tamperCallback = null, string returnUrl = "/admin/usuarios")
    {
        var start = await Send(bff, HttpMethod.Get, $"/bff/login?returnUrl={Uri.EscapeDataString(returnUrl)}", jar);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var authorize = start.Headers.Location!;
        Assert.StartsWith(LabEnv.Issuer, authorize.ToString());
        var q = authorize.Query;
        // com PAR (pushed authorization request, usado quando o Authelia o anuncia) os parâmetros — inclusive PKCE, state e nonce — vão pelo canal do servidor e só o request_uri passa pelo navegador
        if (q.Contains("request_uri=")) Assert.DoesNotContain("code_challenge", q);
        else
        {
            Assert.Contains("response_type=code", q);
            Assert.Contains("code_challenge_method=S256", q);
            Assert.Contains("code_challenge=", q);
            Assert.Contains("state=", q);
            Assert.Contains("nonce=", q);
        }

        Assert.Contains("client_id=gateway-admin-bff", q);
        Assert.DoesNotContain("client_secret", q);

        using var auth = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { BaseAddress = new Uri(LabEnv.AutheliaUrl), Timeout = TimeSpan.FromSeconds(30) };
        HttpRequestMessage Req(HttpMethod m, string path, string? cookie = null)
        {
            var r = new HttpRequestMessage(m, path);
            r.Headers.Add("X-Forwarded-Proto", "https");
            r.Headers.Add("X-Forwarded-Host", "auth.example.test");
            r.Headers.Add("X-Forwarded-For", "192.0.2.10");
            if (cookie is not null) r.Headers.Add("Cookie", cookie);
            return r;
        }

        string autheliaCookie;
        using (var first = Req(HttpMethod.Post, "/api/firstfactor"))
        {
            first.Content = new StringContent(JsonSerializer.Serialize(new { username = user, password, keepMeLoggedIn = false }), Encoding.UTF8, "application/json");
            using var res = await auth.SendAsync(first);
            Assert.True(res.IsSuccessStatusCode, "primeiro fator recusado");
            autheliaCookie = string.Join("; ", res.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]));
        }

        using var az = Req(HttpMethod.Get, authorize.PathAndQuery, autheliaCookie);
        using var ares = await auth.SendAsync(az);
        var location = ares.Headers.Location?.ToString() ?? "";
        Assert.StartsWith($"{Host}/bff/callback?", location);
        var callback = new Uri(location).PathAndQuery;
        return await Send(bff, HttpMethod.Get, tamperCallback?.Invoke(callback) ?? callback, jar);
    }

    private static async Task<(Jar Jar, string Csrf)> SignedIn(HttpClient bff, string user = "gateway-admin", string? pw = null)
    {
        var jar = new Jar();
        var cb = await Login(bff, jar, user, pw ?? LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"));
        Assert.Equal(HttpStatusCode.Redirect, cb.StatusCode);
        Assert.Equal("/admin/usuarios", Loc(cb));
        Assert.NotNull(jar.Session);
        var me = await Send(bff, HttpMethod.Get, "/bff/user", jar);
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        return (jar, JsonDocument.Parse(await me.Content.ReadAsStringAsync()).RootElement.GetProperty("csrfToken").GetString()!);
    }

    private static Action<HttpRequestMessage> Csrf(string token) => r => r.Headers.Add("X-CSRF-Token", token);

    private async Task<long> Count(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    // ---------- OIDC e sessão ----------

    [LabFact]
    public async Task Login_pelo_Authelia_cria_sessao_por_cookie_seguro_e_nenhum_token_chega_ao_navegador()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var jar = new Jar();
        var cb = await Login(browser, jar, "gateway-admin", LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"));
        Assert.Equal((HttpStatusCode.Redirect, "/admin/usuarios"), (cb.StatusCode, Loc(cb)));
        var session = jar.Raw.Single(c => c.StartsWith("__Host-agw.session=", StringComparison.Ordinal));
        Assert.Contains("httponly", session, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", session, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", session, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", session, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("domain=", session, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, bff.Services.GetRequiredService<MemorySessionStore>().Count); // o ticket (com o access token) fica no SERVIDOR
        Assert.StartsWith("CfDJ", jar.Session!); // o cookie é só um ponteiro protegido (Data Protection), pequeno, sem JWT
        Assert.True(jar.Session!.Length < 400, $"cookie grande demais: {jar.Session!.Length}");
        foreach (var raw in jar.Raw) Assert.DoesNotContain("eyJ", raw); // nenhum JWT em cookie algum
        var me = await Send(browser, HttpMethod.Get, "/bff/user", jar);
        var body = await me.Content.ReadAsStringAsync();
        var j = JsonDocument.Parse(body).RootElement;
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        Assert.True(j.GetProperty("authenticated").GetBoolean());
        Assert.False(string.IsNullOrWhiteSpace(j.GetProperty("name").GetString()));
        Assert.DoesNotContain("eyJ", body);
        Assert.DoesNotContain("access_token", body);
        Assert.Matches("^[A-Za-z0-9_-]{43}$", j.GetProperty("csrfToken").GetString()!);
        Assert.Contains("no-store", me.Headers.CacheControl!.ToString());
        Assert.Equal("nosniff", me.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Contains("default-src 'self'", me.Headers.GetValues("Content-Security-Policy").Single());
    }

    [LabFact]
    public async Task Callback_invalido_nunca_cria_sessao_e_o_retorno_externo_e_ignorado()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var pw = LabEnv.Secret("LAB_GATEWAY_ADMIN_PW");
        foreach (var (name, tamper) in new (string, Func<string, string>)[]
                 {
                     ("state adulterado", p => Regex.Replace(p, "state=[^&]+", "state=adulterado")),
                     ("sem state", p => Regex.Replace(p, "&state=[^&]+", "")),
                     ("code adulterado", p => Regex.Replace(p, "code=[^&]+", "code=invalido")),
                     ("erro do provedor", _ => "/bff/callback?error=access_denied&state=x"),
                 })
        {
            var jar = new Jar();
            var cb = await Login(browser, jar, "gateway-admin", pw, tamper);
            Assert.True(cb.StatusCode == HttpStatusCode.Redirect && Loc(cb) == "/admin/login-falhou", $"{name}: {(int)cb.StatusCode} {cb.Headers.Location}");
            Assert.Null(jar.Session);
            Assert.DoesNotContain("code=", cb.Headers.Location!.ToString());
        }

        // sem os cookies de correlação/nonce do início do fluxo (callback "solto"): recusado
        var start = await Send(browser, HttpMethod.Get, "/bff/login");
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var loose = await Send(browser, HttpMethod.Get, "/bff/callback?code=abc&state=def");
        Assert.Equal("/admin/login-falhou", Loc(loose));

        // o mesmo callback (code já usado) não vale duas vezes
        var jar2 = new Jar();
        string? used = null;
        var first = await Login(browser, jar2, "gateway-admin", pw, p => used = p);
        Assert.NotNull(jar2.Session);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        var replay = await Send(browser, HttpMethod.Get, used!, new Jar());
        Assert.Equal("/admin/login-falhou", Loc(replay));

        // returnUrl externo vira a página padrão
        var jar3 = new Jar();
        var cb3 = await Login(browser, jar3, "gateway-admin", pw, returnUrl: "https://evil.example/roubar");
        Assert.Equal("/admin/usuarios", Loc(cb3));
        var jar4 = new Jar();
        var cb4 = await Login(browser, jar4, "gateway-admin", pw, returnUrl: "//evil.example");
        Assert.Equal("/admin/usuarios", Loc(cb4));
        var jar5 = new Jar();
        var cb5 = await Login(browser, jar5, "gateway-admin", pw, returnUrl: "/admin/usuarios/novo");
        Assert.Equal("/admin/usuarios/novo", Loc(cb5));
    }

    [LabFact]
    public async Task Usuario_autenticado_sem_gateway_admin_recebe_acesso_negado_e_nenhuma_sessao()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var jar = new Jar();
        var cb = await Login(browser, jar, "family-owner", LabEnv.Secret("LAB_FAMILY_OWNER_PW"));
        Assert.Equal((HttpStatusCode.Redirect, "/admin/acesso-negado"), (cb.StatusCode, Loc(cb)));
        Assert.Null(jar.Session);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, HttpMethod.Get, "/bff/user", jar)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, HttpMethod.Get, "/api/admin/users", jar)).StatusCode);
    }

    [LabFact]
    public async Task Acesso_anonimo_a_area_administrativa_e_negado_e_a_pagina_do_convite_continua_publica()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var user = await Send(browser, HttpMethod.Get, "/bff/user");
        Assert.Equal(HttpStatusCode.Unauthorized, user.StatusCode);
        Assert.False(JsonDocument.Parse(await user.Content.ReadAsStringAsync()).RootElement.GetProperty("authenticated").GetBoolean());
        foreach (var (m, p) in new[] { (HttpMethod.Get, "/api/admin/users"), (HttpMethod.Get, $"/api/admin/users/{Guid.NewGuid()}"), (HttpMethod.Post, "/api/admin/users"), (HttpMethod.Put, $"/api/admin/users/{Guid.NewGuid()}"), (HttpMethod.Post, $"/api/admin/users/{Guid.NewGuid()}/activate") })
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, m, p, body: "{}")).StatusCode);
        // a rota pública e os ativos estáticos não exigem sessão; a SPA (index.html) atende as rotas do React
        foreach (var p in new[] { "/convite", "/admin/usuarios", "/admin/acesso-negado" })
        {
            var page = await Send(browser, HttpMethod.Get, p);
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            Assert.Contains("id=\"root\"", await page.Content.ReadAsStringAsync());
            Assert.Contains("no-store", page.Headers.CacheControl!.ToString());
        }

        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/assets/app.js")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(browser, HttpMethod.Get, "/assets/inexistente.js")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(browser, HttpMethod.Get, "/bff/qualquer")).StatusCode);
    }

    [LabFact]
    public async Task Logout_encerra_a_sessao_no_servidor_e_o_cookie_antigo_deixa_de_valer()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var (jar, csrf) = await SignedIn(browser);
        var old = jar.Session!;
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(browser, HttpMethod.Post, "/bff/logout", jar)).StatusCode); // sem o token CSRF, nada acontece
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/bff/user", jar)).StatusCode);
        var out1 = await Send(browser, HttpMethod.Post, "/bff/logout", jar, tweak: Csrf(csrf));
        Assert.Equal(HttpStatusCode.NoContent, out1.StatusCode);
        Assert.Null(jar.Session);
        var stolen = new Jar();
        stolen.Cookies["__Host-agw.session"] = old; // quem tivesse copiado o cookie
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, HttpMethod.Get, "/bff/user", stolen)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, HttpMethod.Get, "/api/admin/users", stolen)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await Send(browser, HttpMethod.Post, "/bff/logout", new Jar())).StatusCode); // idempotente
    }

    [LabFact]
    public async Task Encerrar_o_login_unico_leva_so_ao_Authelia_configurado_e_ignora_destinos_da_requisicao()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        foreach (var query in new[] { "", "?rd=https://evil.example.test", "?returnUrl=//evil.example.test" })
        {
            var r = await Send(browser, HttpMethod.Get, "/bff/logout/authelia" + query);
            Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
            var expected = Config()["Bff:PublicBaseUrl"]!.TrimEnd('/') + "/";
            Assert.Equal($"{Config()["Bff:Authority"]!.TrimEnd('/')}/logout?rd={Uri.EscapeDataString(expected)}", r.Headers.Location!.OriginalString);
        }
    }

    // ---------- encaminhamento e CSRF ----------

    [LabFact]
    public async Task Sessao_encaminha_a_listagem_com_o_token_do_servidor_e_so_o_caminho_de_usuarios()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var (jar, _) = await SignedIn(browser);
        var list = await Send(browser, HttpMethod.Get, "/api/admin/users?search=maria&pageSize=5&sortBy=username", jar);
        Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        var body = await list.Content.ReadAsStringAsync();
        var j = JsonDocument.Parse(body).RootElement;
        Assert.Contains(j.GetProperty("items").EnumerateArray(), i => i.GetProperty("username").GetString() == "maria.souza");
        Assert.DoesNotContain(ApiLab.SeededCpf, body);
        Assert.DoesNotContain("cpf", body, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("no-store", list.Headers.CacheControl!.ToString());
        var one = await Send(browser, HttpMethod.Get, $"/api/admin/users/{f.Lab.PersonId}", jar);
        Assert.Equal(HttpStatusCode.OK, one.StatusCode);
        var prov = await Send(browser, HttpMethod.Get, $"/api/admin/users/{f.Lab.PersonId}/provisioning", jar);
        Assert.Equal(HttpStatusCode.OK, prov.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(browser, HttpMethod.Get, "/api/admin/users?status=Qualquer", jar)).StatusCode); // erro da API repassado como está
        // nada além de /api/admin/users é encaminhado (nem convites, nem auditoria, nem as rotas públicas)
        foreach (var p in new[] { "/api/admin/audit-events/abc", "/api/admin/invitations/abc/revoke", "/api/admin/invitations/extra", "/api/invitations/accept", "/api/qualquer" })
            Assert.Equal(HttpStatusCode.NotFound, (await Send(browser, HttpMethod.Get, p, jar)).StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await Send(browser, HttpMethod.Delete, $"/api/admin/users/{f.Lab.PersonId}", jar, tweak: r => r.Headers.Add("X-CSRF-Token", "x"))).StatusCode);
    }

    [LabFact]
    public async Task Comandos_sem_token_CSRF_com_token_errado_ou_de_outra_origem_sao_recusados_antes_da_API()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var (jar, csrf) = await SignedIn(browser);
        var before = await Count("SELECT count(*) FROM identity.identities");
        var username = $"bff.csrf{Interlocked.Increment(ref _seq)}";
        object Body() => new { username, fullName = "Pessoa Csrf Silva", email = $"{username}@example.test", cpf = AdminApiCreateTests.Cpf() };
        void Key(HttpRequestMessage r) => r.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString());
        var attempts = new (string Name, Action<HttpRequestMessage> Tweak)[]
        {
            ("sem token", Key),
            ("token errado", r => { Key(r); r.Headers.Add("X-CSRF-Token", "errado"); }),
            ("token vazio", r => { Key(r); r.Headers.TryAddWithoutValidation("X-CSRF-Token", ""); }),
            ("token duplicado", r => { Key(r); r.Headers.Add("X-CSRF-Token", [csrf, csrf]); }),
            ("outra origem", r => { Key(r); Csrf(csrf)(r); r.Headers.Add("Origin", "https://evil.example"); }),
            ("cross-site", r => { Key(r); Csrf(csrf)(r); r.Headers.Add("Sec-Fetch-Site", "cross-site"); }),
        };
        foreach (var (name, tweak) in attempts)
        {
            foreach (var (m, p) in new[] { (HttpMethod.Post, "/api/admin/users"), (HttpMethod.Put, $"/api/admin/users/{f.Lab.PersonId}"), (HttpMethod.Post, $"/api/admin/users/{f.Lab.PersonId}/activate") })
            {
                var r = await Send(browser, m, p, jar, Body(), tweak);
                Assert.True(r.StatusCode == HttpStatusCode.Forbidden, $"{name} {m} {p}: {(int)r.StatusCode}");
                Assert.Contains("csrf-failed", await r.Content.ReadAsStringAsync());
            }
        }

        Assert.Equal(before, await Count("SELECT count(*) FROM identity.identities")); // a API não foi tocada
        var ok = await Send(browser, HttpMethod.Post, "/api/admin/users", jar, Body(), r => { Key(r); Csrf(csrf)(r); r.Headers.Add("Origin", Host); r.Headers.Add("Sec-Fetch-Site", "same-origin"); });
        Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        Assert.Equal(before + 1, await Count("SELECT count(*) FROM identity.identities"));
        // GET não exige CSRF (não altera nada)
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/admin/users", jar)).StatusCode);
    }

    [LabFact]
    public async Task Cadastro_edicao_e_status_atravessam_o_BFF_com_idempotencia_e_versao_preservadas()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var (jar, csrf) = await SignedIn(browser);
        var username = $"bff.ok{Interlocked.Increment(ref _seq)}";
        var key = Guid.NewGuid().ToString();
        object Body() => new { username, fullName = "Pessoa Via Bff", email = $"{username}@example.test", cpf = AdminApiCreateTests.Cpf() };
        Action<HttpRequestMessage> Cmd(string? idem = null) => r => { Csrf(csrf)(r); if (idem is not null) r.Headers.Add("Idempotency-Key", idem); };
        var cpf = AdminApiCreateTests.Cpf();
        var payload = new { username, fullName = "Pessoa Via Bff", email = $"{username}@example.test", cpf };
        var created = await Send(browser, HttpMethod.Post, "/api/admin/users", jar, payload, Cmd(key));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var id = JsonDocument.Parse(await created.Content.ReadAsStringAsync()).RootElement.GetProperty("personId").GetGuid();
        var replay = await Send(browser, HttpMethod.Post, "/api/admin/users", jar, payload, Cmd(key)); // reenvio com a MESMA chave e o mesmo conteúdo
        Assert.Equal(HttpStatusCode.Created, replay.StatusCode);
        Assert.Equal("true", replay.Headers.GetValues("Idempotent-Replayed").Single());
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.identities WHERE username = '{username}'"));
        var put = await Send(browser, HttpMethod.Put, $"/api/admin/users/{id}", jar, new { fullName = "Pessoa Editada Bff", expectedVersion = 1 }, Cmd());
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);
        var stale = await Send(browser, HttpMethod.Put, $"/api/admin/users/{id}", jar, new { fullName = "Outra Edicao", expectedVersion = 1 }, Cmd());
        Assert.Equal(HttpStatusCode.Conflict, stale.StatusCode);
        Assert.Contains("version-conflict", await stale.Content.ReadAsStringAsync());
        var act = await Send(browser, HttpMethod.Post, $"/api/admin/users/{id}/activate", jar, new { expectedVersion = 2 }, Cmd());
        Assert.Equal(HttpStatusCode.OK, act.StatusCode);
        Assert.Equal("Active", JsonDocument.Parse(await act.Content.ReadAsStringAsync()).RootElement.GetProperty("status").GetString());
        _ = Body();
    }

    // ---------- falhas, limites, vazamentos, configuração ----------

    [LabFact]
    public async Task Limite_da_API_e_repassado_com_Retry_After_e_falha_a_montante_vira_503_sem_detalhes()
    {
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:ReadPermitLimit"] = "2";
        await using var limited = f.Lab.Factory(cfg);
        await using var bff = NewBff(limited);
        using var browser = Browser(bff);
        var (jar, csrf) = await SignedIn(browser);
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/admin/users", jar)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/admin/users", jar)).StatusCode);
        var blocked = await Send(browser, HttpMethod.Get, "/api/admin/users", jar);
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.StatusCode);
        Assert.NotNull(blocked.Headers.RetryAfter);

        await using var api = f.Lab.Factory();
        await using var down = NewBff(api, upstream: () => new ThrowingHandler());
        using var b2 = Browser(down);
        var (jar2, csrf2) = await SignedIn(b2);
        var get = await Send(b2, HttpMethod.Get, "/api/admin/users", jar2);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, get.StatusCode);
        Assert.Contains("\"outcome\":\"notApplicable\"", await get.Content.ReadAsStringAsync());
        var post = await Send(b2, HttpMethod.Post, "/api/admin/users", jar2, new { x = 1 }, r => { Csrf(csrf2)(r); r.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString()); });
        var text = await post.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.ServiceUnavailable, post.StatusCode);
        Assert.Contains("outcome-unknown", text); // comando enviado sem resposta: resultado desconhecido
        Assert.DoesNotContain("Exception", text);
        Assert.DoesNotContain("admin-api.test", text);
        _ = csrf;
    }

    // ---------- Meu Perfil (T09.10.8) ----------

    private static string ProfileToken(string subject, string client = LabEnv.ProfileCpfClient, Action<Microsoft.IdentityModel.Tokens.SecurityTokenDescriptor>? tweak = null, string typ = "at+jwt")
        => Forge.Token(d =>
        {
            d.Audience = LabEnv.ProfileAudience;
            d.Claims["sub"] = subject;
            d.Claims["client_id"] = client;
            d.Claims.Remove("groups");
            tweak?.Invoke(d);
        }, typ: typ);

    [LabFact]
    public async Task Bearer_de_integracao_consulta_so_o_proprio_cpf_sem_cookie_e_sem_expor_a_API_administrativa()
    {
        await using var api = f.Lab.Factory();
        using var direct = api.CreateClient();
        var subject = "bff-bearer-" + Guid.NewGuid().ToString("N");
        var cpf = AdminApiCreateTests.Cpf();
        using var register = Http.Req(HttpMethod.Put, "/api/me/cpf", ProfileToken(subject, LabEnv.ProfilePortalClient));
        register.Content = new StringContent(JsonSerializer.Serialize(new { cpf }), Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.Created, (await direct.SendAsync(register)).StatusCode);

        await using var bff = NewBff(api, ProfileConfig());
        using var integration = Browser(bff);
        var token = ProfileToken(subject);
        var read = await Send(integration, HttpMethod.Get, "/api/me", tweak: r =>
        {
            r.Headers.Authorization = new("Bearer", token);
            r.Headers.Add("X-Forwarded-User", "another-user");
            r.Headers.Add("Remote-User", "another-user");
        });
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        var json = JsonDocument.Parse(await read.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal(subject, json.GetProperty("subject").GetString());
        Assert.Equal(LabEnv.Issuer, json.GetProperty("issuer").GetString());
        Assert.True(json.GetProperty("cpfRegistered").GetBoolean());
        Assert.Equal(cpf, json.GetProperty("cpf").GetString()); // resposta servidor-servidor, não a resposta /api/me do Saldo360 ao navegador
        Assert.Contains("no-store", read.Headers.CacheControl!.ToString());
        Assert.Contains("Authorization", read.Headers.Vary);
        Assert.False(read.Headers.Contains("Set-Cookie"));
        Assert.Equal(0, bff.Services.GetRequiredService<MemorySessionStore>().Count);

        var other = await Send(integration, HttpMethod.Get, "/api/me", tweak: r => r.Headers.Authorization = new("Bearer", ProfileToken("other-" + subject)));
        var otherJson = JsonDocument.Parse(await other.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal(HttpStatusCode.OK, other.StatusCode);
        Assert.False(otherJson.GetProperty("cpfRegistered").GetBoolean());
        Assert.False(otherJson.TryGetProperty("cpf", out _));
        foreach (var path in new[] { "/api/me?subject=" + subject, "/api/me?personId=" + Guid.NewGuid() })
            Assert.Equal(HttpStatusCode.BadRequest, (await Send(integration, HttpMethod.Get, path, tweak: r => r.Headers.Authorization = new("Bearer", token))).StatusCode);
        foreach (var path in new[] { "/api/admin/users", "/api/admin/invitations", "/api/admin/audit-events" })
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(integration, HttpMethod.Get, path, tweak: r => r.Headers.Authorization = new("Bearer", token))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(integration, HttpMethod.Put, "/api/me/cpf", body: new { cpf }, tweak: r => r.Headers.Authorization = new("Bearer", token))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(integration, HttpMethod.Get, "/api/me/another-user", tweak: r => r.Headers.Authorization = new("Bearer", token))).StatusCode);
        var logs = string.Join('\n', bff.Logs.Lines.Concat(api.Logs.Lines));
        foreach (var secret in new[] { cpf, token, subject, "another-user" }) Assert.DoesNotContain(secret, logs);
        Assert.Contains("profile-forward stage=ApiResponse status=200", logs);
    }

    [LabFact]
    public async Task Bearer_invalido_e_recusado_pela_API_sem_fallback_para_o_cookie_valido()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api, ProfileConfig());
        using var browser = Browser(bff);
        var (jar, _) = await SignedIn(browser);
        var subject = "rejected-" + Guid.NewGuid().ToString("N");
        var invalid = new (string Token, HttpStatusCode Status)[]
        {
            (ProfileToken(subject, tweak: d => d.Audience = LabEnv.Audience), HttpStatusCode.Unauthorized),
            (ProfileToken(subject, tweak: d => d.Issuer = "https://untrusted.example.test"), HttpStatusCode.Unauthorized),
            (ProfileToken(subject, tweak: d => { d.IssuedAt = DateTime.UtcNow.AddHours(-2); d.NotBefore = d.IssuedAt; d.Expires = DateTime.UtcNow.AddHours(-1); }), HttpStatusCode.Unauthorized),
            (ProfileToken(subject, typ: "JWT"), HttpStatusCode.Unauthorized),
            (ProfileToken(subject, tweak: d => d.Claims.Remove("sub")), HttpStatusCode.Forbidden),
            ("invalid-token", HttpStatusCode.Unauthorized),
        };
        foreach (var (token, expected) in invalid)
        {
            var result = await Send(browser, HttpMethod.Get, "/api/me", jar, tweak: r => r.Headers.Authorization = new("Bearer", token));
            Assert.Equal(expected, result.StatusCode);
            Assert.False(result.Headers.Contains("Set-Cookie"));
        }
        using var foreign = System.Security.Cryptography.RSA.Create(2048);
        var forged = Forge.Token(d => { d.Audience = LabEnv.ProfileAudience; d.Claims["client_id"] = LabEnv.ProfileCpfClient; }, foreign);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, HttpMethod.Get, "/api/me", jar, tweak: r => r.Headers.Authorization = new("Bearer", forged))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/bff/user", jar)).StatusCode); // não encerra sessão independente
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/admin/users", jar)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/me", jar)).StatusCode); // cookie antigo continua funcionando
        Assert.Contains(bff.Logs.Lines, l => l.Contains("profile-forward stage=ApiResponse status=401"));
        foreach (var token in invalid.Select(x => x.Token).Append(forged)) Assert.DoesNotContain(bff.Logs.Lines, l => l.Contains(token));
    }

    [LabFact]
    public async Task Bearer_sem_concessao_ou_com_clientes_contraditorios_nao_obtem_cpf()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api, ProfileConfig());
        using var client = Browser(bff);
        var subject = "grant-" + Guid.NewGuid().ToString("N");
        foreach (var token in new[]
        {
            ProfileToken(subject, LabEnv.OtherConsumerClient),
            ProfileToken(subject, tweak: d => d.Claims["azp"] = LabEnv.OtherConsumerClient),
            ProfileToken(subject, tweak: d => d.Claims["client_id"] = new[] { LabEnv.ProfileCpfClient, LabEnv.OtherConsumerClient }),
            ProfileToken(subject, tweak: d => d.Claims.Remove("client_id")),
        })
            Assert.Equal(HttpStatusCode.Forbidden, (await Send(client, HttpMethod.Get, "/api/me", tweak: r => r.Headers.Authorization = new("Bearer", token))).StatusCode);
        var basic = await Send(client, HttpMethod.Get, "/api/me", tweak: r => r.Headers.Authorization = new("Bearer", ProfileToken(subject, LabEnv.ProfileBasicClient)));
        Assert.Equal(HttpStatusCode.OK, basic.StatusCode); // sem grant cpf, não revela nem o cadastro
        var body = JsonDocument.Parse(await basic.Content.ReadAsStringAsync()).RootElement;
        Assert.False(body.TryGetProperty("cpf", out _));
        Assert.False(body.TryGetProperty("cpfRegistered", out _));
        foreach (var token in new[]
        {
            ProfileToken(subject, tweak: d => d.Claims["azp"] = LabEnv.ProfileCpfClient),
            ProfileToken(subject, tweak: d => { d.Claims.Remove("client_id"); d.Claims["azp"] = LabEnv.ProfileCpfClient; }),
        })
            Assert.Equal(HttpStatusCode.OK, (await Send(client, HttpMethod.Get, "/api/me", tweak: r => r.Headers.Authorization = new("Bearer", token))).StatusCode);
    }

    [LabFact]
    public async Task Roteamento_Bearer_e_fechado_sem_encaminhar_cookies_identidade_query_ou_metodos_de_escrita()
    {
        await using var api = f.Lab.Factory();
        var upstream = new RecordingHandler();
        await using var bff = NewBff(api, ProfileConfig(), () => upstream);
        using var client = Browser(bff);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(client, HttpMethod.Get, "/api/me")).StatusCode);
        foreach (var auth in new[] { "", "Basic abc", "Bearer", "Bearer a,b", "Bearer a b", "Bearer " + new string('x', 16385) })
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(client, HttpMethod.Get, "/api/me", tweak: r => r.Headers.TryAddWithoutValidation("Authorization", auth))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(client, HttpMethod.Get, "/api/me", tweak: r => r.Headers.TryAddWithoutValidation("Authorization", new[] { "Bearer a", "Bearer b" }))).StatusCode);
        foreach (var method in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete, HttpMethod.Head })
            Assert.Equal(HttpStatusCode.MethodNotAllowed, (await Send(client, method, "/api/me", tweak: r => r.Headers.Authorization = new("Bearer", "synthetic"))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(client, HttpMethod.Get, "/api/me?subject=sensitive", tweak: r => r.Headers.Authorization = new("Bearer", "synthetic"))).StatusCode);
        Assert.Empty(upstream.Calls); // rejeições anteriores ao endpoint da API
        var success = await Send(client, HttpMethod.Get, "/api/me", tweak: r =>
        {
            r.Headers.Authorization = new("Bearer", "synthetic");
            r.Headers.Add("Cookie", "foreign=synthetic-cookie");
            r.Headers.Add("Remote-User", "foreign-user");
        });
        Assert.Equal(HttpStatusCode.OK, success.StatusCode);
        Assert.Single(upstream.Calls);
        Assert.Equal((HttpMethod.Get, "/api/me", "Bearer synthetic", ""), upstream.Calls[0]);
        Assert.DoesNotContain(upstream.Headers, h => h is "Cookie" or "Remote-User" or "X-Forwarded-User");
        Assert.DoesNotContain(bff.Logs.Lines, l => l.Contains("sensitive") || l.Contains("synthetic-cookie"));
        await using var disabled = NewBff(api, upstream: () => new RecordingHandler());
        using var disabledClient = Browser(disabled);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(disabledClient, HttpMethod.Get, "/api/me", tweak: r => r.Headers.Authorization = new("Bearer", "synthetic"))).StatusCode);
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<(HttpMethod Method, string Path, string? Auth, string Body)> Calls { get; } = [];
        public List<string> Headers { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            lock (Calls) Calls.Add((request.Method, request.RequestUri!.PathAndQuery, request.Headers.Authorization?.ToString(), body));
            lock (Headers) Headers.AddRange(request.Headers.Select(h => h.Key));
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"ok\":true}", Encoding.UTF8, "application/json") };
        }
    }

    private static Dictionary<string, string?> ProfileConfig()
    {
        var c = Config();
        c["Bff:ProfileEnabled"] = "true";
        return c;
    }

    [LabFact]
    public async Task Sem_ProfileEnabled_nada_muda_e_as_rotas_de_perfil_nao_existem()
    {
        await using var api = f.Lab.Factory();
        var upstream = new RecordingHandler();
        await using var bff = NewBff(api, upstream: () => upstream);
        using var browser = Browser(bff);
        var (jar, csrf) = await SignedIn(browser); // administrador
        Assert.Equal(HttpStatusCode.NotFound, (await Send(browser, HttpMethod.Get, "/api/me", jar)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(browser, HttpMethod.Put, "/api/me/cpf", jar, new { cpf = "x" }, Csrf(csrf))).StatusCode);
        Assert.Empty(upstream.Calls);
        var me = JsonDocument.Parse(await (await Send(browser, HttpMethod.Get, "/bff/user", jar)).Content.ReadAsStringAsync()).RootElement;
        Assert.True(me.GetProperty("isAdmin").GetBoolean());

        var jar2 = new Jar(); // quem não é administrador continua sem sessão
        var cb = await Login(browser, jar2, "family-owner", LabEnv.Secret("LAB_FAMILY_OWNER_PW"));
        Assert.Equal((HttpStatusCode.Redirect, "/admin/acesso-negado"), (cb.StatusCode, Loc(cb)));
        Assert.Null(jar2.Session);
    }

    [LabFact]
    public async Task Com_ProfileEnabled_usuario_comum_tem_sessao_so_para_o_proprio_perfil()
    {
        await using var api = f.Lab.Factory();
        var upstream = new RecordingHandler();
        await using var bff = NewBff(api, ProfileConfig(), () => upstream);
        using var browser = Browser(bff);
        var jar = new Jar();
        var cb = await Login(browser, jar, "family-owner", LabEnv.Secret("LAB_FAMILY_OWNER_PW"), returnUrl: "/perfil");
        Assert.Equal((HttpStatusCode.Redirect, "/perfil"), (cb.StatusCode, Loc(cb))); // volta ao Meu Perfil
        Assert.NotNull(jar.Session);
        var meRes = await Send(browser, HttpMethod.Get, "/bff/user", jar);
        var me = JsonDocument.Parse(await meRes.Content.ReadAsStringAsync()).RootElement;
        Assert.False(me.GetProperty("isAdmin").GetBoolean());
        var csrf = me.GetProperty("csrfToken").GetString()!;

        // perfil: encaminhado com o token DO SERVIDOR (o navegador nunca o vê) e só GET /api/me e PUT /api/me/cpf
        var get = await Send(browser, HttpMethod.Get, "/api/me", jar);
        Assert.Equal(HttpStatusCode.OK, get.StatusCode);
        var put = await Send(browser, HttpMethod.Put, "/api/me/cpf", jar, "{\"cpf\":\"529.982.247-25\"}", Csrf(csrf));
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);
        Assert.Equal(2, upstream.Calls.Count);
        Assert.Equal((HttpMethod.Get, "/api/me"), (upstream.Calls[0].Method, upstream.Calls[0].Path));
        Assert.Equal((HttpMethod.Put, "/api/me/cpf", "{\"cpf\":\"529.982.247-25\"}"), (upstream.Calls[1].Method, upstream.Calls[1].Path, upstream.Calls[1].Body));
        Assert.All(upstream.Calls, c => Assert.StartsWith("Bearer ey", c.Auth));
        Assert.DoesNotContain("Bearer", jar.Header);

        // CSRF obrigatório no PUT; métodos e caminhos fora da lista fechada; nada administrativo
        var before = upstream.Calls.Count;
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(browser, HttpMethod.Put, "/api/me/cpf", jar, "{\"cpf\":\"x\"}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(browser, HttpMethod.Put, "/api/me/cpf", jar, "{\"cpf\":\"x\"}", Csrf("errado"))).StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await Send(browser, HttpMethod.Post, "/api/me", jar, new { }, Csrf(csrf))).StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await Send(browser, HttpMethod.Get, "/api/me/cpf", jar)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Send(browser, HttpMethod.Get, "/api/me/outra-coisa", jar)).StatusCode);
        foreach (var admin in new[] { "/api/admin/users", "/api/admin/users/" + Guid.NewGuid(), "/api/admin/invitations", "/api/admin/audit-events" })
            Assert.Equal(HttpStatusCode.Forbidden, (await Send(browser, HttpMethod.Get, admin, jar)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(browser, HttpMethod.Post, "/api/admin/users", jar, new { x = 1 }, r => { Csrf(csrf)(r); r.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString()); })).StatusCode);
        Assert.Equal(before, upstream.Calls.Count); // nada disso chegou à API

        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, HttpMethod.Get, "/api/me", new Jar())).StatusCode); // sem sessão
    }

    [LabFact]
    public async Task Com_ProfileEnabled_o_administrador_continua_administrando_e_tambem_tem_perfil()
    {
        await using var api = f.Lab.Factory();
        var upstream = new RecordingHandler();
        await using var bff = NewBff(api, ProfileConfig(), () => upstream);
        using var browser = Browser(bff);
        var (jar, _) = await SignedIn(browser);
        var me = JsonDocument.Parse(await (await Send(browser, HttpMethod.Get, "/bff/user", jar)).Content.ReadAsStringAsync()).RootElement;
        Assert.True(me.GetProperty("isAdmin").GetBoolean());
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/admin/users", jar)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/me", jar)).StatusCode);
        Assert.Equal(["/api/admin/users", "/api/me"], upstream.Calls.Select(c => c.Path).ToArray());
    }

    [LabFact]
    public async Task Com_token_REAL_do_Authelia_o_portal_cadastra_e_le_o_cpf_pela_API_e_cada_usuario_ve_so_o_seu()
    {
        // o BFF encaminha o access token que o Authelia emitiu para o cliente gateway-admin-bff (audiences administrativa e de perfil, com client_id): nada forjado
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api, ProfileConfig());
        using var browser = Browser(bff);
        var cpf = AdminApiCreateTests.Cpf();

        var jar = new Jar();
        Assert.Equal(HttpStatusCode.Redirect, (await Login(browser, jar, "family-owner", LabEnv.Secret("LAB_FAMILY_OWNER_PW"), returnUrl: "/perfil")).StatusCode);
        var csrf = JsonDocument.Parse(await (await Send(browser, HttpMethod.Get, "/bff/user", jar)).Content.ReadAsStringAsync()).RootElement.GetProperty("csrfToken").GetString()!;
        var before = await Send(browser, HttpMethod.Get, "/api/me", jar);
        Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        Assert.False(JsonDocument.Parse(await before.Content.ReadAsStringAsync()).RootElement.GetProperty("cpfRegistered").GetBoolean());
        var put = await Send(browser, HttpMethod.Put, "/api/me/cpf", jar, new { cpf }, Csrf(csrf));
        Assert.Equal(HttpStatusCode.Created, put.StatusCode);
        var after = JsonDocument.Parse(await (await Send(browser, HttpMethod.Get, "/api/me", jar)).Content.ReadAsStringAsync()).RootElement;
        Assert.Equal(cpf, after.GetProperty("cpf").GetString());
        Assert.Equal(LabEnv.Issuer, after.GetProperty("issuer").GetString());

        var admin = new Jar(); // outra pessoa (administrador): perfil próprio, vazio; e continua administrando
        Assert.Equal(HttpStatusCode.Redirect, (await Login(browser, admin, "gateway-admin", LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"), returnUrl: "/perfil")).StatusCode);
        var other = JsonDocument.Parse(await (await Send(browser, HttpMethod.Get, "/api/me", admin)).Content.ReadAsStringAsync()).RootElement;
        Assert.False(other.GetProperty("cpfRegistered").GetBoolean());
        Assert.False(other.TryGetProperty("cpf", out _));
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/admin/users", admin)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(browser, HttpMethod.Get, "/api/admin/users", jar)).StatusCode); // usuário comum não administra (nem chega à API)
    }

    [LabFact]
    public async Task Retorno_local_para_o_perfil_e_o_unico_destino_fora_da_area_administrativa()
    {
        Assert.Equal("/perfil", BffApp.SafeLocalPath("/perfil"));
        foreach (var bad in new[] { "/perfil/x", "/perfil?a=1", "//perfil", "/Perfil", "https://evil.example.test/perfil", "/perfil\\x" })
            Assert.Equal("/admin/usuarios", BffApp.SafeLocalPath(bad));
        await Task.CompletedTask;
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => throw new HttpRequestException("conexão recusada");
    }

    private sealed class Status401Handler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
    }

    [LabFact]
    public async Task Token_recusado_pela_API_encerra_a_sessao()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api, upstream: () => new Status401Handler());
        using var browser = Browser(bff);
        var (jar, _) = await SignedIn(browser);
        var r = await Send(browser, HttpMethod.Get, "/api/admin/users", jar);
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, HttpMethod.Get, "/bff/user", jar)).StatusCode); // sessão removida
    }

    [LabFact]
    public async Task Tokens_codigos_e_dados_pessoais_nao_aparecem_em_logs_respostas_ou_cookies()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var (jar, csrf) = await SignedIn(browser);
        var cpf = AdminApiCreateTests.Cpf();
        var username = $"bff.log{Interlocked.Increment(ref _seq)}";
        var res = await Send(browser, HttpMethod.Post, "/api/admin/users", jar, new { username, fullName = "Pessoa Sigilosa Bff", email = $"{username}@example.test", cpf }, r => { Csrf(csrf)(r); r.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString()); });
        Assert.Equal(HttpStatusCode.Created, res.StatusCode);
        await Send(browser, HttpMethod.Get, "/api/admin/users?search=Sigilosa", jar);
        var logs = string.Join('\n', bff.Logs.Lines);
        foreach (var leak in new[] { cpf, "Sigilosa", username, csrf, jar.Session!, "eyJ", "client_secret", "access_token", File.ReadAllText(LabEnv.Secret("LAB_BFF_SECRET_FILE")).Trim() })
            Assert.DoesNotContain(leak, logs);
        foreach (var raw in jar.Raw) Assert.DoesNotContain("eyJ", raw);
        Assert.DoesNotContain(cpf, await res.Content.ReadAsStringAsync());
    }

    // ---------- T09.8.2: convites ----------

    private static string NewInviteEmail() => $"bff.inv{Interlocked.Increment(ref _seq)}.{Guid.NewGuid():N}"[..36] + "@example.test";

    [LabFact]
    public async Task Convites_atravessam_o_BFF_com_CSRF_e_o_token_aparece_so_na_resposta_de_criacao()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var (jar, csrf) = await SignedIn(browser);
        var email = NewInviteEmail();
        var before = await Count("SELECT count(*) FROM identity.invitations");

        // criação sem CSRF (ou de outra origem): recusada antes da API
        foreach (var tweak in new Action<HttpRequestMessage>[] { _ => { }, r => r.Headers.Add("X-CSRF-Token", "errado"), r => { Csrf(csrf)(r); r.Headers.Add("Origin", "https://evil.example"); } })
            Assert.Equal(HttpStatusCode.Forbidden, (await Send(browser, HttpMethod.Post, "/api/admin/invitations", jar, new { email }, tweak)).StatusCode);
        Assert.Equal(before, await Count("SELECT count(*) FROM identity.invitations"));

        var created = await Send(browser, HttpMethod.Post, "/api/admin/invitations", jar, new { email, validityHours = 48 }, Csrf(csrf));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Contains("no-store", created.Headers.CacheControl!.ToString());
        var body = await created.Content.ReadAsStringAsync();
        var j = JsonDocument.Parse(body).RootElement;
        var token = j.GetProperty("token").GetString()!;
        var id = j.GetProperty("invitationId").GetGuid();
        Assert.Matches("^agwi_[A-Za-z0-9_-]{43}$", token);
        Assert.Equal(before + 1, await Count("SELECT count(*) FROM identity.invitations"));

        // listagem: sem token nem hash, em nenhuma consulta posterior
        var list = await Send(browser, HttpMethod.Get, $"/api/admin/invitations?email={Uri.EscapeDataString(email)}&status=Pending&page=1&pageSize=20", jar);
        Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        var listBody = await list.Content.ReadAsStringAsync();
        Assert.Contains(id.ToString(), listBody);
        Assert.DoesNotContain(token[5..], listBody);
        Assert.DoesNotContain("tokenHash", listBody, StringComparison.OrdinalIgnoreCase);

        // revogação: CSRF obrigatório; depois repetida sem alterar
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(browser, HttpMethod.Post, $"/api/admin/invitations/{id}/revoke", jar)).StatusCode);
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{id}' AND revoked_at IS NULL"));
        var revoked = await Send(browser, HttpMethod.Post, $"/api/admin/invitations/{id}/revoke", jar, tweak: Csrf(csrf));
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.True(JsonDocument.Parse(await revoked.Content.ReadAsStringAsync()).RootElement.GetProperty("changed").GetBoolean());
        var again = await Send(browser, HttpMethod.Post, $"/api/admin/invitations/{id}/revoke", jar, tweak: Csrf(csrf));
        Assert.False(JsonDocument.Parse(await again.Content.ReadAsStringAsync()).RootElement.GetProperty("changed").GetBoolean());

        // reemissão pelo mesmo endpoint: convite e token novos
        var reissued = await Send(browser, HttpMethod.Post, "/api/admin/invitations", jar, new { email }, Csrf(csrf));
        Assert.Equal(HttpStatusCode.Created, reissued.StatusCode);
        var j2 = JsonDocument.Parse(await reissued.Content.ReadAsStringAsync()).RootElement;
        Assert.NotEqual(id, j2.GetProperty("invitationId").GetGuid());
        Assert.NotEqual(token, j2.GetProperty("token").GetString());

        // o token não vai a logs do BFF nem a cookies
        var logs = string.Join('\n', bff.Logs.Lines);
        foreach (var secret in new[] { token, token[5..], j2.GetProperty("token").GetString()![5..], email, csrf })
        {
            Assert.DoesNotContain(secret, logs);
            foreach (var raw in jar.Raw) Assert.DoesNotContain(secret, raw);
        }
    }

    [LabFact]
    public async Task Somente_os_tres_caminhos_de_convites_sao_encaminhados_e_sem_sessao_nada_passa()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var anon = new Jar();
        foreach (var (m, p) in new[] { (HttpMethod.Get, "/api/admin/invitations"), (HttpMethod.Post, "/api/admin/invitations"), (HttpMethod.Post, $"/api/admin/invitations/{Guid.NewGuid()}/revoke") })
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, m, p, anon, body: "{}")).StatusCode);
        var (jar, csrf) = await SignedIn(browser);
        var id = Guid.NewGuid();
        // fora da lista fechada: outros caminhos, ids que não são GUID, outros métodos
        foreach (var (m, p) in new[] { (HttpMethod.Get, $"/api/admin/invitations/{id}"), (HttpMethod.Get, "/api/admin/invitations/nao-guid/revoke"), (HttpMethod.Post, "/api/admin/invitations/nao-guid/revoke"),
                                      (HttpMethod.Post, $"/api/admin/invitations/{id}/revoke/extra"), (HttpMethod.Post, $"/api/admin/invitations/{id}"), (HttpMethod.Get, $"/api/admin/audit-events/{id}") })
        {
            var r = await Send(browser, m, p, jar, tweak: Csrf(csrf));
            Assert.True(r.StatusCode == HttpStatusCode.NotFound, $"{m} {p}: {(int)r.StatusCode}");
        }

        foreach (var (m, p) in new[] { (HttpMethod.Put, "/api/admin/invitations"), (HttpMethod.Delete, "/api/admin/invitations"), (HttpMethod.Get, $"/api/admin/invitations/{id}/revoke"), (HttpMethod.Put, $"/api/admin/invitations/{id}/revoke"), (HttpMethod.Delete, $"/api/admin/invitations/{id}/revoke") })
            Assert.Equal(HttpStatusCode.MethodNotAllowed, (await Send(browser, m, p, jar, tweak: Csrf(csrf))).StatusCode);
        // revogar convite inexistente: o 404 é da API (corpo problem+json), não do BFF
        var missing = await Send(browser, HttpMethod.Post, $"/api/admin/invitations/{id}/revoke", jar, tweak: Csrf(csrf));
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Contains("not-found", await missing.Content.ReadAsStringAsync());
    }

    [LabFact]
    public async Task A_origem_dos_links_vem_da_configuracao_e_nunca_de_cabecalhos_do_cliente()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        var (jar, _) = await SignedIn(browser);
        var me = await Send(browser, HttpMethod.Get, "/bff/user", jar, tweak: r => { r.Headers.Add("X-Forwarded-Host", "evil.example"); r.Headers.Add("X-Forwarded-Proto", "http"); r.Headers.Add("Forwarded", "host=evil.example"); });
        var j = JsonDocument.Parse(await me.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("https://admin.example.test", j.GetProperty("publicBaseUrl").GetString());
    }

    [LabFact]
    public async Task Limite_de_escrita_na_criacao_de_convites_e_repassado_e_falha_a_montante_nao_cria_duplicado()
    {
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:WritePermitLimit"] = "2";
        await using var limited = f.Lab.Factory(cfg);
        await using var bff = NewBff(limited);
        using var browser = Browser(bff);
        var (jar, csrf) = await SignedIn(browser);
        var before = await Count("SELECT count(*) FROM identity.invitations");
        Assert.Equal(HttpStatusCode.Created, (await Send(browser, HttpMethod.Post, "/api/admin/invitations", jar, new { email = NewInviteEmail() }, Csrf(csrf))).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await Send(browser, HttpMethod.Post, "/api/admin/invitations", jar, new { email = NewInviteEmail() }, Csrf(csrf))).StatusCode);
        var blocked = await Send(browser, HttpMethod.Post, "/api/admin/invitations", jar, new { email = NewInviteEmail() }, Csrf(csrf));
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.StatusCode);
        Assert.NotNull(blocked.Headers.RetryAfter);
        Assert.Equal(before + 2, await Count("SELECT count(*) FROM identity.invitations"));

        await using var api = f.Lab.Factory();
        await using var down = NewBff(api, upstream: () => new ThrowingHandler());
        using var b2 = Browser(down);
        var (jar2, csrf2) = await SignedIn(b2);
        var res = await Send(b2, HttpMethod.Post, "/api/admin/invitations", jar2, new { email = NewInviteEmail() }, Csrf(csrf2));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, res.StatusCode);
        Assert.Contains("outcome-unknown", await res.Content.ReadAsStringAsync()); // o BFF não repete: nenhuma segunda tentativa automática
        Assert.Equal(before + 2, await Count("SELECT count(*) FROM identity.invitations"));
    }

    // ---------- T09.8.3: auditoria ----------

    [LabFact]
    public async Task Auditoria_atravessa_o_BFF_somente_por_GET_com_filtros_e_sem_dados_pessoais()
    {
        await using var api = f.Lab.Factory();
        await using var bff = NewBff(api);
        using var browser = Browser(bff);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(browser, HttpMethod.Get, "/api/admin/audit-events", new Jar())).StatusCode); // anônimo
        var (jar, csrf) = await SignedIn(browser);
        var email = NewInviteEmail();
        var created = await Send(browser, HttpMethod.Post, "/api/admin/invitations", jar, new { email }, Csrf(csrf)); // gera um evento de auditoria
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var token = JsonDocument.Parse(await created.Content.ReadAsStringAsync()).RootElement.GetProperty("token").GetString()!;

        var list = await Send(browser, HttpMethod.Get, "/api/admin/audit-events?operation=CreateInvitation&result=Succeeded&page=1&pageSize=5", jar);
        Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        Assert.Contains("no-store", list.Headers.CacheControl!.ToString());
        var body = await list.Content.ReadAsStringAsync();
        var j = JsonDocument.Parse(body).RootElement;
        Assert.True(j.GetProperty("totalCount").GetInt64() >= 1);
        foreach (var item in j.GetProperty("items").EnumerateArray())
        {
            Assert.Equal(["actorIssuer", "actorSubject", "confirmedChange", "correlationId", "errorCode", "eventId", "occurredAt", "operation", "personId", "result"], item.EnumerateObject().Select(x => x.Name).Order(StringComparer.Ordinal).ToArray());
            Assert.Equal(("CreateInvitation", "Succeeded"), (item.GetProperty("operation").GetString()!, item.GetProperty("result").GetString()!));
        }

        foreach (var secret in new[] { email, token, token[5..], "cpf", "fullName" }) Assert.DoesNotContain(secret, body, StringComparison.OrdinalIgnoreCase);
        var actor = j.GetProperty("items")[0];
        var byActor = await Send(browser, HttpMethod.Get, $"/api/admin/audit-events?actorIssuer={Uri.EscapeDataString(actor.GetProperty("actorIssuer").GetString()!)}&actorSubject={Uri.EscapeDataString(actor.GetProperty("actorSubject").GetString()!)}&from=2020-01-01T00:00:00Z&through=2020-12-31T23:59:59Z", jar);
        Assert.Equal(HttpStatusCode.OK, byActor.StatusCode); // período antigo: sem eventos, mas filtro aceito
        Assert.Equal(0, JsonDocument.Parse(await byActor.Content.ReadAsStringAsync()).RootElement.GetProperty("totalCount").GetInt64());
        // consultas inválidas são recusadas pela API (400), não viram "histórico vazio"
        foreach (var bad in new[] { "operation=Nada", "pageSize=101", "actorIssuer=https%3A%2F%2Fx", "from=2019-12-31T00:00:00Z", "from=2024-01-01", "personId=nao-guid", "texto=livre" })
        {
            var r = await Send(browser, HttpMethod.Get, $"/api/admin/audit-events?{bad}", jar);
            Assert.True(r.StatusCode == HttpStatusCode.BadRequest, $"{bad}: {(int)r.StatusCode}");
        }

        // somente leitura: nenhum método de alteração passa (nem com CSRF válido) e nada é gravado
        var total = await Count("SELECT count(*) FROM identity.admin_audit_events");
        foreach (var m in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch })
            Assert.Equal(HttpStatusCode.MethodNotAllowed, (await Send(browser, m, "/api/admin/audit-events", jar, body: "{}", tweak: Csrf(csrf))).StatusCode);
        Assert.Equal(total, await Count("SELECT count(*) FROM identity.admin_audit_events"));
        Assert.Equal(HttpStatusCode.NotFound, (await Send(browser, HttpMethod.Get, $"/api/admin/audit-events/{Guid.NewGuid()}", jar)).StatusCode);
        var logs = string.Join('\n', bff.Logs.Lines);
        foreach (var secret in new[] { email, token, csrf }) Assert.DoesNotContain(secret, logs);
    }

    [LabFact]
    public async Task Limite_de_leitura_da_auditoria_e_repassado_com_Retry_After()
    {
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:ReadPermitLimit"] = "2";
        await using var limited = f.Lab.Factory(cfg);
        await using var bff = NewBff(limited);
        using var browser = Browser(bff);
        var (jar, _) = await SignedIn(browser);
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/admin/audit-events", jar)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Send(browser, HttpMethod.Get, "/api/admin/audit-events", jar)).StatusCode);
        var blocked = await Send(browser, HttpMethod.Get, "/api/admin/audit-events", jar);
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.StatusCode);
        Assert.NotNull(blocked.Headers.RetryAfter);
    }

    [LabFact]
    public async Task Configuracao_insegura_ou_incompleta_impede_o_BFF_de_iniciar()
    {
        var api = f.Lab.Factory();
        await using var _ = api;
        var cases = new Dictionary<string, Action<Dictionary<string, string?>>>
        {
            ["sem ClientId"] = c => c.Remove("Bff:ClientId"),
            ["segredo inexistente"] = c => c["Bff:ClientSecretFile"] = "/nao/existe.secret",
            ["metadados http sem consentimento"] = c => { c["Bff:RequireHttpsMetadata"] = "true"; },
            ["authority http"] = c => { c["Bff:Authority"] = "http://auth.example.test"; c["Bff:RequireHttpsMetadata"] = "true"; c["Bff:AllowInsecureMetadata"] = "false"; c["Bff:MetadataAddress"] = "https://auth.example.test/x"; },
            ["API inválida"] = c => c["Bff:AdminApiBaseUrl"] = "nao-e-url",
            ["offline_access"] = c => c["Bff:Scopes"] = "openid profile offline_access",
            ["sem openid"] = c => c["Bff:Scopes"] = "profile",
            ["sessão longa demais"] = c => c["Bff:SessionMaxMinutes"] = "100000",
            ["WebRoot inexistente"] = c => c["Bff:WebRoot"] = "/nao/existe",
            ["sem PublicBaseUrl"] = c => c.Remove("Bff:PublicBaseUrl"),
            ["PublicBaseUrl http"] = c => c["Bff:PublicBaseUrl"] = "http://admin.example.test",
            ["PublicBaseUrl com caminho"] = c => c["Bff:PublicBaseUrl"] = "https://admin.example.test/portal",
            ["PublicBaseUrl com credenciais"] = c => c["Bff:PublicBaseUrl"] = "https://u:p@admin.example.test",
        };
        foreach (var (name, mutate) in cases)
        {
            var cfg = Config();
            mutate(cfg);
            await using var bff = NewBff(api, cfg);
            Assert.True(Record.Exception(() => bff.CreateClient()) is not null, $"'{name}' deveria impedir a partida");
        }

        Assert.Equal("/admin/usuarios", BffApp.SafeLocalPath(null));
        Assert.Equal("/admin/usuarios", BffApp.SafeLocalPath("/outra"));
        Assert.Equal("/admin/usuarios", BffApp.SafeLocalPath("/admin\\..\\x"));
        Assert.Equal("/admin/usuarios/abc", BffApp.SafeLocalPath("/admin/usuarios/abc"));
        await Task.CompletedTask;
    }
}
