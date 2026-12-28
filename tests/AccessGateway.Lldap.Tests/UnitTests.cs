using System.Net;

namespace AccessGateway.Lldap.Tests;

/// <summary>Sem LLDAP: sessão/renovação de token, mapa de erros, timeout, cancelamento e validação de configuração (HttpMessageHandler falso).</summary>
public class UnitTests
{
    private static readonly DateTimeOffset T0 = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    private static LldapDirectory Dir(FakeHandler h, LldapGraphQlOptions o, TimeProvider? clock = null)
        => new(LldapHttp.Create(h), o, clock);

    private static Task<HttpResponseMessage> Ok(HttpRequestMessage r, string body, string token)
        => Task.FromResult(r.RequestUri!.AbsolutePath == "/auth/simple/login" ? Fake.Json(Fake.Login(token)) : Fake.Json(Fake.UserJson("u1")));

    [Fact]
    public async Task Token_e_renovado_antes_de_expirar_sem_esperar_24_horas()
    {
        var clock = new FakeClock(T0);
        var n = 0;
        var h = new FakeHandler((r, b, _) => r.RequestUri!.AbsolutePath == "/auth/simple/login"
            ? Task.FromResult(Fake.Json(Fake.Login(Fake.Jwt(86400, $"t{++n}"))))
            : Task.FromResult(Fake.Json(Fake.UserJson("u1"))));
        using var dir = Dir(h, Fake.Options(), clock);

        await dir.GetUserAsync("u1");
        clock.Advance(TimeSpan.FromHours(23)); // dentro da validade, fora da margem de 1 min: reaproveita
        await dir.GetUserAsync("u1");
        Assert.Equal(1, dir.LoginCount);

        clock.Advance(TimeSpan.FromHours(1)); // 24 h: passou de (validade - margem)
        await dir.GetUserAsync("u1");
        Assert.Equal(2, dir.LoginCount);
        var tokens = h.Requests.Where(r => r.Path == "/api/graphql").Select(r => r.Token).ToList();
        Assert.Equal(tokens[0], tokens[1]);
        Assert.NotEqual(tokens[1], tokens[2]);
    }

    [Fact]
    public async Task Resposta_401_reautentica_uma_vez_e_repete_com_a_senha_relida()
    {
        var secrets = new Queue<string>(["senha-1", "senha-2"]);
        var rotating = new RotatingSecret(secrets);
        var logins = 0;
        var first = true;
        var h = new FakeHandler((r, b, _) =>
        {
            if (r.RequestUri!.AbsolutePath == "/auth/simple/login") return Task.FromResult(Fake.Json(Fake.Login(Fake.Jwt(86400, $"t{++logins}"))));
            if (first) { first = false; return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)); }
            return Task.FromResult(Fake.Json(Fake.UserJson("u1")));
        });
        using var dir = Dir(h, Fake.Options() with { Password = rotating });

        var user = await dir.GetUserAsync("u1");

        Assert.Equal("u1", user.UserId);
        Assert.Equal(2, logins);
        var loginBodies = h.Requests.Where(r => r.Path == "/auth/simple/login").Select(r => r.Body).ToList();
        Assert.Contains("senha-1", loginBodies[0]);
        Assert.Contains("senha-2", loginBodies[1]); // rotação do arquivo vale sem reiniciar
    }

    [Fact]
    public async Task Dois_401_seguidos_viram_InvalidCredentials_sem_laco()
    {
        var h = new FakeHandler((r, b, _) => r.RequestUri!.AbsolutePath == "/auth/simple/login"
            ? Task.FromResult(Fake.Json(Fake.Login(Fake.Jwt(86400, "t"))))
            : Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)));
        using var dir = Dir(h, Fake.Options());

        var e = await Assert.ThrowsAsync<LldapException>(() => dir.GetUserAsync("u1"));

        Assert.Equal(LldapErrorKind.InvalidCredentials, e.Kind);
        Assert.Equal(2, h.Requests.Count(r => r.Path == "/api/graphql"));
    }

    [Fact]
    public async Task Chamadas_concorrentes_fazem_um_unico_login()
    {
        var h = new FakeHandler(async (r, b, ct) =>
        {
            if (r.RequestUri!.AbsolutePath == "/auth/simple/login") { await Task.Delay(100, ct); return Fake.Json(Fake.Login(Fake.Jwt(86400, "t"))); }
            return Fake.Json(Fake.UserJson("u1"));
        });
        using var dir = Dir(h, Fake.Options());

        await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => dir.GetUserAsync("u1")));

        Assert.Equal(1, dir.LoginCount);
    }

    [Fact]
    public async Task Login_recusado_vira_InvalidCredentials()
    {
        var h = new FakeHandler((r, b, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized)));
        using var dir = Dir(h, Fake.Options("senha-que-nao-pode-vazar"));

        var e = await Assert.ThrowsAsync<LldapException>(() => dir.CreateUserAsync(new NewLldapUser("a", "a@lab.test", "A")));

        Assert.Equal(LldapErrorKind.InvalidCredentials, e.Kind);
        Assert.Equal(WriteOutcome.NotApplied, e.WriteOutcome);
        Assert.DoesNotContain("senha-que-nao-pode-vazar", e.ToString());
    }

    [Theory]
    [InlineData("Database error: `Execution Error: error returned from database: (code: 1555) UNIQUE constraint failed: users.user_id`", LldapErrorKind.Conflict, LldapConflictField.Username)]
    [InlineData("Database error: `Execution Error: error returned from database: (code: 2067) UNIQUE constraint failed: users.lowercase_email`", LldapErrorKind.Conflict, LldapConflictField.Email)]
    [InlineData("Entity not found: `x`", LldapErrorKind.NotFound, LldapConflictField.None)]
    [InlineData("Database error: `None of the records are updated`", LldapErrorKind.NotFound, LldapConflictField.None)]
    [InlineData("Unauthorized user creation", LldapErrorKind.PermissionDenied, LldapConflictField.None)]
    [InlineData("Attribute nao-definido is not defined in the schema", LldapErrorKind.Rejected, LldapConflictField.None)]
    public async Task Mensagens_do_GraphQL_sao_traduzidas_e_o_texto_do_servidor_nao_vaza(string serverText, LldapErrorKind kind, LldapConflictField field)
    {
        var h = new FakeHandler((r, b, _) => Task.FromResult(r.RequestUri!.AbsolutePath == "/auth/simple/login"
            ? Fake.Json(Fake.Login(Fake.Jwt(86400, "t")))
            : Fake.Json(Fake.GraphQlError(serverText))));
        using var dir = Dir(h, Fake.Options());

        var e = await Assert.ThrowsAsync<LldapException>(() => dir.UpdateUserAsync("u1", new LldapUserUpdate(DisplayName: "Z")));

        Assert.Equal(kind, e.Kind);
        Assert.Equal(field, e.ConflictField);
        Assert.Equal(WriteOutcome.NotApplied, e.WriteOutcome); // o servidor respondeu com erro: nada aplicado
        Assert.DoesNotContain("constraint", e.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("nao-definido", e.ToString());
    }

    [Fact]
    public async Task Falha_de_conexao_comprovada_e_Unavailable_NotApplied_e_repetivel()
    {
        var h = new FakeHandler((r, b, _) => throw new HttpRequestException(HttpRequestError.ConnectionError, "recusado"));
        using var dir = Dir(h, Fake.Options());

        var e = await Assert.ThrowsAsync<LldapException>(() => dir.CreateUserAsync(new NewLldapUser("a", "a@lab.test", "A")));

        Assert.Equal(LldapErrorKind.Unavailable, e.Kind);
        Assert.Equal(WriteOutcome.NotApplied, e.WriteOutcome);
        Assert.True(e.IsRetryableSafely);
    }

    [Fact]
    public async Task Escrita_com_timeout_depois_do_envio_e_OutcomeUnknown_e_leitura_e_Timeout()
    {
        var h = new FakeHandler(async (r, b, ct) =>
        {
            if (r.RequestUri!.AbsolutePath == "/auth/simple/login") return Fake.Json(Fake.Login(Fake.Jwt(86400, "t")));
            await Task.Delay(Timeout.Infinite, ct);
            return Fake.Json("{}");
        });
        using var dir = Dir(h, Fake.Options(timeout: TimeSpan.FromMilliseconds(300)));

        var write = await Assert.ThrowsAsync<LldapException>(() => dir.UpdateUserAsync("u1", new LldapUserUpdate(DisplayName: "Z")));
        var read = await Assert.ThrowsAsync<LldapException>(() => dir.GetUserAsync("u1"));

        Assert.Equal(LldapErrorKind.OutcomeUnknown, write.Kind);
        Assert.Equal(WriteOutcome.Unknown, write.WriteOutcome);
        Assert.False(write.IsRetryableSafely);
        Assert.Equal(LldapErrorKind.Timeout, read.Kind);
        Assert.Equal(WriteOutcome.NotApplicable, read.WriteOutcome);
    }

    [Fact]
    public async Task Timeout_no_login_de_uma_escrita_e_Timeout_NotApplied()
    {
        var h = new FakeHandler(async (r, b, ct) => { await Task.Delay(Timeout.Infinite, ct); return Fake.Json("{}"); });
        using var dir = Dir(h, Fake.Options(timeout: TimeSpan.FromMilliseconds(300)));

        var e = await Assert.ThrowsAsync<LldapException>(() => dir.CreateUserAsync(new NewLldapUser("a", "a@lab.test", "A")));

        Assert.Equal(LldapErrorKind.Timeout, e.Kind);
        Assert.Equal(WriteOutcome.NotApplied, e.WriteOutcome); // o login não altera nada
    }

    [Fact]
    public async Task Cancelamento_do_chamador_e_OperationCanceled_e_nao_Timeout()
    {
        var h = new FakeHandler(async (r, b, ct) => { await Task.Delay(Timeout.Infinite, ct); return Fake.Json("{}"); });
        using var dir = Dir(h, Fake.Options(timeout: TimeSpan.FromSeconds(30)));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => dir.GetUserAsync("u1", cts.Token));
    }

    [Fact]
    public async Task Erro_5xx_em_escrita_e_OutcomeUnknown()
    {
        var h = new FakeHandler((r, b, _) => Task.FromResult(r.RequestUri!.AbsolutePath == "/auth/simple/login"
            ? Fake.Json(Fake.Login(Fake.Jwt(86400, "t")))
            : Fake.Json("{}", HttpStatusCode.BadGateway)));
        using var dir = Dir(h, Fake.Options());

        var e = await Assert.ThrowsAsync<LldapException>(() => dir.UpdateUserAsync("u1", new LldapUserUpdate(Email: "z@lab.test")));

        Assert.Equal(LldapErrorKind.OutcomeUnknown, e.Kind);
    }

    [Fact]
    public async Task Entradas_invalidas_nao_chegam_ao_servidor()
    {
        var h = new FakeHandler((r, b, c) => Ok(r, b, Fake.Jwt(86400, "t")));
        using var dir = Dir(h, Fake.Options());
        IReadOnlyList<string> one = ["x"];

        await Assert.ThrowsAsync<ArgumentException>(() => dir.SetAttributesAsync("u1", new Dictionary<string, IReadOnlyList<string>> { ["mail"] = one }));
        await Assert.ThrowsAsync<ArgumentException>(() => dir.SetAttributesAsync("u1", new Dictionary<string, IReadOnlyList<string>> { ["roles_x"] = one }));
        await Assert.ThrowsAsync<ArgumentException>(() => dir.SetAttributesAsync("u1", new Dictionary<string, IReadOnlyList<string>> { ["roles-x"] = [] }));
        await Assert.ThrowsAsync<ArgumentException>(() => dir.UpdateUserAsync("u1", new LldapUserUpdate()));
        await Assert.ThrowsAsync<ArgumentException>(() => dir.GetUserAsync(" "));
        Assert.Empty(h.Requests);
    }

    [Fact]
    public void Transporte_sem_TLS_exige_autorizacao_explicita()
    {
        var http = Fake.Options() with { AllowInsecureTransport = false };
        Assert.Throws<ArgumentException>(() => new LldapDirectory(new HttpClient(), http));
        Assert.Throws<ArgumentException>(() => new LdapPasswordClient(new LdapPasswordOptions { Host = "h", BaseDn = "dc=x", UserName = "u", Password = new StaticSecretSource("p"), UseTls = false }));
        using var ok = new LdapPasswordClient(new LdapPasswordOptions { Host = "h", BaseDn = "dc=x", UserName = "u", Password = new StaticSecretSource("p") });
    }

    [Fact]
    public void Handler_recomendado_nao_usa_cookies_nem_redireciona()
    {
        using var handler = LldapHttp.CreateHandler();
        Assert.False(handler.UseCookies);
        Assert.False(handler.AllowAutoRedirect);
        using var client = LldapHttp.Create();
        Assert.Equal(Timeout.InfiniteTimeSpan, client.Timeout);
    }

    [Theory]
    [InlineData("alice", "alice")]
    [InlineData("a,ou=x", "a\\,ou\\=x")]
    [InlineData("a+b", "a\\+b")]
    [InlineData(" a ", "\\ a\\ ")]
    [InlineData("#a", "\\#a")]
    public void Userid_nao_consegue_alterar_a_estrutura_do_DN(string input, string expected)
        => Assert.Equal(expected, LdapPasswordClient.EscapeDnValue(input));

    [Fact]
    public async Task FileSecretSource_le_o_arquivo_sem_a_quebra_final_e_nao_ecoa_o_conteudo()
    {
        var path = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(path, "segredo-de-teste\n");
            Assert.Equal("segredo-de-teste", await new FileSecretSource(path).GetSecretAsync());
            await File.WriteAllTextAsync(path, "\n");
            var empty = await Assert.ThrowsAsync<InvalidOperationException>(async () => await new FileSecretSource(path).GetSecretAsync());
            Assert.DoesNotContain(path, empty.Message);
            File.Delete(path);
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await new FileSecretSource(path).GetSecretAsync());
        }
        finally
        {
            File.Delete(path);
        }
    }

    private sealed class RotatingSecret(Queue<string> values) : ISecretSource
    {
        public ValueTask<string> GetSecretAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(values.Count > 1 ? values.Dequeue() : values.Peek());
    }
}
