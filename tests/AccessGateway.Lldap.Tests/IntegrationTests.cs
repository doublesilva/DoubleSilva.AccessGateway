using System.Diagnostics;
using System.Net;

namespace AccessGateway.Lldap.Tests;

/// <summary>Contra o LLDAP 0.6.3 descartável (run-integration.sh). Cada teste usa usernames/e-mails próprios.</summary>
[Collection("lab")]
public class IntegrationTests(LabFixture lab)
{
    private static IReadOnlyList<string> L(params string[] v) => v;

    private static NewLldapUser NewUser(string uid, IReadOnlyDictionary<string, IReadOnlyList<string>>? attrs = null)
        => new(uid, $"{uid}@lab.test", $"Nome {uid}", attrs);

    private static async Task<LldapException> Fails(Func<Task> act)
    {
        try
        {
            await act();
        }
        catch (LldapException e)
        {
            return e;
        }

        throw new Xunit.Sdk.XunitException("A operação deveria ter falhado com LldapException.");
    }

    private LdapPasswordClient PwClient() => new(lab.Ldap("gateway-pw", lab.PwPassword));

    [LldapFact]
    public async Task Ciclo_de_usuario_criar_consultar_listar_atualizar_sem_mudar_identidade()
    {
        using var api = lab.Api();
        var uid = LabFixture.Uid("life");
        var created = await api.CreateUserAsync(NewUser(uid));
        var read = await api.GetUserAsync(uid);
        Assert.Equal(created.Uuid, read.Uuid);
        Assert.Contains(uid, (await api.ListUsersAsync()).Select(u => u.UserId));

        await api.UpdateUserAsync(uid, new LldapUserUpdate(Email: $"novo-{uid}@lab.test", DisplayName: "Outro Nome"));
        var after = await api.GetUserAsync(uid);
        Assert.Equal($"novo-{uid}@lab.test", after.Email);
        Assert.Equal("Outro Nome", after.DisplayName);
        Assert.Equal(created.Uuid, after.Uuid);
        Assert.Equal(created.CreatedAt, after.CreatedAt);
        Assert.Equal(uid, after.UserId);
    }

    [LldapFact]
    public async Task Usuario_inexistente_e_NotFound()
    {
        using var api = lab.Api();
        Assert.Equal(LldapErrorKind.NotFound, (await Fails(() => api.GetUserAsync("nao-existe-xyz"))).Kind);
        Assert.Equal(LldapErrorKind.NotFound, (await Fails(() => api.UpdateUserAsync("nao-existe-xyz", new LldapUserUpdate(DisplayName: "x")))).Kind);
    }

    [LldapFact]
    public async Task Conflitos_de_username_e_email_indicam_o_campo()
    {
        using var api = lab.Api();
        var uid = LabFixture.Uid("dup");
        await api.CreateUserAsync(NewUser(uid));

        var sameName = await Fails(() => api.CreateUserAsync(new NewLldapUser(uid, $"x-{uid}@lab.test", "X")));
        var otherCase = await Fails(() => api.CreateUserAsync(new NewLldapUser(uid.ToUpperInvariant(), $"y-{uid}@lab.test", "X")));
        var sameMail = await Fails(() => api.CreateUserAsync(new NewLldapUser(LabFixture.Uid("o"), $"{uid}@LAB.test", "X")));

        Assert.All([sameName, otherCase, sameMail], e => Assert.Equal(LldapErrorKind.Conflict, e.Kind));
        Assert.All([sameName, otherCase, sameMail], e => Assert.Equal(WriteOutcome.NotApplied, e.WriteOutcome));
        Assert.Equal(LldapConflictField.Username, sameName.ConflictField);
        Assert.Equal(LldapConflictField.Username, otherCase.ConflictField);
        Assert.Equal(LldapConflictField.Email, sameMail.ConflictField);

        var other = LabFixture.Uid("dup2");
        await api.CreateUserAsync(NewUser(other));
        var update = await Fails(() => api.UpdateUserAsync(other, new LldapUserUpdate(Email: $"{uid}@lab.test")));
        Assert.Equal(LldapConflictField.Email, update.ConflictField);
        Assert.Equal($"{other}@lab.test", (await api.GetUserAsync(other)).Email);
    }

    [LldapFact]
    public async Task Criacao_simultanea_do_mesmo_username_cria_um_so()
    {
        using var api = lab.Api();
        var uid = LabFixture.Uid("race");
        var results = await Task.WhenAll(Enumerable.Range(0, 16).Select(async i =>
        {
            try { await api.CreateUserAsync(new NewLldapUser(uid, $"{i}-{uid}@lab.test", "Race")); return (LldapException?)null; }
            catch (LldapException e) { return e; }
        }));

        Assert.Equal(1, results.Count(e => e is null));
        Assert.All(results.Where(e => e is not null), e => Assert.Equal(LldapConflictField.Username, e!.ConflictField));
    }

    [LldapFact]
    public async Task Grupos_adicionar_remover_e_repetir_sao_idempotentes()
    {
        using var api = lab.Api();
        var uid = LabFixture.Uid("grp");
        await api.CreateUserAsync(NewUser(uid));

        Assert.Contains(await api.GetGroupsAsync(), g => g.Name == "service-accounts");
        Assert.Equal(ChangeResult.Applied, await api.AddUserToGroupAsync(uid, "service-accounts"));
        Assert.Equal(ChangeResult.AlreadyInState, await api.AddUserToGroupAsync(uid, "service-accounts"));
        Assert.Contains("service-accounts", (await api.GetUserAsync(uid)).Groups);
        Assert.Contains(uid, (await api.ListUsersAsync("service-accounts")).Select(u => u.UserId));
        Assert.Contains(uid, (await api.GetGroupsAsync()).Single(g => g.Name == "service-accounts").Members);

        Assert.Equal(ChangeResult.Applied, await api.RemoveUserFromGroupAsync(uid, "service-accounts"));
        Assert.Equal(ChangeResult.AlreadyInState, await api.RemoveUserFromGroupAsync(uid, "service-accounts"));
        Assert.Equal(LldapErrorKind.NotFound, (await Fails(() => api.AddUserToGroupAsync(uid, "grupo-que-nao-existe"))).Kind);
        Assert.Equal(LldapErrorKind.NotFound, (await Fails(() => api.RemoveUserFromGroupAsync("ninguem-xyz", "service-accounts"))).Kind);
        var ghost = await Fails(() => api.AddUserToGroupAsync("ninguem-xyz", "service-accounts"));
        Assert.True(ghost.Kind is LldapErrorKind.NotFound or LldapErrorKind.Rejected, $"adicionar usuário inexistente: {ghost.Kind}");
    }

    [LldapFact]
    public async Task Atributos_personalizados_string_lista_e_remocao_de_valores()
    {
        using var api = lab.Api();
        var uid = LabFixture.Uid("attr");
        await api.CreateUserAsync(NewUser(uid, new Dictionary<string, IReadOnlyList<string>> { ["cpf"] = L("11111111111") }));
        Assert.Equal(["11111111111"], (await api.GetUserAsync(uid)).Attributes["cpf"]);

        await api.SetAttributesAsync(uid, new Dictionary<string, IReadOnlyList<string>> { ["cpf"] = L("22222222222"), ["roles-app"] = L("a", "b", "c") });
        var user = await api.GetUserAsync(uid);
        Assert.Equal(["22222222222"], user.Attributes["cpf"]);
        Assert.Equal(["a", "b", "c"], user.Attributes["roles-app"].Order());

        Assert.Equal(ChangeResult.Applied, await api.RemoveAttributeValuesAsync(uid, "roles-app", ["b"]));
        Assert.Equal(["a", "c"], (await api.GetUserAsync(uid)).Attributes["roles-app"].Order());
        Assert.Equal(ChangeResult.AlreadyInState, await api.RemoveAttributeValuesAsync(uid, "roles-app", ["b"]));
        Assert.Equal(ChangeResult.Applied, await api.RemoveAttributeValuesAsync(uid, "roles-app", ["a", "c"]));
        Assert.False((await api.GetUserAsync(uid)).Attributes.ContainsKey("roles-app")); // sem valores = atributo apagado

        await api.RemoveAttributesAsync(uid, ["cpf"]);
        await api.RemoveAttributesAsync(uid, ["cpf"]); // repetir é aceito
        Assert.False((await api.GetUserAsync(uid)).Attributes.ContainsKey("cpf"));
        Assert.Equal(ChangeResult.AlreadyInState, await api.RemoveAttributeValuesAsync(uid, "roles-app", ["a"]));
    }

    [LldapFact]
    public async Task Atributo_fora_do_esquema_ou_com_valores_demais_e_Rejected()
    {
        using var api = lab.Api();
        var uid = LabFixture.Uid("rej");
        await api.CreateUserAsync(NewUser(uid));

        var unknown = await Fails(() => api.SetAttributesAsync(uid, new Dictionary<string, IReadOnlyList<string>> { ["nao-definido"] = L("1") }));
        var tooMany = await Fails(() => api.SetAttributesAsync(uid, new Dictionary<string, IReadOnlyList<string>> { ["cpf"] = L("1", "2") }));

        Assert.Equal(LldapErrorKind.Rejected, unknown.Kind);
        Assert.Equal(LldapErrorKind.Rejected, tooMany.Kind);
        Assert.DoesNotContain("schema", unknown.ToString(), StringComparison.OrdinalIgnoreCase); // texto do servidor não vaza
    }

    [LldapFact]
    public async Task Permissao_insuficiente_e_PermissionDenied_no_GraphQL()
    {
        var uid = LabFixture.Uid("perm");
        using var admin = lab.Api();
        await admin.CreateUserAsync(NewUser(uid));
        foreach (var (user, pw) in new[] { ("gateway-ro", lab.RoPassword), ("gateway-pw", lab.PwPassword) })
        {
            using var weak = new LldapDirectory(LldapHttp.Create(), lab.GraphQl(user, pw));
            Assert.Contains(uid, (await weak.ListUsersAsync()).Select(u => u.UserId)); // leitura é permitida a esses perfis
            Assert.Equal(LldapErrorKind.PermissionDenied, (await Fails(() => weak.CreateUserAsync(NewUser(LabFixture.Uid("no"))))).Kind);
            Assert.Equal(LldapErrorKind.PermissionDenied, (await Fails(() => weak.UpdateUserAsync(uid, new LldapUserUpdate(DisplayName: "x")))).Kind);
            Assert.Equal(LldapErrorKind.PermissionDenied, (await Fails(() => weak.AddUserToGroupAsync(uid, "service-accounts"))).Kind);
            Assert.Equal(LldapErrorKind.PermissionDenied, (await Fails(() => weak.RemoveAttributesAsync(uid, ["cpf"]))).Kind);
        }
    }

    [LldapFact]
    public async Task Credencial_invalida_no_GraphQL_e_no_LDAP()
    {
        var wrong = lab.Fresh("wrong");
        using var api = new LldapDirectory(LldapHttp.Create(), lab.GraphQl("gateway-api", wrong));
        var gql = await Fails(() => api.GetUserAsync("gateway-api"));
        using var ldap = new LdapPasswordClient(lab.Ldap("gateway-pw", wrong));
        var bind = await Fails(() => ldap.SetPasswordAsync("gateway-ro", lab.Fresh("x")));

        Assert.Equal(LldapErrorKind.InvalidCredentials, gql.Kind);
        Assert.Equal(LldapErrorKind.InvalidCredentials, bind.Kind);
        Assert.DoesNotContain(wrong, gql + bind.ToString());
    }

    [LldapFact]
    public async Task Senha_inicial_redefinicao_e_verificacao_sem_vazamento()
    {
        using var api = lab.Api();
        using var pw = PwClient();
        var uid = LabFixture.Uid("pw");
        await api.CreateUserAsync(NewUser(uid));
        var first = lab.Fresh("p1");
        var second = lab.Fresh("p2");
        var unicode = "Sénha-ção-✓-" + lab.Fresh("u");

        Assert.False(await pw.VerifyPasswordAsync(uid, first)); // recém-criado, sem senha
        await pw.SetPasswordAsync(uid, first);
        Assert.True(await pw.VerifyPasswordAsync(uid, first));
        await pw.SetPasswordAsync(uid, second);
        Assert.True(await pw.VerifyPasswordAsync(uid, second));
        Assert.False(await pw.VerifyPasswordAsync(uid, first));
        await pw.SetPasswordAsync(uid, second); // repetir é aceito
        await pw.SetPasswordAsync(uid, unicode);
        Assert.True(await pw.VerifyPasswordAsync(uid, unicode));

        // Falhas: nenhuma exceção carrega a senha.
        var problems = new List<string>
        {
            (await Fails(() => pw.SetPasswordAsync("nao-existe-xyz", first))).ToString(),
            (await Fails(() => pw.SetPasswordAsync("lab-victim", first))).ToString(),
        };
        Assert.All(problems, p => Assert.DoesNotContain(first, p));
    }

    [LldapFact]
    public async Task Password_manager_nao_toma_conta_admin_e_somente_leitura_nao_define_senha()
    {
        using var pw = PwClient();
        var victim = await Fails(() => pw.SetPasswordAsync("lab-victim", lab.Fresh("take")));
        Assert.Equal(LldapErrorKind.PermissionDenied, victim.Kind);
        Assert.True(await new LdapPasswordClient(lab.Ldap("gateway-ro", lab.RoPassword)).VerifyPasswordAsync("lab-victim", lab.VictimPassword)); // senha intacta

        using var api = lab.Api();
        var uid = LabFixture.Uid("ropw");
        await api.CreateUserAsync(NewUser(uid));
        using var ro = new LdapPasswordClient(lab.Ldap("gateway-ro", lab.RoPassword));
        Assert.Equal(LldapErrorKind.PermissionDenied, (await Fails(() => ro.SetPasswordAsync(uid, lab.Fresh("ro")))).Kind);
        Assert.Equal(LldapErrorKind.NotFound, (await Fails(() => pw.SetPasswordAsync("nao-existe-xyz", lab.Fresh("nf")))).Kind);
    }

    [LldapFact]
    public async Task Servico_fora_do_ar_e_Unavailable_comprovadamente_sem_efeito()
    {
        var closed = Blackhole.ClosedPort();
        using var api = new LldapDirectory(LldapHttp.Create(), lab.GraphQl("gateway-api", lab.ApiPassword, baseUri: new Uri($"http://127.0.0.1:{closed}/")));
        var read = await Fails(() => api.GetUserAsync("x"));
        var write = await Fails(() => api.CreateUserAsync(NewUser("x")));
        using var ldap = new LdapPasswordClient(lab.Ldap("gateway-pw", lab.PwPassword, host: "127.0.0.1", port: closed));
        var pwd = await Fails(() => ldap.SetPasswordAsync("x", lab.Fresh("d")));
        var host = await Fails(() => new LdapPasswordClient(lab.Ldap("gateway-pw", lab.PwPassword, host: "nohost.invalid")).SetPasswordAsync("x", lab.Fresh("d")));

        Assert.All([read, write, pwd, host], e => Assert.Equal(LldapErrorKind.Unavailable, e.Kind));
        Assert.All([write, pwd, host], e => Assert.Equal(WriteOutcome.NotApplied, e.WriteOutcome));
        Assert.All([write, pwd], e => Assert.True(e.IsRetryableSafely));
    }

    [LldapFact]
    public async Task Servidor_pendurado_vira_Timeout_no_prazo_e_o_LDAP_limita_threads_presas()
    {
        using var hole = new Blackhole();
        var secret = lab.Fresh("h");

        using var api = new LldapDirectory(LldapHttp.Create(), lab.GraphQl("gateway-api", lab.ApiPassword, TimeSpan.FromMilliseconds(500), new Uri($"http://127.0.0.1:{hole.Port}/")));
        var sw = Stopwatch.StartNew();
        var http = await Fails(() => api.CreateUserAsync(NewUser("x")));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"demorou {sw.Elapsed}");
        Assert.Equal(LldapErrorKind.Timeout, http.Kind);
        Assert.Equal(WriteOutcome.NotApplied, http.WriteOutcome); // pendurou no login: nada foi enviado

        using var ldap = new LdapPasswordClient(lab.Ldap("gateway-pw", lab.PwPassword, TimeSpan.FromMilliseconds(500), "127.0.0.1", hole.Port, maxPending: 2));
        sw.Restart();
        var t1 = await Fails(() => ldap.SetPasswordAsync("x", secret));
        var t2 = await Fails(() => ldap.SetPasswordAsync("x", secret));
        Assert.Equal(LldapErrorKind.Timeout, t1.Kind);
        Assert.Equal(WriteOutcome.NotApplied, t1.WriteOutcome);
        Assert.Equal(LldapErrorKind.Timeout, t2.Kind);
        // As duas threads presas ainda ocupam os 2 espaços: a próxima falha rápido em vez de acumular mais threads.
        var t3 = await Fails(() => ldap.SetPasswordAsync("x", secret));
        Assert.Equal(LldapErrorKind.Unavailable, t3.Kind);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"demorou {sw.Elapsed}");
    }

    [LldapFact]
    public async Task Cancelamento_interrompe_a_espera_sem_virar_erro_do_LLDAP()
    {
        using var hole = new Blackhole();
        using var api = new LldapDirectory(LldapHttp.Create(), lab.GraphQl("gateway-api", lab.ApiPassword, TimeSpan.FromSeconds(30), new Uri($"http://127.0.0.1:{hole.Port}/")));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        var sw = Stopwatch.StartNew();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => api.GetUserAsync("x", cts.Token));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5));

        using var ldap = new LdapPasswordClient(lab.Ldap("gateway-pw", lab.PwPassword, TimeSpan.FromSeconds(30), "127.0.0.1", hole.Port));
        using var cts2 = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        sw.Restart();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ldap.SetPasswordAsync("x", lab.Fresh("c"), cts2.Token));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5));

        using var pre = new CancellationTokenSource();
        await pre.CancelAsync();
        using var real = lab.Api();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => real.GetUserAsync("gateway-api", pre.Token));
    }

    [LldapFact]
    public async Task Renovacao_do_token_no_LLDAP_real_por_expiracao_simulada_e_por_401_verdadeiro()
    {
        var clock = new FakeClock(DateTimeOffset.UtcNow);
        var corrupt = new CorruptOnce();
        using var api = lab.Api(clock, corrupt);

        await api.GetUserAsync("gateway-api");
        await api.GetUserAsync("gateway-api");
        Assert.Equal(1, api.LoginCount); // reaproveita o token

        clock.Advance(TimeSpan.FromHours(23.99)); // dentro da margem de renovação (24 h de validade): novo login proativo
        await api.GetUserAsync("gateway-api");
        Assert.Equal(2, api.LoginCount);

        corrupt.Arm(); // o próximo pedido vai com token inválido: o LLDAP real responde 401
        Assert.Equal("gateway-api", (await api.GetUserAsync("gateway-api")).UserId);
        Assert.True(corrupt.Fired, "o token inválido não foi enviado");
        Assert.True(api.LoginCount == 3, string.Join(" ", corrupt.Log));
        Assert.Contains("/api/graphql=401:token", string.Join(" ", corrupt.Log)); // o 401 foi do LLDAP real, não simulado
    }

    private sealed class CorruptOnce : DelegatingHandler
    {
        private int _armed;

        public CorruptOnce() : base(LldapHttp.CreateHandler())
        {
        }

        public bool Fired { get; private set; }

        public void Arm() => Interlocked.Exchange(ref _armed, 1);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath == "/api/graphql" && Interlocked.CompareExchange(ref _armed, 0, 1) == 1)
            {
                request.Headers.Authorization = new("Bearer", "token.invalido.lab");
                Fired = true;
            }

            return Track(request, ct);
        }

        public List<string> Log { get; } = [];

        private async Task<HttpResponseMessage> Track(HttpRequestMessage request, CancellationToken ct)
        {
            var response = await base.SendAsync(request, ct);
            lock (Log) Log.Add($"{request.RequestUri!.AbsolutePath}={(int)response.StatusCode}:{request.Headers.Authorization?.Parameter?[..5]}");
            return response;
        }
    }
}
