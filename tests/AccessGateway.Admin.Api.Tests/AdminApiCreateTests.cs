using AccessGateway.Identity.Persistence;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using AccessGateway.Identity.Application;
using AccessGateway.Identity.Protection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>Banco novo por classe (dados desta classe não interferem nos testes de consulta).</summary>
public sealed class CreateFixture : IAsyncLifetime
{
    internal ApiLab Lab { get; private set; } = null!;

    internal ApiFactory Factory { get; private set; } = null!;

    internal HttpClient Client { get; private set; } = null!;

    internal string AdminToken { get; private set; } = "";

    internal string OwnerToken { get; private set; } = "";

    internal string OtherAppToken { get; private set; } = "";

    public async Task InitializeAsync()
    {
        if (Environment.GetEnvironmentVariable("IDENTITY_PG_HOST") is null || Environment.GetEnvironmentVariable("AUTHELIA_URL") is null) return;
        Lab = await ApiLab.CreateAsync();
        Factory = Lab.Factory();
        Client = Factory.CreateClient();
        var adminPw = LabEnv.Secret("LAB_GATEWAY_ADMIN_PW");
        AdminToken = await Authelia.AccessTokenAsync("gateway-admin", adminPw, LabEnv.PortalClient);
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

[Collection("api-lab")]
public class AdminApiCreateTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    internal static int _seq = 100;

    internal static string Cpf()
    {
        var rng = new Random(Interlocked.Increment(ref _seq) * 7919);
        var d = new char[11];
        for (var i = 0; i < 9; i++) d[i] = (char)('0' + rng.Next(10));
        if (d[..9].Distinct().Count() == 1) d[8] = (char)(d[8] == '9' ? '0' : d[8] + 1);
        d[9] = (char)('0' + Digit(d.AsSpan(0, 9)));
        d[10] = (char)('0' + Digit(d.AsSpan(0, 10)));
        return new string(d);

        static int Digit(ReadOnlySpan<char> p)
        {
            var sum = 0;
            for (var i = 0; i < p.Length; i++) sum += (p[i] - '0') * (p.Length + 1 - i);
            var r = sum % 11;
            return r < 2 ? 0 : 11 - r;
        }
    }

    internal static object Body(string? username = null, string? email = null, string? cpf = null, string? name = "Pessoa Ficticia Teste", string? phone = "(51) 98888-0001")
    {
        var n = Interlocked.Increment(ref _seq);
        return new { fullName = name, username = username ?? $"pessoa.t{n}", email = email ?? $"pessoa.t{n}@example.test", cpf = cpf ?? Cpf(), phone };
    }

    /// <param name="idempotencyKey">"auto" = UUID novo por requisição; null = sem cabeçalho; outro valor = enviado como está.</param>
    internal static HttpRequestMessage Post(object? body, string? token, string? raw = null, string contentType = "application/json", string? idempotencyKey = "auto")
    {
        var r = new HttpRequestMessage(HttpMethod.Post, "/api/admin/users");
        if (idempotencyKey is not null) r.Headers.TryAddWithoutValidation("Idempotency-Key", idempotencyKey == "auto" ? Guid.NewGuid().ToString() : idempotencyKey);
        if (token is not null) r.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        r.Content = raw is not null ? new StringContent(raw, System.Text.Encoding.UTF8, contentType) : JsonContent.Create(body);
        return r;
    }

    private async Task<(HttpStatusCode Status, string Body, HttpResponseMessage Res)> Send(object? body, string? token) => await Http.SendAsync(f.Client, Post(body, token));

    private async Task<long> Count(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    private Task<long> Identities() => Count("SELECT count(*) FROM identity.identities");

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

    // ---------- sucesso ----------

    [LabFact]
    public async Task Cadastro_valido_com_telefone_devolve_201_Location_e_nenhum_material_criptografico()
    {
        var cpf = Cpf();
        var (status, body, res) = await Send(Body(username: "ana.cadastro", cpf: cpf, name: "  Ana  Maria  Ficticia "), f.AdminToken);
        Assert.Equal(HttpStatusCode.Created, status);
        var j = JsonDocument.Parse(body).RootElement;
        var id = j.GetProperty("personId").GetGuid();
        Assert.Equal($"/api/admin/users/{id}", res.Headers.Location!.OriginalString);
        Assert.Equal("ana.cadastro", j.GetProperty("username").GetString());
        Assert.Equal("Ana Maria Ficticia", j.GetProperty("fullName").GetString()); // normalização do domínio
        Assert.Equal("Pending", j.GetProperty("status").GetString());
        Assert.Equal(1, j.GetProperty("identityVersion").GetInt64());
        Assert.Equal("Pending", j.GetProperty("directoryProvisioning").GetString());
        Assert.Contains("pendente", j.GetProperty("message").GetString());
        Assert.False(string.IsNullOrEmpty(j.GetProperty("phone").GetString()));
        Assert.Equal(["directoryProvisioning", "email", "fullName", "idempotentReplay", "identityVersion", "message", "personId", "phone", "status", "username"], j.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        foreach (var w in new[] { cpf, "cpf", "hmac", "cipher", "key" }) Assert.DoesNotContain(w, body, StringComparison.OrdinalIgnoreCase);

        // o Location leva à consulta (leitura segregada) com os mesmos dados
        var get = await Http.SendAsync(f.Client, Http.Get(res.Headers.Location.OriginalString, f.AdminToken));
        Assert.Equal(HttpStatusCode.OK, get.Status);
        Assert.Equal("Pending", JsonDocument.Parse(get.Body).RootElement.GetProperty("status").GetString());

        // banco: Pending, exatamente uma operação CreateUser Pending, CPF cifrado (não em claro) e HMAC correto
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.identities WHERE id = '{id}' AND status = 'Pending' AND version = 1"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}'"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND kind = 'CreateUser' AND state = 'Pending' AND attempts = 0 AND identity_version = 1"));
        Assert.Equal(1, await Count("SELECT count(*) FROM identity.username_reservations WHERE username = 'ana.cadastro'"));
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand($"SELECT cpf_ciphertext, cpf_key_id, cpf_hmac FROM identity.identities WHERE id = '{id}'", c);
        await using var r = await cmd.ExecuteReaderAsync();
        Assert.True(await r.ReadAsync());
        var cipher = (byte[])r[0];
        Assert.Equal("k1", r.GetString(1));
        Assert.Equal(f.Lab.Protector.ComputeUniquenessId(AccessGateway.Identity.Cpf.Create(cpf).Value), (byte[])r[2]); // HMAC-SHA256 correto
        Assert.Equal(CpfProtector.Version1Length, cipher.Length); // AES-256-GCM: versão + nonce + texto + tag
        Assert.DoesNotContain(cpf, System.Text.Encoding.ASCII.GetString(cipher));
        Assert.Equal(cpf, f.Lab.Protector.Recover(cipher, "k1", id).Digits); // decifra de volta com a chave e o PersonId como dado autenticado
    }

    [LabFact]
    public async Task Cadastro_valido_sem_telefone_guarda_null()
    {
        var (s1, b1, _) = await Send(Body(phone: null), f.AdminToken);
        Assert.Equal(HttpStatusCode.Created, s1);
        Assert.Equal(JsonValueKind.Null, JsonDocument.Parse(b1).RootElement.GetProperty("phone").ValueKind);
        var n = Interlocked.Increment(ref _seq);
        var (s2, b2, _) = await Send(new { fullName = "Sem Campo Telefone", username = $"sem.fone.{n}", email = $"sf{n}@example.test", cpf = Cpf() }, f.AdminToken);
        Assert.Equal(HttpStatusCode.Created, s2);
        Assert.Equal(JsonValueKind.Null, JsonDocument.Parse(b2).RootElement.GetProperty("phone").ValueKind);
    }

    // ---------- validação ----------

    [LabFact]
    public async Task Dados_invalidos_devolvem_400_com_campo_e_codigo_sem_ecoar_valores_e_nada_e_gravado()
    {
        var before = await Identities();
        const string cpfInvalid = "11111111111";
        var cases = new (string Field, object Body)[]
        {
            ("FullName", Body(name: "")),
            ("FullName", Body(name: null)),
            ("Username", Body(username: "A B!")),
            ("Username", Body(username: "")),
            ("Email", Body(email: "isto-nao-e-email")),
            ("Cpf", Body(cpf: cpfInvalid)),
            ("Cpf", Body(cpf: "123")),
            ("Phone", Body(phone: "abc")),
        };
        foreach (var (field, body) in cases)
        {
            var (status, text, res) = await Send(body, f.AdminToken);
            Assert.Equal(HttpStatusCode.BadRequest, status);
            Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
            var errors = JsonDocument.Parse(text).RootElement.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("field").GetString()).ToArray();
            Assert.Contains(field, errors);
            AssertSanitized(text);
            foreach (var echoed in new[] { "isto-nao-e-email", cpfInvalid, "A B!", "abc" }) Assert.DoesNotContain(echoed, text);
        }

        var all = await Send(new { }, f.AdminToken); // tudo ausente: todos os erros de uma vez
        Assert.Equal(HttpStatusCode.BadRequest, all.Status);
        Assert.True(JsonDocument.Parse(all.Body).RootElement.GetProperty("errors").GetArrayLength() >= 4);
        Assert.Equal(before, await Identities());
    }

    [LabFact]
    public async Task Corpo_ilegivel_tipo_errado_ou_grande_demais_devolve_400()
    {
        foreach (var (raw, ct) in new[] { ("{isto nao e json", "application/json"), ("null", "application/json"), ("fullName=x", "application/x-www-form-urlencoded"), (new string('x', 20_000), "application/json") })
        {
            var (status, text, _) = await Http.SendAsync(f.Client, Post(null, f.AdminToken, raw, ct));
            Assert.Equal(HttpStatusCode.BadRequest, status);
            AssertSanitized(text);
        }
    }

    // ---------- duplicidade e concorrência ----------

    [LabFact]
    public async Task Username_email_ou_CPF_duplicado_devolve_409_com_o_campo_e_nao_cria_nada()
    {
        var cpf = Cpf();
        Assert.Equal(HttpStatusCode.Created, (await Send(Body(username: "dup.base", email: "dup.base@example.test", cpf: cpf), f.AdminToken)).Status);
        var before = (await Identities(), await Count("SELECT count(*) FROM identity.provisioning_operations"));

        foreach (var (field, body) in new[]
                 {
                     ("Username", Body(username: "dup.base")),
                     ("Email", Body(email: "dup.base@example.test")),
                     ("Cpf", Body(cpf: cpf)),
                 })
        {
            var (status, text, res) = await Send(body, f.AdminToken);
            Assert.Equal(HttpStatusCode.Conflict, status);
            Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
            Assert.Contains(field, JsonDocument.Parse(text).RootElement.GetProperty("fields").EnumerateArray().Select(x => x.GetString()).ToArray());
            AssertSanitized(text);
            Assert.DoesNotContain(cpf, text);
        }

        Assert.Equal(before, (await Identities(), await Count("SELECT count(*) FROM identity.provisioning_operations")));
        Assert.Equal(HttpStatusCode.Conflict, (await Send(Body(username: "DUP.BASE"), f.AdminToken)).Status); // o domínio normaliza: mesma reserva
    }

    [LabFact]
    public async Task Criacoes_concorrentes_resultam_em_exatamente_um_cadastro_por_chave_unica()
    {
        var results = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Send(Body(username: "corrida.mesmo"), f.AdminToken)));
        Assert.Equal(1, results.Count(r => r.Status == HttpStatusCode.Created));
        Assert.Equal(11, results.Count(r => r.Status == HttpStatusCode.Conflict));
        Assert.Equal(1, await Count("SELECT count(*) FROM identity.identities WHERE username = 'corrida.mesmo'"));
        Assert.Equal(1, await Count("SELECT count(*) FROM identity.provisioning_operations o JOIN identity.identities i ON i.id = o.person_id WHERE i.username = 'corrida.mesmo'"));

        var cpf = Cpf(); // mesmo CPF, usernames e e-mails distintos
        var byCpf = await Task.WhenAll(Enumerable.Range(0, 8).Select(i => Send(Body(cpf: cpf, username: $"corrida.cpf{i}", email: $"corrida.cpf{i}@example.test"), f.AdminToken)));
        Assert.Equal(1, byCpf.Count(r => r.Status == HttpStatusCode.Created));
        Assert.Equal(7, byCpf.Count(r => r.Status == HttpStatusCode.Conflict));

        var distinct = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => Send(Body(username: $"paralelo.{i}", email: $"paralelo.{i}@example.test"), f.AdminToken)));
        Assert.All(distinct, r => Assert.Equal(HttpStatusCode.Created, r.Status));
        Assert.Equal(10, await Count("SELECT count(*) FROM identity.identities WHERE username LIKE 'paralelo.%'"));
        Assert.Equal(10, await Count("SELECT count(*) FROM identity.provisioning_operations o JOIN identity.identities i ON i.id = o.person_id WHERE i.username LIKE 'paralelo.%'"));
    }

    // ---------- autenticação e autorização ----------

    [LabFact]
    public async Task Sem_token_token_invalido_ou_sem_gateway_admin_nao_cria_nada()
    {
        var before = await Identities();
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Body(), null)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Body(), "lixo")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Body(), Forge.Token(d => d.Audience = LabEnv.OtherAudience))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Body(), f.OtherAppToken)).Status); // token real de outro cliente, mesmo usuário admin
        var (s403, b403, _) = await Send(Body(), f.OwnerToken); // token real, audiência correta, grupos home-admin/home-user
        Assert.Equal(HttpStatusCode.Forbidden, s403);
        AssertSanitized(b403);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(Body(), Forge.Token(groups: ["home-admin"]))).Status);
        Assert.Equal(before, await Identities());
    }

    // ---------- separação de caminhos e papéis ----------

    [LabFact]
    public async Task GET_usa_agw_api_ro_e_POST_usa_agw_api_em_conexoes_distintas()
    {
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        // conexões (pid → papel) por aplicação; a fixture compartilhada já tem conexões, então comparamos o que MUDA entre as chamadas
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
        var get = await Http.SendAsync(client, Http.Get($"/api/admin/users/{f.Lab.PersonId}", f.AdminToken));
        Assert.Equal(HttpStatusCode.OK, get.Status);
        var readAfterGet = await Conns("agw-admin-api");
        Assert.NotEmpty(readAfterGet.Keys.Except(readBefore.Keys)); // a consulta abriu conexão de LEITURA nova…
        Assert.All(readAfterGet.Where(x => !readBefore.ContainsKey(x.Key)), x => Assert.Equal("agw_api_ro", x.Value));
        Assert.Equal(writeBefore.Keys.Order(), (await Conns("agw-admin-api-write")).Keys.Order()); // …e nenhuma de escrita

        var post = await Http.SendAsync(client, Post(Body(), f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, post.Status);
        var writeAfter = await Conns("agw-admin-api-write");
        Assert.NotEmpty(writeAfter.Keys.Except(writeBefore.Keys));
        Assert.All(writeAfter.Where(x => !writeBefore.ContainsKey(x.Key)), x => Assert.Equal("agw_api", x.Value));
        Assert.All((await Conns("agw-admin-api")).Values, v => Assert.Equal("agw_api_ro", v)); // o pool de leitura nunca vira escrita

        await using var ro = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = "agw_api_ro", Password = LabEnv.RolePassword }.ConnectionString);
        await using var denied = ro.CreateCommand("INSERT INTO identity.identities (id) VALUES (gen_random_uuid())");
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => denied.ExecuteNonQueryAsync())).SqlState);
    }

    [LabFact]
    public async Task O_POST_nao_acessa_LDAP_e_a_operacao_fica_Pending_para_o_worker()
    {
        var (status, body, _) = await Send(Body(username: "sem.ldap"), f.AdminToken);
        Assert.Equal(HttpStatusCode.Created, status);
        var id = JsonDocument.Parse(body).RootElement.GetProperty("personId").GetGuid();
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND state = 'Pending' AND attempts = 0 AND lease_token IS NULL"));
        // o laboratório não tem LLDAP; a API também não referencia o cliente LDAP, o provisionamento nem o worker
        var refs = typeof(AdminApiApp).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        Assert.DoesNotContain(refs, n => n.Contains("Ldap", StringComparison.OrdinalIgnoreCase) || n.Contains("Lldap", StringComparison.OrdinalIgnoreCase)
            || n.Contains("Provisioning", StringComparison.OrdinalIgnoreCase) || n.Contains("Worker", StringComparison.OrdinalIgnoreCase));
    }

    // ---------- atomicidade e falhas ----------

    [LabFact]
    public async Task Falha_na_outbox_desfaz_a_identidade_a_reserva_e_nao_queima_o_username()
    {
        await Admin("CREATE FUNCTION public.lab_fail_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na outbox'; END $$; "
                    + "CREATE TRIGGER lab_fail_outbox BEFORE INSERT ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION public.lab_fail_outbox()");
        try
        {
            var before = (await Identities(), await Count("SELECT count(*) FROM identity.username_reservations"));
            var (status, body, res) = await Send(Body(username: "rollback.outbox"), f.AdminToken);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
            AssertSanitized(body);
            Assert.DoesNotContain("falha de laboratorio", body);
            Assert.DoesNotContain("outcome-unknown", body); // comprovado: nada gravado
            Assert.Equal(before, (await Identities(), await Count("SELECT count(*) FROM identity.username_reservations")));
        }
        finally
        {
            await Admin("DROP TRIGGER lab_fail_outbox ON identity.provisioning_operations; DROP FUNCTION public.lab_fail_outbox()");
        }

        Assert.Equal(HttpStatusCode.Created, (await Send(Body(username: "rollback.outbox"), f.AdminToken)).Status); // o username continua livre
        Assert.Equal(1, await Count("SELECT count(*) FROM identity.provisioning_operations o JOIN identity.identities i ON i.id = o.person_id WHERE i.username = 'rollback.outbox'"));
    }

    [LabFact]
    public async Task Falha_criptografica_devolve_503_sem_detalhes_e_nao_grava()
    {
        await using var factory = f.Lab.Factory(services: s =>
        {
            s.RemoveAll<ICpfProtector>();
            s.AddSingleton<ICpfProtector, ThrowingProtector>();
        });
        using var client = factory.CreateClient();
        var before = await Identities();
        var (status, body, _) = await Http.SendAsync(client, Post(Body(), f.AdminToken));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Contains("crypto-unavailable", body);
        AssertSanitized(body);
        
        Assert.Equal(before, await Identities());
        string logs;
        lock (factory.Logs.Lines) logs = string.Join('\n', factory.Logs.Lines);
        Assert.DoesNotContain("KeyMissing", logs.Replace("outcome", ""));
    }

    [LabFact]
    public async Task Banco_de_escrita_indisponivel_devolve_503_generico()
    {
        await using var factory = f.Lab.Factory(f.Lab.Config(host: "banco-inexistente.invalid"));
        using var client = factory.CreateClient();
        var (status, body, res) = await Http.SendAsync(client, Post(Body(), f.AdminToken));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
        AssertSanitized(body);
        Assert.DoesNotContain("banco-inexistente", body);
    }

    [LabFact]
    public async Task Resultado_de_commit_desconhecido_nao_e_tratado_como_falha_nem_repetido()
    {
        var stub = new UnknownOutcomeService();
        await using var factory = f.Lab.Factory(services: s =>
        {
            s.RemoveAll<IIdentityService>();
            s.AddSingleton<IIdentityService>(stub);
        });
        using var client = factory.CreateClient();
        var (status, body, _) = await Http.SendAsync(client, Post(Body(username: "talvez.gravado"), f.AdminToken));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        var j = JsonDocument.Parse(body).RootElement;
        Assert.Equal("urn:accessgateway:problem:outcome-unknown", j.GetProperty("type").GetString());
        Assert.Equal("unknown", j.GetProperty("outcome").GetString());
        Assert.Contains("Idempotency-Key", j.GetProperty("detail").GetString()); // orientação de reconciliação
        AssertSanitized(body);
        Assert.Equal(1, stub.Calls); // nenhuma repetição automática
    }

    // ---------- logs ----------

    [LabFact]
    public async Task Logs_do_cadastro_nao_levam_dados_pessoais_nem_tokens()
    {
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        var cpf = Cpf();
        await Http.SendAsync(client, Post(Body(username: "log.limpo", email: "log.limpo@example.test", cpf: cpf, name: "Nome Para Log Limpo"), f.AdminToken));
        await Http.SendAsync(client, Post(Body(username: "log.limpo", email: "outro@example.test", cpf: cpf), f.AdminToken)); // 409
        await Http.SendAsync(client, Post(Body(cpf: "123"), f.AdminToken)); // 400
        await Http.SendAsync(client, Post(Body(), f.OwnerToken)); // 403
        string text;
        lock (factory.Logs.Lines) text = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("admin-create", text);
        foreach (var secret in new[] { "log.limpo", "Nome Para Log Limpo", cpf, "outro@example.test", f.AdminToken, f.OwnerToken, LabEnv.RolePassword, LabEnv.WritePassword, "(51) 98888-0001" })
            Assert.DoesNotContain(secret, text);
    }

    // ---------- util ----------

    private sealed class ThrowingProtector : ICpfProtector
    {
        public string ActiveKeyId => "k1";

        public ProtectedCpfValue Protect(AccessGateway.Identity.Cpf cpf, Guid personId) => throw new CpfProtectionException(CpfProtectionErrorCode.KeyMissing);

        public byte[] ComputeUniquenessId(AccessGateway.Identity.Cpf cpf) => throw new CpfProtectionException(CpfProtectionErrorCode.KeyMissing);
    }

    private sealed class UnknownOutcomeService : IIdentityService
    {
        public int Calls;

        public Task<IdentityResult<IdentityView>> CreateAsync(CreateIdentityCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null)
        {
            Interlocked.Increment(ref Calls);
            var failed = typeof(IdentityResult<IdentityView>).GetMethod("Failed", BindingFlags.NonPublic | BindingFlags.Static)!;
            return Task.FromResult((IdentityResult<IdentityView>)failed.Invoke(null, [ApplicationError.StorageFailure, StorageOutcome.Unknown])!);
        }

        public Task<IdentityResult<IdentityView>> GetAsync(Guid personId, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> ActivateAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> DisableAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => throw new NotSupportedException();
    }
}
