using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using AccessGateway.Identity.Application;
using AccessGateway.Identity.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.6.11 — idempotência persistente do POST /api/admin/users. Banco novo por classe.</summary>
[Collection("api-lab")]
public class AdminApiIdempotencyTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private const string Create = "/api/admin/users";

    private enum Mode { Pass, CommitThenUnknown, UnknownOnly }

    /// <summary>Envolve o serviço REAL: conta chamadas e, conforme o modo, perde a resposta depois do commit ou devolve "desconhecido" sem ter executado.</summary>
    private sealed class Wrap(IIdentityService real, Mode mode) : IIdentityService
    {
        public int CreateCalls;

        public async Task<IdentityResult<IdentityView>> CreateAsync(CreateIdentityCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null)
        {
            Interlocked.Increment(ref CreateCalls);
            if (mode == Mode.UnknownOnly) return Unknown();
            var result = await real.CreateAsync(command, cancellationToken, audit, idempotency);
            return mode == Mode.CommitThenUnknown ? Unknown() : result; // CommitThenUnknown: o commit ocorreu, mas a resposta se perdeu
        }

        private static IdentityResult<IdentityView> Unknown()
            => (IdentityResult<IdentityView>)typeof(IdentityResult<IdentityView>).GetMethod("Failed", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [ApplicationError.StorageFailure, StorageOutcome.Unknown])!;

        public Task<IdentityResult<IdentityView>> GetAsync(Guid personId, CancellationToken cancellationToken = default) => real.GetAsync(personId, cancellationToken);

        public Task<IdentityResult<IdentityView>> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default) => real.GetByUsernameAsync(username, cancellationToken);

        public Task<IdentityResult<IdentityView>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => real.UpdateProfileAsync(command, cancellationToken, audit);

        public Task<IdentityResult<IdentityView>> ActivateAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => real.ActivateAsync(personId, expectedVersion, cancellationToken, audit);

        public Task<IdentityResult<IdentityView>> DisableAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => real.DisableAsync(personId, expectedVersion, cancellationToken, audit);
    }

    private (ApiFactory Factory, Func<Wrap> Wrapper) Wrapped(Mode mode, Dictionary<string, string?>? config = null)
    {
        Wrap? wrap = null;
        var factory = f.Lab.Factory(config, s =>
        {
            s.RemoveAll<IIdentityService>();
            s.AddSingleton<IIdentityService>(sp => wrap = new Wrap(new IdentityService(new IdentityStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("write")), sp.GetRequiredService<AccessGateway.Identity.Protection.ICpfProtector>()), mode));
        });
        return (factory, () => wrap!);
    }

    private static object Payload(string username, string? email = null, string? cpf = null, string name = "Pessoa Para Idempotencia", string? phone = "(51) 98888-0001")
        => AdminApiCreateTests.Body(username: username, email: email ?? $"{username}@example.test", cpf: cpf ?? AdminApiCreateTests.Cpf(), name: name, phone: phone);

    private static HttpRequestMessage Post(object body, string? key, string? token) => AdminApiCreateTests.Post(body, token, idempotencyKey: key);

    private async Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Send(HttpRequestMessage r, HttpClient? client = null)
    {
        var (s, b, res) = await Http.SendAsync(client ?? f.Client, r);
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b, res);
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

    private Task<long> UserRows(string username) => Count($"SELECT count(*) FROM identity.identities WHERE username = '{username}'");

    private async Task<(long Identities, long Reservations, long Ops, long Confirmed, long Keys)> Counts(string username)
        => (await UserRows(username), await Count($"SELECT count(*) FROM identity.username_reservations WHERE username = '{username}'"),
            await Count($"SELECT count(*) FROM identity.provisioning_operations o JOIN identity.identities i ON i.id = o.person_id WHERE i.username = '{username}' AND o.kind = 'CreateUser'"),
            await Count($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.identities i ON i.id = a.person_id WHERE i.username = '{username}' AND a.operation = 'CreateUser' AND a.confirmed_change"),
            await Count($"SELECT count(*) FROM identity.admin_idempotency_keys k JOIN identity.identities i ON i.id = k.person_id WHERE i.username = '{username}'"));

    private static string NewKey() => Guid.NewGuid().ToString();

    private static void AssertSanitized(string body)
    {
        foreach (var forbidden in new[] { "Exception", "   at ", "Npgsql", "SELECT ", "identity.", "StackTrace", "password", "Host=" })
            Assert.DoesNotContain(forbidden, body, StringComparison.OrdinalIgnoreCase);
    }

    // ---------- cabeçalho ----------

    [LabFact]
    public async Task Chave_ausente_ou_invalida_devolve_400_invalid_idempotency_key_e_nada_e_criado()
    {
        var before = await Count("SELECT count(*) FROM identity.identities");
        var body = Payload("sem.chave");
        var (s0, j0, b0, _) = await Send(Post(body, null, f.AdminToken)); // ausente
        Assert.Equal(HttpStatusCode.BadRequest, s0);
        Assert.Equal("urn:accessgateway:problem:invalid-idempotency-key", j0.GetProperty("type").GetString());
        AssertSanitized(b0);
        foreach (var bad in new[] { "", " ", "abc", "12345", Guid.Empty.ToString(), Guid.NewGuid().ToString("N"), "{" + Guid.NewGuid() + "}", "(" + Guid.NewGuid() + ")", Guid.NewGuid() + "0", Guid.NewGuid().ToString()[..35], new string((char)97, 200) })
        {
            var (status, j, text, _) = await Send(Post(body, bad, f.AdminToken));
            Assert.True(status == HttpStatusCode.BadRequest, $"'{bad}' devolveu {(int)status}");
            Assert.Equal("urn:accessgateway:problem:invalid-idempotency-key", j.GetProperty("type").GetString());
            if (bad.Trim().Length > 3) Assert.DoesNotContain(bad.Trim(), text, StringComparison.Ordinal); // sem eco do valor
        }

        // dois valores no cabeçalho
        var twice = Post(body, null, f.AdminToken);
        twice.Headers.TryAddWithoutValidation("Idempotency-Key", [NewKey(), NewKey()]);
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(twice)).Status);
        Assert.Equal(before, await Count("SELECT count(*) FROM identity.identities"));
        Assert.True(await Count("SELECT count(*) FROM identity.admin_audit_events WHERE result = 'ValidationRejected' AND error_code = 'InvalidIdempotencyKey'") >= 3); // tentativas autorizadas ficam auditadas
    }

    // ---------- cadastro e reenvio ----------

    [LabFact]
    public async Task Cadastro_com_chave_valida_e_reenvio_da_mesma_requisicao_reaproveita_o_resultado_sem_criar_nada()
    {
        var (factory, wrapper) = Wrapped(Mode.Pass);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        var key = NewKey();
        var cpf = AdminApiCreateTests.Cpf();
        var body = Payload("idem.reenvio", cpf: cpf);
        var (s1, j1, _, r1) = await Send(Post(body, key, f.AdminToken), client);
        Assert.Equal(HttpStatusCode.Created, s1);
        Assert.False(j1.GetProperty("idempotentReplay").GetBoolean());
        Assert.False(r1.Headers.Contains("Idempotent-Replayed"));
        var id = j1.GetProperty("personId").GetGuid();
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.reenvio"));
        Assert.Equal(1, wrapper().CreateCalls);

        var (s2, j2, b2, r2) = await Send(Post(body, key, f.AdminToken), client);
        Assert.Equal(HttpStatusCode.Created, s2); // HTTP 201 preservado
        Assert.True(j2.GetProperty("idempotentReplay").GetBoolean()); // indicador explícito
        Assert.Equal("true", r2.Headers.GetValues("Idempotent-Replayed").Single());
        Assert.Equal(id, j2.GetProperty("personId").GetGuid());
        Assert.Equal($"/api/admin/users/{id}", r2.Headers.Location!.OriginalString); // Location da identidade originalmente criada
        Assert.Equal("idem.reenvio", j2.GetProperty("username").GetString());
        Assert.Contains("reaproveitada", j2.GetProperty("message").GetString());
        foreach (var w in new[] { cpf, "cpf", "hmac", "cipher", "key" }) Assert.DoesNotContain(w, b2.Replace("Idempotency-Key", "").Replace("idempotentReplay", ""), StringComparison.OrdinalIgnoreCase);
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.reenvio")); // nada novo: identidade, reserva, outbox, auditoria confirmada, chave
        Assert.Equal(1, wrapper().CreateCalls); // o serviço de criação nem foi chamado no reenvio
        for (var i = 0; i < 3; i++) Assert.Equal(id, (await Send(Post(body, key, f.AdminToken), client)).Json.GetProperty("personId").GetGuid());
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.reenvio"));
        Assert.Equal(1, wrapper().CreateCalls);
    }

    [LabFact]
    public async Task Json_equivalente_e_chave_em_outra_caixa_sao_a_mesma_requisicao()
    {
        var key = NewKey();
        var cpf = AdminApiCreateTests.Cpf();
        var first = await Send(Post(new { fullName = "Ana  Maria Equivalente", username = "idem.equivalente", email = "idem.equivalente@example.test", cpf, phone = "(51) 98888-0001" }, key, f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, first.Status);
        var id = first.Json.GetProperty("personId").GetGuid();
        var formatted = $"{cpf[..3]}.{cpf[3..6]}.{cpf[6..9]}-{cpf[9..]}";
        var variants = new[]
        {
            $"{{ \"phone\": \"+55 51 98888-0001\",\n \"email\": \"IDEM.Equivalente@Example.Test\", \"FullName\": \"  Ana Maria   Equivalente \", \"USERNAME\": \"Idem.Equivalente\", \"cpf\": \"{formatted}\" }}",
            $"{{\"fullName\":\"Ana Maria Equivalente\",\"username\":\"idem.equivalente\",\"email\":\"idem.equivalente@example.test\",\"cpf\":\"{cpf}\",\"phone\":\"51988880001\"}}",
        };
        foreach (var raw in variants)
        {
            var (status, j, _, _) = await Send(AdminApiCreateTests.Post(null, f.AdminToken, raw, idempotencyKey: key.ToUpperInvariant())); // UUID em maiúsculas = mesma chave
            Assert.True(status == HttpStatusCode.Created && j.GetProperty("idempotentReplay").GetBoolean(), raw);
            Assert.Equal(id, j.GetProperty("personId").GetGuid());
        }

        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.equivalente"));
    }

    [LabFact]
    public async Task Mesma_chave_com_conteudo_diferente_devolve_409_sem_executar_a_criacao()
    {
        var (factory, wrapper) = Wrapped(Mode.Pass);
        await using var disposeFactory = factory;
        using var client = factory.CreateClient();
        var key = NewKey();
        var cpf = AdminApiCreateTests.Cpf();
        var first = await Send(Post(Payload("idem.conteudo", cpf: cpf), key, f.AdminToken), client);
        Assert.Equal(HttpStatusCode.Created, first.Status);
        var calls = wrapper().CreateCalls;
        var identities = await Count("SELECT count(*) FROM identity.identities");
        var corrBefore = await Count("SELECT count(*) FROM identity.admin_audit_events WHERE confirmed_change AND operation = 'CreateUser'");
        foreach (var different in new object[]
                 {
                     Payload("idem.conteudo", cpf: cpf, name: "Outro Nome Completo"), Payload("idem.conteudo", cpf: AdminApiCreateTests.Cpf()), Payload("idem.conteudo", cpf: cpf, phone: null),
                     Payload("idem.conteudo2", cpf: cpf), Payload("idem.conteudo", email: "outro@example.test", cpf: cpf),
                 })
        {
            var (status, j, body, _) = await Send(Post(different, key, f.AdminToken), client);
            Assert.Equal(HttpStatusCode.Conflict, status);
            Assert.Equal("urn:accessgateway:problem:idempotency-key-conflict", j.GetProperty("type").GetString());
            Assert.False(j.TryGetProperty("personId", out _));
            AssertSanitized(body);
        }

        Assert.Equal(calls, wrapper().CreateCalls); // CreateAsync não foi executado
        Assert.Equal(identities, await Count("SELECT count(*) FROM identity.identities"));
        Assert.Equal(corrBefore, await Count("SELECT count(*) FROM identity.admin_audit_events WHERE confirmed_change AND operation = 'CreateUser'"));
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.conteudo"));
        Assert.True(await Count("SELECT count(*) FROM identity.admin_audit_events WHERE result = 'Conflict' AND error_code = 'IdempotencyKeyConflict' AND NOT confirmed_change") >= 5);
    }

    [LabFact]
    public async Task Outro_administrador_com_a_mesma_chave_nao_recebe_o_resultado_do_primeiro()
    {
        var key = NewKey();
        var adminA = Forge.Token(d => d.Claims["sub"] = "idem-admin-a");
        var adminB = Forge.Token(d => d.Claims["sub"] = "idem-admin-b");
        var body = Payload("idem.atores", cpf: AdminApiCreateTests.Cpf());
        var first = await Send(Post(body, key, adminA));
        Assert.Equal(HttpStatusCode.Created, first.Status);

        // mesmo conteúdo e mesma chave por outro ator: NÃO é reenvio (a chave é do ator); o resultado do A não vaza
        var (sSame, jSame, bSame, _) = await Send(Post(body, key, adminB));
        Assert.Equal(HttpStatusCode.Conflict, sSame);
        Assert.Equal("urn:accessgateway:problem:conflict", jSame.GetProperty("type").GetString()); // conflito normal de unicidade
        Assert.DoesNotContain(first.Json.GetProperty("personId").GetString()!, bSame);
        Assert.False(jSame.TryGetProperty("idempotentReplay", out _));

        // outro conteúdo, mesma chave, outro ator: cadastro próprio, independente
        var other = await Send(Post(Payload("idem.atores.b", cpf: AdminApiCreateTests.Cpf()), key, adminB));
        Assert.Equal(HttpStatusCode.Created, other.Status);
        Assert.False(other.Json.GetProperty("idempotentReplay").GetBoolean());
        Assert.NotEqual(first.Json.GetProperty("personId").GetGuid(), other.Json.GetProperty("personId").GetGuid());
        Assert.Equal(2, await Count("SELECT count(*) FROM identity.admin_idempotency_keys k JOIN identity.identities i ON i.id = k.person_id WHERE i.username LIKE 'idem.atores%'"));
        // e cada ator reenvia o seu
        Assert.True((await Send(Post(body, key, adminA))).Json.GetProperty("idempotentReplay").GetBoolean());
        Assert.True((await Send(Post(Payload("idem.atores.b", cpf: AdminApiCreateTests.Cpf()), key, adminB))).Status == HttpStatusCode.Conflict); // outro CPF ⇒ conteúdo diferente do B original
    }

    [LabFact]
    public async Task Chaves_diferentes_com_o_mesmo_conteudo_nao_sao_reenvio()
    {
        var body = Payload("idem.duas.chaves", cpf: AdminApiCreateTests.Cpf());
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(body, NewKey(), f.AdminToken))).Status);
        var (status, j, _, _) = await Send(Post(body, NewKey(), f.AdminToken));
        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Equal("urn:accessgateway:problem:conflict", j.GetProperty("type").GetString());
        Assert.Equal(1, await UserRows("idem.duas.chaves"));
    }

    [LabFact]
    public async Task Falhas_de_validacao_e_de_conflito_nao_consomem_a_chave()
    {
        var key = NewKey();
        var cpf = AdminApiCreateTests.Cpf();
        var invalid = await Send(Post(Payload("idem.reuso", email: "isto-nao-e-email", cpf: cpf), key, f.AdminToken));
        Assert.Equal(HttpStatusCode.BadRequest, invalid.Status);
        var created = await Send(Post(Payload("idem.reuso", cpf: cpf), key, f.AdminToken)); // a mesma chave, agora com dados válidos: cria
        Assert.Equal(HttpStatusCode.Created, created.Status);
        Assert.False(created.Json.GetProperty("idempotentReplay").GetBoolean());
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.reuso"));
    }

    [LabFact]
    public async Task O_reenvio_mostra_o_estado_atual_da_identidade_mas_continua_sendo_201_e_nao_recria()
    {
        var key = NewKey();
        var cpf = AdminApiCreateTests.Cpf();
        var body = Payload("idem.estado.atual", cpf: cpf);
        var first = await Send(Post(body, key, f.AdminToken));
        var id = first.Json.GetProperty("personId").GetGuid();
        var put = new HttpRequestMessage(HttpMethod.Put, $"/api/admin/users/{id}") { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent("{\"fullName\":\"Nome Alterado Depois\",\"expectedVersion\":1}", Encoding.UTF8, "application/json") };
        Assert.Equal(HttpStatusCode.OK, (await Send(put)).Status);
        var (status, j, _, _) = await Send(Post(body, key, f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, status);
        Assert.True(j.GetProperty("idempotentReplay").GetBoolean());
        Assert.Equal((id, "Nome Alterado Depois", 2L), (j.GetProperty("personId").GetGuid(), j.GetProperty("fullName").GetString(), j.GetProperty("identityVersion").GetInt64())); // documentado: estado ATUAL
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.estado.atual"));
    }

    // ---------- concorrência ----------

    [LabFact]
    public async Task Duas_e_dez_requisicoes_simultaneas_com_a_mesma_chave_criam_uma_unica_identidade()
    {
        foreach (var n in new[] { 2, 10 })
        {
            var key = NewKey();
            var username = $"idem.corrida{n}";
            var body = Payload(username, cpf: AdminApiCreateTests.Cpf());
            var results = await Task.WhenAll(Enumerable.Range(0, n).Select(_ => Send(Post(body, key, f.AdminToken))));
            Assert.All(results, r => Assert.Equal(HttpStatusCode.Created, r.Status));
            Assert.Equal(1, results.Count(r => !r.Json.GetProperty("idempotentReplay").GetBoolean())); // somente uma executou a criação
            Assert.Equal(n - 1, results.Count(r => r.Json.GetProperty("idempotentReplay").GetBoolean()));
            Assert.Single(results.Select(r => r.Json.GetProperty("personId").GetGuid()).Distinct());
            Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(username)); // uma identidade, uma reserva, uma operação CreateUser, um evento confirmado, uma chave
        }
    }

    [LabFact]
    public async Task Concorrencia_com_chaves_iguais_e_conteudos_diferentes_executa_uma_e_recusa_as_outras()
    {
        var key = NewKey();
        var results = await Task.WhenAll(Enumerable.Range(0, 6).Select(i => Send(Post(Payload($"idem.mistura{i}", cpf: AdminApiCreateTests.Cpf()), key, f.AdminToken))));
        Assert.Equal(1, results.Count(r => r.Status == HttpStatusCode.Created));
        Assert.Equal(5, results.Count(r => r.Status == HttpStatusCode.Conflict && r.Json.GetProperty("type").GetString() == "urn:accessgateway:problem:idempotency-key-conflict"));
        Assert.Equal(1, await Count("SELECT count(*) FROM identity.identities WHERE username LIKE 'idem.mistura%'"));
    }

    // ---------- atomicidade ----------

    [LabFact]
    public async Task Falha_ao_gravar_o_resultado_de_idempotencia_desfaz_tudo_e_a_mesma_chave_pode_ser_repetida()
    {
        await Admin("CREATE FUNCTION public.lab_fail_idem() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na idempotencia'; END $$; "
                    + "CREATE TRIGGER lab_fail_idem BEFORE INSERT ON identity.admin_idempotency_keys FOR EACH ROW EXECUTE FUNCTION public.lab_fail_idem()");
        var key = NewKey();
        var body = Payload("idem.rollback", cpf: AdminApiCreateTests.Cpf());
        try
        {
            var before = (await Count("SELECT count(*) FROM identity.identities"), await Count("SELECT count(*) FROM identity.username_reservations"), await Count("SELECT count(*) FROM identity.provisioning_operations"), await Count("SELECT count(*) FROM identity.admin_audit_events WHERE confirmed_change"));
            var (status, _, text, _) = await Send(Post(body, key, f.AdminToken));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            Assert.DoesNotContain("outcome-unknown", text); // comprovado: nada gravado
            Assert.DoesNotContain("falha de laboratorio", text);
            Assert.Equal(before, (await Count("SELECT count(*) FROM identity.identities"), await Count("SELECT count(*) FROM identity.username_reservations"), await Count("SELECT count(*) FROM identity.provisioning_operations"), await Count("SELECT count(*) FROM identity.admin_audit_events WHERE confirmed_change")));
        }
        finally
        {
            await Admin("DROP TRIGGER IF EXISTS lab_fail_idem ON identity.admin_idempotency_keys; DROP FUNCTION IF EXISTS public.lab_fail_idem()");
        }

        var retry = await Send(Post(body, key, f.AdminToken)); // mesma chave: nada ficou preso
        Assert.Equal(HttpStatusCode.Created, retry.Status);
        Assert.False(retry.Json.GetProperty("idempotentReplay").GetBoolean());
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.rollback"));
    }

    [LabFact]
    public async Task Falha_na_auditoria_ou_na_outbox_tambem_desfaz_a_chave()
    {
        var key = NewKey();
        var body = Payload("idem.rollback.outbox", cpf: AdminApiCreateTests.Cpf());
        await Admin("CREATE FUNCTION public.lab_fail_ops_idem() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio'; END $$; "
                    + "CREATE TRIGGER lab_fail_ops_idem BEFORE INSERT ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION public.lab_fail_ops_idem()");
        try
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Send(Post(body, key, f.AdminToken))).Status);
            Assert.Equal((0L, 0L, 0L, 0L, 0L), await Counts("idem.rollback.outbox"));
            Assert.Equal(0, await Count($"SELECT count(*) FROM identity.admin_idempotency_keys k JOIN identity.identities i ON i.id = k.person_id WHERE i.username = 'idem.rollback.outbox'"));
        }
        finally
        {
            await Admin("DROP TRIGGER IF EXISTS lab_fail_ops_idem ON identity.provisioning_operations; DROP FUNCTION IF EXISTS public.lab_fail_ops_idem()");
        }

        Assert.Equal(HttpStatusCode.Created, (await Send(Post(body, key, f.AdminToken))).Status);
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.rollback.outbox"));
    }

    // ---------- resultado desconhecido ----------

    [LabFact]
    public async Task Perda_de_resposta_depois_do_commit_o_reenvio_com_a_mesma_chave_devolve_o_resultado_confirmado()
    {
        var (lost, lostWrapper) = Wrapped(Mode.CommitThenUnknown);
        await using var disposeLost = lost;
        using var lostClient = lost.CreateClient();
        var key = NewKey();
        var body = Payload("idem.ack.perdido", cpf: AdminApiCreateTests.Cpf());
        var (status, j, text, _) = await Send(Post(body, key, f.AdminToken), lostClient);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Equal("urn:accessgateway:problem:outcome-unknown", j.GetProperty("type").GetString());
        Assert.Contains("MESMA Idempotency-Key", j.GetProperty("detail").GetString());
        Assert.DoesNotContain("\"Succeeded\"", text); // nunca afirma sucesso sem prova
        Assert.Equal(1, lostWrapper().CreateCalls); // sem repetição automática
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.ack.perdido")); // o commit de fato ocorreu

        var (s2, j2, _, r2) = await Send(Post(body, key, f.AdminToken)); // cliente repete, agora com a API íntegra
        Assert.Equal(HttpStatusCode.Created, s2);
        Assert.True(j2.GetProperty("idempotentReplay").GetBoolean());
        Assert.Equal("true", r2.Headers.GetValues("Idempotent-Replayed").Single());
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.ack.perdido")); // continua uma só
        // mesmo na API que "perde a resposta" de novo, a repetição vira reenvio (nunca nova criação)
        var (s3, j3, _, _) = await Send(Post(body, key, f.AdminToken), lostClient);
        Assert.Equal(HttpStatusCode.Created, s3);
        Assert.True(j3.GetProperty("idempotentReplay").GetBoolean());
        Assert.Equal(1, lostWrapper().CreateCalls); // reenvio resolvido antes de chamar o serviço de criação
    }

    [LabFact]
    public async Task Resultado_desconhecido_sem_commit_o_reenvio_com_a_mesma_chave_cria_uma_unica_vez()
    {
        var (unknown, wrapper) = Wrapped(Mode.UnknownOnly);
        await using var disposeUnknown = unknown;
        using var client = unknown.CreateClient();
        var key = NewKey();
        var body = Payload("idem.sem.commit", cpf: AdminApiCreateTests.Cpf());
        var (status, j, _, _) = await Send(Post(body, key, f.AdminToken), client);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Equal("urn:accessgateway:problem:outcome-unknown", j.GetProperty("type").GetString());
        Assert.Equal(1, wrapper().CreateCalls);
        Assert.Equal((0L, 0L, 0L, 0L, 0L), await Counts("idem.sem.commit"));
        Assert.True(await Count("SELECT count(*) FROM identity.admin_audit_events WHERE result = 'OutcomeUnknown' AND operation = 'CreateUser' AND NOT confirmed_change") >= 1);

        var retry = await Send(Post(body, key, f.AdminToken)); // API íntegra
        Assert.Equal(HttpStatusCode.Created, retry.Status);
        Assert.False(retry.Json.GetProperty("idempotentReplay").GetBoolean());
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.sem.commit"));
        Assert.True((await Send(Post(body, key, f.AdminToken))).Json.GetProperty("idempotentReplay").GetBoolean());
    }

    // ---------- segurança ----------

    [LabFact]
    public async Task Autenticacao_autorizacao_e_rate_limit_continuam_valendo_inclusive_para_reenvios()
    {
        var key = NewKey();
        var body = Payload("idem.seguranca", cpf: AdminApiCreateTests.Cpf());
        var before = await Count("SELECT count(*) FROM identity.identities");
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Post(body, key, null))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Post(body, key, "lixo"))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Post(body, key, f.OtherAppToken))).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(Post(body, key, f.OwnerToken))).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(Post(body, key, Forge.Token(groups: ["home-admin"])))).Status);
        Assert.Equal(before, await Count("SELECT count(*) FROM identity.identities"));

        // um não autorizado não consulta resultados: nem de uma chave já confirmada
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(body, key, f.AdminToken))).Status);
        var (forbiddenStatus, forbiddenJson, b403, _) = await Send(AdminApiCreateTests.Post(body, f.OwnerToken, idempotencyKey: key));
        var s403 = forbiddenStatus;
        Assert.Equal(HttpStatusCode.Forbidden, s403);
        Assert.DoesNotContain("personId", b403);

        // rate limit: o reenvio também consome a cota de escrita
        var clock = new ManualClock(new DateTimeOffset(2026, 10, 20, 12, 0, 0, TimeSpan.Zero));
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:WritePermitLimit"] = "2";
        await using var limited = f.Lab.Factory(cfg, s => { s.RemoveAll<TimeProvider>(); s.AddSingleton<TimeProvider>(clock); });
        using var client = limited.CreateClient();
        var token = Forge.Token(d => d.Claims["sub"] = "idem-limitado");
        var k2 = NewKey();
        var b2 = Payload("idem.limite", cpf: AdminApiCreateTests.Cpf());
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(b2, k2, token), client)).Status);
        Assert.True((await Send(Post(b2, k2, token), client)).Json.GetProperty("idempotentReplay").GetBoolean());
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Send(Post(b2, k2, token), client)).Status);
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts("idem.limite"));
    }

    [LabFact]
    public async Task A_tabela_so_guarda_valores_nao_reversiveis_e_logs_nao_levam_chave_cpf_nem_dados()
    {
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        var key = NewKey();
        var cpf = AdminApiCreateTests.Cpf();
        var body = Payload("idem.sigilo", cpf: cpf, name: "Nome Sigiloso Silva");
        await Send(Post(body, key, f.AdminToken), client);
        await Send(Post(body, key, f.AdminToken), client); // reenvio
        await Send(Post(Payload("idem.sigilo", cpf: cpf, name: "Outro Nome Sigiloso"), key, f.AdminToken), client); // 409
        await Send(Post(body, "chave-invalida-xyz", f.AdminToken), client); // 400

        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT string_agg(concat_ws('|', encode(key_id, 'hex'), encode(request_fingerprint, 'hex'), encode(actor_id, 'hex'), person_id, operation, state, created_at, completed_at), E'\\n') FROM identity.admin_idempotency_keys", c);
        var dump = (string)(await cmd.ExecuteScalarAsync())!;
        foreach (var secret in new[] { key, key.Replace("-", ""), cpf, "Nome Sigiloso", "sigilo", "@example.test", f.AdminToken, LabEnv.RolePassword, "eyJ", Convert.ToHexString(Encoding.UTF8.GetBytes(key)).ToLowerInvariant(), Convert.ToHexString(Encoding.UTF8.GetBytes(cpf)).ToLowerInvariant() })
            Assert.DoesNotContain(secret, dump, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(["key_id", "request_fingerprint", "actor_id", "person_id", "operation", "state", "created_at", "completed_at"],
            await Strings("SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='admin_idempotency_keys' ORDER BY ordinal_position"));
        Assert.Equal(1, await Count("SELECT count(*) FROM identity.admin_idempotency_keys WHERE octet_length(key_id) = 32 AND octet_length(request_fingerprint) = 32 AND octet_length(actor_id) = 32 AND state = 'Completed'  AND operation = 'CreateUser' AND person_id IN (SELECT id FROM identity.identities WHERE username = 'idem.sigilo')"));

        string logs;
        lock (factory.Logs.Lines) logs = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("IdempotentReplay", logs);
        foreach (var secret in new[] { key, key.Replace("-", ""), "chave-invalida-xyz", cpf, "Nome Sigiloso", "idem.sigilo", f.AdminToken, LabEnv.WritePassword, Convert.ToHexString(Encoding.UTF8.GetBytes(key)) })
            Assert.DoesNotContain(secret, logs, StringComparison.OrdinalIgnoreCase);
        // eventos de auditoria também não levam a chave
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE position('{key}' in concat_ws(' ', correlation_id, error_code, actor_subject)) > 0"));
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

    [LabFact]
    public async Task Privilegios_agw_api_insere_e_consulta_sem_alterar_e_os_demais_papeis_nao_tem_acesso()
    {
        NpgsqlDataSource For(string role, string pw) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = role, Password = pw }.ConnectionString);
        await using var api = For("agw_api", LabEnv.WritePassword);
        await using var ro = For("agw_api_ro", LabEnv.RolePassword);
        static async Task<string?> Err(NpgsqlDataSource ds, string sql)
        {
            await using var cmd = ds.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        const string table = "identity.admin_idempotency_keys";
        Assert.Null(await Err(api, $"SELECT count(*) FROM {table}"));
        // INSERT autorizado: só falha pela FK (23503), nunca por privilégio — e a FK adiada só é cobrada no commit
        var insert = $"INSERT INTO {table} (key_id, request_fingerprint, actor_id, person_id, operation, state) VALUES (decode(repeat('ab', 32), 'hex'), decode(repeat('cd', 32), 'hex'), decode(repeat('ef', 32), 'hex'), gen_random_uuid(), 'CreateUser', 'Completed')";
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, await Err(api, insert));
        foreach (var sql in new[] { $"UPDATE {table} SET state = 'Completed'", $"DELETE FROM {table}", $"TRUNCATE {table}", $"ALTER TABLE {table} DISABLE TRIGGER ALL", $"DROP TABLE {table}" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, sql));
        foreach (var sql in new[] { $"SELECT * FROM {table}", $"SELECT count(*) FROM {table}", insert, $"UPDATE {table} SET state = 'Completed'", $"DELETE FROM {table}" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(ro, sql));
        await Admin("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_nobody') THEN CREATE ROLE agw_nobody NOLOGIN; END IF; END $$");
        await using var c2 = new NpgsqlConnection(f.Lab.AdminConnection);
        await c2.OpenAsync();
        foreach (var role in new[] { "agw_worker", "agw_monitor", "agw_nobody" })
        {
            await using var cmd = new NpgsqlCommand($"SET ROLE {role}; SELECT count(*) FROM {table}", c2);
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync())).SqlState);
            await using var reset = new NpgsqlCommand("RESET ROLE", c2);
            await reset.ExecuteNonQueryAsync();
        }

        Assert.Equal(["INSERT", "SELECT"], await Strings("SELECT DISTINCT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'agw_api' AND table_name = 'admin_idempotency_keys' ORDER BY 1"));
        Assert.Empty(await Strings("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee IN ('agw_api_ro', 'agw_worker', 'agw_monitor', 'PUBLIC') AND table_name = 'admin_idempotency_keys'"));
    }

    [LabFact]
    public async Task Chave_de_idempotencia_ausente_ou_insegura_impede_a_API_de_iniciar()
    {
        var cases = new Dictionary<string, Action<Dictionary<string, string?>, ApiLab>>
        {
            ["sem arquivo configurado"] = (c, _) => c.Remove("AdminApi:Idempotency:HmacKeyFile"),
            ["arquivo inexistente"] = (c, _) => c["AdminApi:Idempotency:HmacKeyFile"] = "/nao/existe.key",
            ["mesmo arquivo da chave HMAC do CPF"] = (c, _) => c["AdminApi:Idempotency:HmacKeyFile"] = c["AdminApi:Cpf:HmacKeyFile"],
        };
        foreach (var (name, mutate) in cases)
        {
            var cfg = f.Lab.Config();
            mutate(cfg, f.Lab);
            await using var factory = f.Lab.Factory(cfg);
            var e = Record.Exception(() => factory.CreateClient());
            Assert.True(e is not null, $"'{name}' deveria impedir a partida");
        }

        // conteúdo inválido, material trivial, igual ao HMAC do CPF e permissões amplas
        var dir = Directory.CreateTempSubdirectory("idemkeys").FullName;
        var cpfHmac = f.Lab.Config()["AdminApi:Cpf:HmacKeyFile"]!;
        var files = new Dictionary<string, string>
        {
            ["curta"] = Convert.ToBase64String(new byte[16].Select((_, i) => (byte)(i + 1)).ToArray()),
            ["trivial"] = Convert.ToBase64String(new byte[32]),
            ["nao-base64"] = "isto não é base64 !!!",
            ["igual-ao-cpf"] = File.ReadAllText(cpfHmac),
        };
        foreach (var (name, content) in files)
        {
            var path = Path.Combine(dir, name + ".key");
            await File.WriteAllTextAsync(path, content);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var cfg = f.Lab.Config();
            cfg["AdminApi:Idempotency:HmacKeyFile"] = path;
            await using var factory = f.Lab.Factory(cfg);
            Assert.True(Record.Exception(() => factory.CreateClient()) is not null, $"'{name}' deveria impedir a partida");
        }

        if (!OperatingSystem.IsWindows())
        {
            var wide = Path.Combine(dir, "ampla.key");
            await File.WriteAllTextAsync(wide, Convert.ToBase64String(Enumerable.Range(0, 32).Select(n => (byte)(n * 7 + 3)).ToArray()));
            File.SetUnixFileMode(wide, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            var cfg = f.Lab.Config();
            cfg["AdminApi:Idempotency:HmacKeyFile"] = wide;
            await using var factory = f.Lab.Factory(cfg);
            Assert.True(Record.Exception(() => factory.CreateClient()) is not null, "permissões amplas deveriam impedir a partida");
        }
    }
}
