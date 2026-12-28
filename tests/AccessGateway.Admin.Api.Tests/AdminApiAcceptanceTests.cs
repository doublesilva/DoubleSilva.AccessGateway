using Microsoft.AspNetCore.Builder;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AccessGateway.Identity.Application;
using AccessGateway.Identity.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.7.2 — POST /api/invitations/accept (público). Banco novo por classe.</summary>
[Collection("api-lab")]
public class AdminApiAcceptanceTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private const string Accept = "/api/invitations/accept";

    private static int _seq = 500;

    private enum Mode { Pass, CommitThenUnknown, UnknownOnly }

    private sealed class Wrap(IIdentityService real, Mode mode) : IIdentityService
    {
        public int Calls;

        public async Task<IdentityResult<IdentityView>> CreateAsync(CreateIdentityCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null)
        {
            Interlocked.Increment(ref Calls);
            if (mode == Mode.UnknownOnly) return Unknown();
            var result = await real.CreateAsync(command, cancellationToken, audit, idempotency, invitation);
            return mode == Mode.CommitThenUnknown ? Unknown() : result;
        }

        private static IdentityResult<IdentityView> Unknown()
            => (IdentityResult<IdentityView>)typeof(IdentityResult<IdentityView>).GetMethod("Failed", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [ApplicationError.StorageFailure, StorageOutcome.Unknown])!;

        public Task<IdentityResult<IdentityView>> GetAsync(Guid personId, CancellationToken cancellationToken = default) => real.GetAsync(personId, cancellationToken);

        public Task<IdentityResult<IdentityView>> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default) => real.GetByUsernameAsync(username, cancellationToken);

        public Task<IdentityResult<IdentityView>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => real.UpdateProfileAsync(command, cancellationToken, audit);

        public Task<IdentityResult<IdentityView>> ActivateAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => real.ActivateAsync(personId, expectedVersion, cancellationToken, audit);

        public Task<IdentityResult<IdentityView>> DisableAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => real.DisableAsync(personId, expectedVersion, cancellationToken, audit);
    }

    /// <summary>Faz a origem (IP) da conexão vir de um cabeçalho SÓ nos testes, para exercitar o limite por origem.</summary>
    private sealed class OriginFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((ctx, n) =>
            {
                if (ctx.Request.Headers.TryGetValue("X-Test-Origin", out var ip) && System.Net.IPAddress.TryParse(ip, out var parsed)) ctx.Connection.RemoteIpAddress = parsed;
                return n();
            });
            next(app);
        };
    }

    private (ApiFactory Factory, Func<Wrap> Wrapper) Wrapped(Mode mode)
    {
        Wrap? wrap = null;
        var factory = f.Lab.Factory(null, s =>
        {
            s.RemoveAll<AcceptIdentity>();
            s.AddSingleton(sp => new AcceptIdentity(wrap = new Wrap(new IdentityService(new IdentityStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("accept")), sp.GetRequiredService<AccessGateway.Identity.Protection.ICpfProtector>()), mode)));
        });
        return (factory, () => wrap!);
    }

    private async Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Send(HttpRequestMessage r, HttpClient? client = null)
    {
        var (s, b, res) = await Http.SendAsync(client ?? f.Client, r);
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b, res);
    }

    private static HttpRequestMessage Post(object body, string? origin = null, string? bearer = null)
    {
        var r = new HttpRequestMessage(HttpMethod.Post, Accept) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };
        if (origin is not null) r.Headers.TryAddWithoutValidation("X-Test-Origin", origin);
        if (bearer is not null) r.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", bearer);
        return r;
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

    private static string NewEmail() => $"aceita{Interlocked.Increment(ref _seq)}.{Guid.NewGuid():N}"[..40] + "@example.test";

    /// <summary>Cria o convite pela API administrativa (único lugar em que o token aparece).</summary>
    private async Task<(string Token, string Email, Guid Id)> NewInvitation(string? email = null)
    {
        email ??= NewEmail();
        var r = new HttpRequestMessage(HttpMethod.Post, "/api/admin/invitations") { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent(JsonSerializer.Serialize(new { email }), Encoding.UTF8, "application/json") };
        var (status, j, _, _) = await Send(r);
        Assert.Equal(HttpStatusCode.Created, status);
        return (j.GetProperty("token").GetString()!, email, j.GetProperty("invitationId").GetGuid());
    }

    private static object Form(string token, string username, string? cpf = null, string name = "Convidado Aceitou Silva", string? phone = "(51) 97777-0001")
        => new { token, username, fullName = name, cpf = cpf ?? AdminApiCreateTests.Cpf(), phone };

    private static string NewUser() => $"aceita{Interlocked.Increment(ref _seq)}";

    private static byte[] HashOf(string token) => SHA256.HashData(Convert.FromBase64String(token["agwi_".Length..].Replace('-', '+').Replace('_', '/') + "="));

    private static void AssertSanitized(string body)
    {
        foreach (var forbidden in new[] { "Exception", "   at ", "Npgsql", "SELECT ", "identity.", "StackTrace", "password", "Host=" })
            Assert.DoesNotContain(forbidden, body, StringComparison.OrdinalIgnoreCase);
    }

    private async Task<(long Identities, long Reservations, long Ops, long Accept, long Consumed)> Counts(string username, Guid invitation)
        => (await Count($"SELECT count(*) FROM identity.identities WHERE username = '{username}'"), await Count($"SELECT count(*) FROM identity.username_reservations WHERE username = '{username}'"),
            await Count($"SELECT count(*) FROM identity.provisioning_operations o JOIN identity.identities i ON i.id = o.person_id WHERE i.username = '{username}' AND o.kind = 'CreateUser'"),
            await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'AcceptInvitation' AND actor_subject = '{invitation}' AND confirmed_change"),
            await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{invitation}' AND consumed_at IS NOT NULL AND consumed_person_id IS NOT NULL"));

    // ---------- sucesso ----------

    [LabFact]
    public async Task Aceitar_convite_valido_sem_autenticacao_cria_a_identidade_Pending_com_o_email_do_convite_e_consome_o_convite()
    {
        var (token, email, invitation) = await NewInvitation();
        var username = NewUser();
        var cpf = AdminApiCreateTests.Cpf();
        var (status, j, body, res) = await Send(Post(new { token, username, fullName = "Convidado Aceitou Silva", cpf, phone = "(51) 97777-0001" })); // sem Authorization
        Assert.Equal(HttpStatusCode.Created, status);
        Assert.Contains("no-store", res.Headers.CacheControl!.ToString());
        Assert.Equal(["directoryProvisioning", "message", "nextStep", "passwordSetupExpiresAt", "passwordSetupToken", "personId", "status", "username"], j.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal((username, "Pending", "Pending", "SetInitialPassword"), (j.GetProperty("username").GetString(), j.GetProperty("status").GetString(), j.GetProperty("directoryProvisioning").GetString(), j.GetProperty("nextStep").GetString()));
        Assert.Contains("BLOQUEADA", j.GetProperty("message").GetString());
        Assert.Matches("^agwp_[A-Za-z0-9_-]{43}$", j.GetProperty("passwordSetupToken").GetString()!);
        foreach (var secret in new[] { cpf, token, token[5..], email, "cpf", "hmac", "cipher", "Convidado Aceitou" }) Assert.DoesNotContain(secret, body, StringComparison.OrdinalIgnoreCase);

        var id = j.GetProperty("personId").GetGuid();
        Assert.Equal(email, (await Strings($"SELECT email FROM identity.identities WHERE id = '{id}'")).Single()); // e-mail vindo do convite
        Assert.Equal("Pending:1", (await Strings($"SELECT status || ':' || version FROM identity.identities WHERE id = '{id}'")).Single());
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(username, invitation));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND kind = 'CreateUser' AND state = 'Pending' AND attempts = 0"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations v JOIN identity.identities i ON i.id = v.consumed_person_id JOIN identity.admin_audit_events a ON a.person_id = i.id WHERE v.invitation_id = '{invitation}' AND v.consumed_at = i.created_at AND a.occurred_at = i.created_at AND a.actor_issuer = 'system:invitation-acceptance' AND a.person_id = '{id}'")); // evento de sistema, mesma transação
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'CreateUser' AND person_id = '{id}'")); // nada atribuído ao administrador emissor
        var stored = (await Strings($"SELECT encode(cpf_ciphertext, 'hex') FROM identity.identities WHERE id = '{id}'")).Single();
        Assert.DoesNotContain(Convert.ToHexString(Encoding.ASCII.GetBytes(cpf)).ToLowerInvariant(), stored); // CPF cifrado

        // a listagem administrativa passa a mostrar Consumed, ainda sem token
        var list = await Send(Http.Get("/api/admin/invitations?email=" + Uri.EscapeDataString(email), f.AdminToken));
        Assert.Equal("Consumed", list.Json.GetProperty("items")[0].GetProperty("status").GetString());
        Assert.DoesNotContain(token[5..], list.Body);
    }

    [LabFact]
    public async Task O_email_vem_somente_do_convite_e_campos_adicionais_sao_rejeitados()
    {
        var (token, email, invitation) = await NewInvitation();
        var username = NewUser();
        foreach (var extra in new[] { "email", "status", "roles", "groups", "password", "personId", "id", "Token" })
        {
            var body = new Dictionary<string, object?> { ["token"] = token, ["username"] = username, ["fullName"] = "Nome Silva Completo", ["cpf"] = AdminApiCreateTests.Cpf(), [extra] = extra == "email" ? "outro@example.test" : "x" };
            var (status, j, text, _) = await Send(Post(body));
            Assert.Equal(HttpStatusCode.BadRequest, status);
            Assert.Equal("urn:accessgateway:problem:forbidden-field", j.GetProperty("type").GetString());
            Assert.DoesNotContain("outro@example.test", text);
        }

        Assert.Equal((0L, 0L, 0L, 0L, 0L), await Counts(username, invitation)); // nada criado, convite intacto
        var ok = await Send(Post(Form(token, username)));
        Assert.Equal(HttpStatusCode.Created, ok.Status);
        Assert.Equal(email, (await Strings($"SELECT email FROM identity.identities WHERE id = '{ok.Json.GetProperty("personId").GetGuid()}'")).Single());
    }

    // ---------- convite inválido (resposta uniforme) ----------

    [LabFact]
    public async Task Inexistente_malformado_expirado_revogado_e_consumido_respondem_exatamente_igual_e_nao_criam_nada()
    {
        var expiredByTime = ("agwi_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
        var expiredHash = HashOf(expiredByTime);
        await Admin($"INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at) VALUES (gen_random_uuid(), '{NewEmail()}', decode('{Convert.ToHexString(expiredHash)}', 'hex'), 'https://i', 's', now() - interval '3 days', now() - interval '1 day')");
        var revoked = await NewInvitation();
        await Admin($"UPDATE identity.invitations SET revoked_at = now() WHERE invitation_id = '{revoked.Id}'");
        var consumed = await NewInvitation();
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(Form(consumed.Token, NewUser())))).Status);
        var identities = await Count("SELECT count(*) FROM identity.identities");

        var tokens = new[]
        {
            "agwi_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_'), // formato válido, inexistente
            expiredByTime, revoked.Token, consumed.Token, // expirado, revogado, consumido
            "", "lixo", "agwi_", "agwi_curto", "AGWI_" + new string('A', 43), "agwi_" + new string('A', 44), "agwi_" + new string((char)33, 43), "agwi_" + new string('A', 43) + " ",
        };
        string? firstBody = null;
        foreach (var t in tokens)
        {
            var (status, j, body, res) = await Send(Post(Form(t, NewUser())));
            Assert.True(status == HttpStatusCode.BadRequest || status == HttpStatusCode.RequestEntityTooLarge, $"'{(t.Length > 20 ? t[..20] : t)}' devolveu {(int)status}");
            if (status != HttpStatusCode.BadRequest) continue; // corpo gigante: recusado antes do token
            Assert.Equal("urn:accessgateway:problem:invalid-invitation", j.GetProperty("type").GetString());
            firstBody ??= body;
            Assert.Equal(firstBody, body); // mesma resposta para todos: sem distinguir o motivo
            Assert.DoesNotContain("@", body);
            Assert.Contains("no-store", res.Headers.CacheControl!.ToString());
        }

        Assert.Equal(identities, await Count("SELECT count(*) FROM identity.identities"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{revoked.Id}' AND consumed_at IS NULL AND revoked_at IS NOT NULL"));
    }

    // ---------- dados da pessoa ----------

    [LabFact]
    public async Task Username_duplicado_devolve_409_e_o_convite_continua_valido()
    {
        await Send(Post(Form((await NewInvitation()).Token, "username.ocupado")));
        var (token, _, invitation) = await NewInvitation();
        var (status, j, _, _) = await Send(Post(Form(token, "username.ocupado")));
        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Equal("urn:accessgateway:problem:username-unavailable", j.GetProperty("type").GetString());
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{invitation}' AND consumed_at IS NOT NULL"));
        var other = NewUser();
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(Form(token, other)))).Status);
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(other, invitation));
    }

    [LabFact]
    public async Task CPF_ou_email_em_uso_devolve_409_generico_sem_revelar_quem_esta_cadastrado()
    {
        var (token, _, invitation) = await NewInvitation();
        var username = NewUser();
        var (status, j, body, _) = await Send(Post(Form(token, username, cpf: ApiLab.SeededCpf))); // CPF da identidade semeada
        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Equal("urn:accessgateway:problem:registration-conflict", j.GetProperty("type").GetString());
        Assert.False(j.TryGetProperty("fields", out _));
        foreach (var w in new[] { "Cpf", "cpf", ApiLab.SeededCpf, "Email", "maria" }) Assert.DoesNotContain(w, body, StringComparison.OrdinalIgnoreCase);
        Assert.Equal((0L, 0L, 0L, 0L, 0L), await Counts(username, invitation));
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(Form(token, username)))).Status); // com um CPF livre, o mesmo convite funciona
    }

    [LabFact]
    public async Task Dados_invalidos_devolvem_400_com_campo_e_codigo_sem_ecoar_valores_e_nao_consomem()
    {
        var (token, _, invitation) = await NewInvitation();
        var before = await Count("SELECT count(*) FROM identity.identities");
        foreach (var (field, body) in new (string, object)[]
                 {
                     ("Cpf", Form(token, NewUser(), cpf: "11111111111")), ("Cpf", Form(token, NewUser(), cpf: "123")), ("Cpf", new { token, username = NewUser(), fullName = "Nome Silva Completo" }),
                     ("Username", Form(token, "A B!")), ("Username", Form(token, "")), ("FullName", Form(token, NewUser(), name: "")), ("FullName", Form(token, NewUser(), name: "A1")),
                     ("Phone", Form(token, NewUser(), phone: "abc")),
                 })
        {
            var (status, j, text, _) = await Send(Post(body));
            Assert.Equal(HttpStatusCode.BadRequest, status);
            Assert.Equal("urn:accessgateway:problem:validation", j.GetProperty("type").GetString());
            Assert.Contains(field, j.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("field").GetString()).ToArray());
            Assert.DoesNotContain("Email", text);
            foreach (var echoed in new[] { "11111111111", "A B!", "abc" }) Assert.DoesNotContain(echoed, text);
            AssertSanitized(text);
        }

        foreach (var raw in new[] { "{ilegivel", "null", "[]", "\"texto\"", new string('x', 6000) })
            Assert.Equal(HttpStatusCode.BadRequest, (await Send(new HttpRequestMessage(HttpMethod.Post, Accept) { Content = new StringContent(raw, Encoding.UTF8, "application/json") })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(Post(new { token, username = 123, fullName = "Nome Silva", cpf = AdminApiCreateTests.Cpf() }))).Status); // tipo errado
        Assert.Equal(before, await Count("SELECT count(*) FROM identity.identities"));
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{invitation}' AND consumed_at IS NOT NULL"));
    }

    // ---------- consumo único ----------

    [LabFact]
    public async Task Dez_aceitacoes_simultaneas_do_mesmo_token_criam_uma_unica_identidade()
    {
        var (token, _, invitation) = await NewInvitation();
        var users = Enumerable.Range(0, 10).Select(_ => NewUser()).ToArray();
        var results = await Task.WhenAll(users.Select(u => Send(Post(Form(token, u)))));
        Assert.Equal(1, results.Count(r => r.Status == HttpStatusCode.Created));
        var summary = string.Join(" ", results.Select(r => (int)r.Status + ":" + (r.Json.ValueKind == JsonValueKind.Object && r.Json.TryGetProperty("type", out var t) ? t.GetString()!.Split(':').Last() : "-")));
        Assert.True(9 == results.Count(r => r.Status == HttpStatusCode.BadRequest && r.Json.GetProperty("type").GetString()!.EndsWith("invalid-invitation")), summary);
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.identities WHERE username IN ({string.Join(',', users.Select(u => $"'{u}'"))})"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.username_reservations WHERE username IN ({string.Join(',', users.Select(u => $"'{u}'"))})"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations o JOIN identity.identities i ON i.id = o.person_id WHERE i.username IN ({string.Join(',', users.Select(u => $"'{u}'"))}) AND o.kind = 'CreateUser'"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{invitation}' AND consumed_at IS NOT NULL"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'AcceptInvitation' AND actor_subject = '{invitation}' AND confirmed_change"));

        // outro convite, mesmo username escolhido por dois convidados ao mesmo tempo: um só fica com ele
        var (t1, _, i1) = await NewInvitation();
        var (t2, _, i2) = await NewInvitation();
        var shared = NewUser();
        var race = await Task.WhenAll(Send(Post(Form(t1, shared))), Send(Post(Form(t2, shared))));
        Assert.Equal(1, race.Count(r => r.Status == HttpStatusCode.Created));
        Assert.Equal(1, race.Count(r => r.Status == HttpStatusCode.Conflict));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id IN ('{i1}', '{i2}') AND consumed_at IS NOT NULL")); // o perdedor não consumiu o seu
    }

    // ---------- atomicidade ----------

    [LabFact]
    public async Task Falha_na_criacao_na_reserva_na_outbox_ou_na_auditoria_desfaz_o_consumo()
    {
        await Admin("CREATE FUNCTION public.lab_fail_acc() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio'; END $$");
        var (token, _, invitation) = await NewInvitation();
        var username = NewUser();
        var body = Form(token, username);
        foreach (var table in new[] { "identity.identities", "identity.username_reservations", "identity.provisioning_operations", "identity.admin_audit_events" })
        {
            var when = table.EndsWith("admin_audit_events") ? " WHEN (NEW.operation = 'AcceptInvitation')" : "";
            await Admin($"CREATE TRIGGER lab_fail_acc BEFORE INSERT ON {table} FOR EACH ROW{when} EXECUTE FUNCTION public.lab_fail_acc()");
            try
            {
                var (status, j, text, _) = await Send(Post(body));
                Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
                Assert.Equal("urn:accessgateway:problem:unavailable", j.GetProperty("type").GetString()); // comprovado: nada gravado
                Assert.Contains("não foi consumido", text);
                Assert.DoesNotContain("falha de laboratorio", text);
                AssertSanitized(text);
                Assert.Equal((0L, 0L, 0L, 0L, 0L), await Counts(username, invitation));
            }
            finally
            {
                await Admin($"DROP TRIGGER lab_fail_acc ON {table}");
            }
        }

        await Admin("DROP FUNCTION public.lab_fail_acc()");
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(body))).Status); // o convite não foi queimado por nenhuma das falhas
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(username, invitation));
    }

    [LabFact]
    public async Task Resultado_desconhecido_com_e_sem_commit_nao_repete_sozinho_e_a_orientacao_e_segura()
    {
        // (a) o commit ocorreu e a resposta se perdeu: 503 outcome-unknown; repetir acusa convite inválido (já consumido) — orientação para conferir com o administrador
        var (lost, lostWrapper) = Wrapped(Mode.CommitThenUnknown);
        await using var disposeLost = lost;
        using var lostClient = lost.CreateClient();
        var (token, _, invitation) = await NewInvitation();
        var username = NewUser();
        var (status, j, text, _) = await Send(Post(Form(token, username)), lostClient);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Equal("urn:accessgateway:problem:outcome-unknown", j.GetProperty("type").GetString());
        Assert.Contains("procure o administrador", j.GetProperty("detail").GetString());
        Assert.DoesNotContain("\"personId\"", text);
        Assert.Equal(1, lostWrapper().Calls); // sem repetição automática
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(username, invitation)); // o commit de fato ocorreu
        var retry = await Send(Post(Form(token, username)));
        Assert.Equal("urn:accessgateway:problem:invalid-invitation", retry.Json.GetProperty("type").GetString());
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(username, invitation));

        // (b) sem commit: o convite segue ativo e a repetição conclui uma única vez
        var (unknown, unknownWrapper) = Wrapped(Mode.UnknownOnly);
        await using var disposeUnknown = unknown;
        using var unknownClient = unknown.CreateClient();
        var (token2, _, invitation2) = await NewInvitation();
        var username2 = NewUser();
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Send(Post(Form(token2, username2)), unknownClient)).Status);
        Assert.Equal(1, unknownWrapper().Calls);
        Assert.Equal((0L, 0L, 0L, 0L, 0L), await Counts(username2, invitation2));
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(Form(token2, username2)))).Status);
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(username2, invitation2));
    }

    [LabFact]
    public async Task Banco_indisponivel_devolve_503_sem_consumir()
    {
        var (token, _, invitation) = await NewInvitation();
        await using var down = f.Lab.Factory(f.Lab.Config(host: "banco-inexistente.invalid"));
        using var client = down.CreateClient();
        var (status, _, body, _) = await Send(Post(Form(token, NewUser())), client);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        AssertSanitized(body);
        Assert.DoesNotContain("banco-inexistente", body);
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{invitation}' AND consumed_at IS NOT NULL"));
    }

    // ---------- abuso ----------

    [LabFact]
    public async Task Rate_limiting_por_origem_e_total_sem_depender_do_token_e_antes_de_qualquer_banco()
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 10, 20, 12, 0, 0, TimeSpan.Zero));
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:AcceptPermitLimit"] = "3";
        cfg["AdminApi:RateLimiting:AcceptGlobalPermitLimit"] = "8";
        await using var factory = f.Lab.Factory(cfg, s =>
        {
            s.RemoveAll<TimeProvider>();
            s.AddSingleton<TimeProvider>(clock);
            s.AddSingleton<IStartupFilter, OriginFilter>();
        });
        using var client = factory.CreateClient();
        string Fake() => "agwi_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.BadRequest, (await Send(Post(Form(Fake(), NewUser()), "203.0.113.10"), client)).Status); // tentativas inválidas também contam
        var (s4, j4, b4, r4) = await Send(Post(Form(Fake(), NewUser()), "203.0.113.10"), client);
        Assert.Equal(HttpStatusCode.TooManyRequests, s4);
        Assert.Equal("urn:accessgateway:problem:rate-limit-exceeded", j4.GetProperty("type").GetString());
        Assert.Equal("60", r4.Headers.GetValues("Retry-After").Single());
        Assert.DoesNotContain("agwi_", b4);
        // outra origem tem cota própria
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.BadRequest, (await Send(Post(Form(Fake(), NewUser()), "203.0.113.11"), client)).Status);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Send(Post(Form(Fake(), NewUser()), "203.0.113.11"), client)).Status);
        // limite TOTAL: 6 admitidas até agora; mais 2 e a 9ª (de qualquer origem) é recusada
        for (var i = 0; i < 2; i++) Assert.Equal(HttpStatusCode.BadRequest, (await Send(Post(Form(Fake(), NewUser()), "203.0.113.12"), client)).Status);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Send(Post(Form(Fake(), NewUser()), "203.0.113.13"), client)).Status);
        clock.Advance(TimeSpan.FromSeconds(60));
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(Post(Form(Fake(), NewUser()), "203.0.113.10"), client)).Status); // nova janela

        // a cota administrativa não é afetada pela pública
        Assert.Equal(HttpStatusCode.OK, (await Send(Http.Get("/api/admin/invitations", f.AdminToken), client)).Status);
        // bloqueada, a requisição nem chega ao banco: com o PostgreSQL inacessível, a 1ª admitida dá 503 e a seguinte (acima do limite) 429
        var cfg2 = f.Lab.Config(host: "banco-inexistente.invalid");
        cfg2["AdminApi:RateLimiting:AcceptPermitLimit"] = "1";
        await using var down = f.Lab.Factory(cfg2);
        using var dc = down.CreateClient();
        var (token, _, _) = await NewInvitation();
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Send(Post(Form(token, NewUser())), dc)).Status);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Send(Post(Form(token, NewUser())), dc)).Status);
    }

    [LabFact]
    public async Task Sem_LDAP_sem_exigir_JWT_e_endpoints_administrativos_continuam_protegidos()
    {
        var refs = typeof(AdminApiApp).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        // T09.7.3: a API referencia SOMENTE o cliente de senha (AccessGateway.Lldap: Password Modify); nunca o provisionamento nem o worker
        Assert.DoesNotContain(refs, n => n.Contains("Provisioning", StringComparison.OrdinalIgnoreCase) || n.Contains("Worker", StringComparison.OrdinalIgnoreCase));
        var (token, _, _) = await NewInvitation();
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(Form(token, NewUser()), bearer: "lixo-ignorado"))).Status); // um Bearer inválido não impede o endpoint público
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Http.Get("/api/admin/invitations", null))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Http.Get("/api/admin/users", null))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(new HttpRequestMessage(HttpMethod.Post, "/api/admin/users"))).Status);
        foreach (var m in new[] { HttpMethod.Get, HttpMethod.Put, HttpMethod.Delete })
            Assert.True((int)(await Send(new HttpRequestMessage(m, Accept))).Status is 404 or 405);
    }

    [LabFact]
    public async Task Respostas_logs_e_auditoria_nao_levam_token_cpf_email_ou_username()
    {
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        var (token, email, invitation) = await NewInvitation();
        var username = NewUser();
        var cpf = AdminApiCreateTests.Cpf();
        await Send(Post(new { token, username, fullName = "Nome Sigiloso Silva", cpf, phone = "(51) 93333-0001" }), client);
        await Send(Post(Form(token, NewUser())), client); // inválido (já consumido)
        await Send(Post(Form("agwi_" + new string('B', 43), NewUser())), client);
        await Send(Post(new { token, email = "x@example.test" }), client);
        string logs;
        lock (factory.Logs.Lines) logs = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("invitation-accept", logs);
        var dump = string.Join('\n', await Strings("SELECT row_to_json(a)::text FROM identity.admin_audit_events a WHERE operation = 'AcceptInvitation'"));
        foreach (var secret in new[] { token, token[5..], Convert.ToHexString(HashOf(token)), cpf, email, username, "Nome Sigiloso", "93333", LabEnv.InvitePassword })
        {
            Assert.DoesNotContain(secret, logs, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(secret, dump, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains(invitation.ToString(), dump); // a origem está ligada ao convite (id), não aos dados
    }

    // ---------- privilégios e configuração ----------

    [LabFact]
    public async Task Privilegios_do_papel_de_aceitacao_sao_os_minimos_e_os_demais_papeis_seguem_como_antes()
    {
        NpgsqlDataSource For(string role, string pw) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = role, Password = pw }.ConnectionString);
        await using var invite = For("agw_invite", LabEnv.InvitePassword);
        await using var api = For("agw_api", LabEnv.WritePassword);
        await using var ro = For("agw_api_ro", LabEnv.RolePassword);
        static async Task<string?> Err(NpgsqlDataSource ds, string sql)
        {
            await using var cmd = ds.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        await NewInvitation();
        // pode: ler o convite pelo hash e consumir (colunas específicas)
        Assert.Null(await Err(invite, "SELECT invitation_id, email, token_hash, created_at, expires_at, consumed_at, revoked_at, consumed_person_id FROM identity.invitations"));
        Assert.Null(await Err(invite, "UPDATE identity.invitations SET consumed_at = now() WHERE false"));
        // não pode: demais colunas, apagar, criar convite, mexer em identidades existentes, ler auditoria/idempotência/visões, DDL
        foreach (var sql in new[]
                 {
                     "SELECT inviter_issuer FROM identity.invitations", "SELECT * FROM identity.invitations", "UPDATE identity.invitations SET email = 'x@example.test' WHERE false", "UPDATE identity.invitations SET revoked_at = now() WHERE false",
                     "UPDATE identity.invitations SET expires_at = now() WHERE false", "DELETE FROM identity.invitations", "TRUNCATE identity.invitations",
                     "INSERT INTO identity.invitations (invitation_id) VALUES (gen_random_uuid())",
                     "UPDATE identity.identities SET full_name = 'x'", "UPDATE identity.identities SET cpf_hmac = decode('00', 'hex')", "DELETE FROM identity.identities", "UPDATE identity.provisioning_operations SET state = 'Failed'", "DELETE FROM identity.provisioning_operations",
                     "SELECT count(*) FROM identity.admin_audit_events", "UPDATE identity.admin_audit_events SET result = 'Failed'", "SELECT count(*) FROM identity.admin_idempotency_keys",
                     "SELECT count(*) FROM identity.invitations_for_admin_read", "SELECT count(*) FROM identity.identities_for_admin_read", "SELECT count(*) FROM identity.admin_audit_events_for_read",
                     "CREATE TABLE identity.intruso (id int)", "ALTER TABLE identity.invitations DISABLE TRIGGER ALL", "SET ROLE agw_api", "CREATE ROLE intruso",
                 })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(invite, sql));
        // os papéis anteriores continuam sem o hash nem o consumo
        foreach (var sql in new[] { "SELECT token_hash FROM identity.invitations", "UPDATE identity.invitations SET consumed_at = now() WHERE false", "UPDATE identity.invitations SET consumed_person_id = gen_random_uuid() WHERE false" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, sql));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(ro, "SELECT consumed_person_id FROM identity.invitations"));
        Assert.Equal(PostgresErrorCodes.UndefinedColumn, await Err(ro, "SELECT token_hash FROM identity.invitations_for_admin_read"));
        await Admin("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_nobody') THEN CREATE ROLE agw_nobody NOLOGIN; END IF; END $$");
        await using var c2 = new NpgsqlConnection(f.Lab.AdminConnection);
        await c2.OpenAsync();
        foreach (var role in new[] { "agw_worker", "agw_monitor", "agw_nobody" })
        {
            await using var cmd = new NpgsqlCommand($"SET ROLE {role}; SELECT token_hash FROM identity.invitations", c2);
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync())).SqlState);
            await using var reset = new NpgsqlCommand("RESET ROLE", c2);
            await reset.ExecuteNonQueryAsync();
        }

        Assert.Equal(["consumed_at", "consumed_person_id"], await Strings("SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'agw_invite' AND table_name = 'invitations' AND privilege_type = 'UPDATE' ORDER BY 1"));
        Assert.Equal(new[] { "consumed_at", "consumed_person_id", "created_at", "email", "expires_at", "invitation_id", "revoked_at", "token_hash" }, await Strings("SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'agw_invite' AND table_name = 'invitations' AND privilege_type = 'SELECT' ORDER BY 1"));
        Assert.Empty(await Strings("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'agw_invite' AND table_name IN ('admin_audit_events_for_read', 'invitations_for_admin_read', 'identities_for_admin_read', 'admin_idempotency_keys') "));
        Assert.Equal(["INSERT"], await Strings("SELECT DISTINCT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'agw_invite' AND table_name = 'admin_audit_events' ORDER BY 1"));
        Assert.Equal(["INSERT", "SELECT"], await Strings("SELECT DISTINCT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'agw_invite' AND table_name = 'identities' ORDER BY 1"));
    }

    [LabFact]
    public async Task A_conexao_de_aceitacao_usa_agw_invite_e_a_de_leitura_nunca_e_usada()
    {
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

        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        var (token, _, _) = await NewInvitation();
        var before = (await Conns("agw-admin-api-accept"), await Conns("agw-admin-api-write"), await Conns("agw-admin-api"));
        Assert.Equal(HttpStatusCode.Created, (await Send(Post(Form(token, NewUser())), client)).Status);
        var after = await Conns("agw-admin-api-accept");
        Assert.NotEmpty(after.Keys.Except(before.Item1.Keys));
        Assert.All(after.Where(x => !before.Item1.ContainsKey(x.Key)), x => Assert.Equal("agw_invite", x.Value));
        Assert.Equal(before.Item2.Keys.Order(), (await Conns("agw-admin-api-write")).Keys.Order()); // a aceitação não usa a conexão de escrita administrativa
        Assert.Equal(before.Item3.Keys.Order(), (await Conns("agw-admin-api")).Keys.Order()); // nem a de leitura
    }

    [LabFact]
    public async Task Configuracao_da_conexao_de_aceitacao_ausente_ou_insegura_impede_a_API_de_iniciar_e_limites_invalidos_tambem()
    {
        var cases = new Dictionary<string, Action<Dictionary<string, string?>>>
        {
            ["sem host"] = c => c.Remove("AdminApi:AcceptDatabase:Host"),
            ["papel de escrita"] = c => c["AdminApi:AcceptDatabase:Username"] = "agw_api",
            ["papel de leitura"] = c => c["AdminApi:AcceptDatabase:Username"] = "agw_api_ro",
            ["superusuário"] = c => c["AdminApi:AcceptDatabase:Username"] = "postgres",
            ["mesma senha da escrita"] = c => c["AdminApi:AcceptDatabase:PasswordFile"] = c["AdminApi:WriteDatabase:PasswordFile"],
            ["mesma senha da leitura"] = c => c["AdminApi:AcceptDatabase:PasswordFile"] = c["AdminApi:Database:PasswordFile"],
            ["senha inexistente"] = c => c["AdminApi:AcceptDatabase:PasswordFile"] = "/nao/existe.pw",
            ["limite por origem 0"] = c => c["AdminApi:RateLimiting:AcceptPermitLimit"] = "0",
            ["limite total 100001"] = c => c["AdminApi:RateLimiting:AcceptGlobalPermitLimit"] = "100001",
            ["limite não numérico"] = c => c["AdminApi:RateLimiting:AcceptPermitLimit"] = "muitos",
        };
        foreach (var (name, mutate) in cases)
        {
            var cfg = f.Lab.Config();
            mutate(cfg);
            await using var factory = f.Lab.Factory(cfg);
            Assert.True(Record.Exception(() => factory.CreateClient()) is not null, $"'{name}' deveria impedir a partida");
        }

        var d = new AdminApiOptions.RateLimitOptions();
        Assert.Equal((10, 60), (d.AcceptPermitLimit, d.AcceptGlobalPermitLimit));
        await Task.CompletedTask;
    }
}
