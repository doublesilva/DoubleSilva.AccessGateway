using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AccessGateway.Identity.Persistence;
using AccessGateway.Lldap;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>
/// T09.7.3 — POST /api/invitations/set-password (público) e a credencial de senha emitida na aceitação. O diretório é um duplo que reproduz as classes de
/// falha da biblioteca (a conexão LDAPS real, o certificado e a conta gateway-pw são exercitados em <see cref="AdminApiPasswordSetupLdapsTests"/>).
/// </summary>
[Collection("api-lab")]
public class AdminApiPasswordSetupTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    internal const string AcceptPath = "/api/invitations/accept";
    internal const string SetPath = "/api/invitations/set-password";
    internal const string GoodPassword = "Lab-Initial-Pw-9x!Z1";

    private static int _seq = 900;

    internal sealed class FakeLdap : ILdapPasswordService
    {
        private readonly ConcurrentQueue<(string User, string Password)> _seen = new();

        public Func<string, string, Task>? OnSet { get; set; }

        public int Calls => _seen.Count;

        public (string User, string Password)[] Seen => _seen.ToArray();

        public async Task SetPasswordAsync(string userId, string newPassword, CancellationToken cancellationToken = default)
        {
            _seen.Enqueue((userId, newPassword));
            if (OnSet is not null) await OnSet(userId, newPassword);
        }

        public Task<bool> VerifyPasswordAsync(string userId, string password, CancellationToken cancellationToken = default) => Task.FromResult(true);
    }

    internal static LldapException Ldap(LldapErrorKind kind, WriteOutcome outcome)
        => (LldapException)Activator.CreateInstance(typeof(LldapException), BindingFlags.NonPublic | BindingFlags.Instance, null, [kind, "SetPassword", outcome, LldapConflictField.None, null], null)!;

    private ApiFactory With(FakeLdap fake, Dictionary<string, string?>? config = null)
        => f.Lab.Factory(config ?? f.Lab.Config(), s =>
        {
            s.RemoveAll<PasswordDirectory>();
            s.AddSingleton(new PasswordDirectory(fake));
        });

    internal static async Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Send(HttpClient client, HttpRequestMessage r)
    {
        var (s, b, res) = await Http.SendAsync(client, r);
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b, res);
    }

    internal static HttpRequestMessage Post(string path, object body) => new(HttpMethod.Post, path) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };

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

    private async Task<(string InviteToken, string Email)> NewInvitation()
    {
        var email = $"senha{Interlocked.Increment(ref _seq)}.{Guid.NewGuid():N}"[..40] + "@example.test";
        var r = new HttpRequestMessage(HttpMethod.Post, "/api/admin/invitations") { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent(JsonSerializer.Serialize(new { email }), Encoding.UTF8, "application/json") };
        var (status, j, _, _) = await Send(f.Client, r);
        Assert.Equal(HttpStatusCode.Created, status);
        return (j.GetProperty("token").GetString()!, email);
    }

    /// <summary>Convite → aceitação pública. <paramref name="created"/> simula o worker (CreateUser Succeeded); a criação real no LLDAP é do teste LDAPS.</summary>
    internal async Task<(string SetupToken, string InviteToken, Guid PersonId, string Username, string AcceptBody)> Accepted(HttpClient client, bool created = true, string? username = null)
    {
        var (invite, _) = await NewInvitation();
        username ??= $"senha{Interlocked.Increment(ref _seq)}";
        var (status, j, body, _) = await Send(client, Post(AcceptPath, new { token = invite, username, fullName = "Convidado Senha Silva", cpf = AdminApiCreateTests.Cpf(), phone = "(51) 97777-0002" }));
        Assert.Equal(HttpStatusCode.Created, status);
        var person = j.GetProperty("personId").GetGuid();
        if (created) await MarkCreated(person);
        return (j.GetProperty("passwordSetupToken").GetString()!, invite, person, username, body);
    }

    /// <summary>Leva o CreateUser da identidade pelo caminho válido da máquina de estados (Pending → Processing → estado), como o worker faria.</summary>
    internal Task SetOp(Guid person, string state) => Admin($"UPDATE identity.provisioning_operations SET state = 'Processing', lease_token = gen_random_uuid(), lease_expires_at = now() + interval '1 hour' WHERE person_id = '{person}' AND kind = 'CreateUser'; "
        + $"UPDATE identity.provisioning_operations SET state = '{state}', lease_token = NULL, lease_expires_at = NULL WHERE person_id = '{person}' AND kind = 'CreateUser'");

    internal Task MarkCreated(Guid person) => SetOp(person, "Succeeded");

    private Task<string> StateOf(Guid person) => Strings($"SELECT state FROM identity.password_setups WHERE person_id = '{person}'").ContinueWith(t => t.Result.Single());

    private static double r0(HttpResponseMessage r) => r.Headers.RetryAfter!.Delta!.Value.TotalSeconds;

    private static byte[] HashOf(string token) => SHA256.HashData(Convert.FromBase64String(token[5..].Replace('-', '+').Replace('_', '/') + "="));

    private static object Body(string token, string? password = null) => new { token, password = password ?? GoodPassword };

    // ---------- credencial emitida na aceitação ----------

    [LabFact]
    public async Task A_aceitacao_emite_a_credencial_de_256_bits_so_com_hash_no_banco_e_sem_CPF()
    {
        using var client = f.Factory.CreateClient();
        var (setup, invite, person, _, body) = await Accepted(client, created: false);
        Assert.Matches("^agwp_[A-Za-z0-9_-]{43}$", setup);
        Assert.NotEqual(invite[5..], setup[5..]); // distinta do convite
        Assert.Equal(32, Convert.FromBase64String(setup[5..].Replace('-', '+').Replace('_', '/') + "=").Length); // 256 bits
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.password_setups WHERE person_id = '{person}' AND token_hash = decode('{Convert.ToHexString(HashOf(setup))}', 'hex') AND state = 'Pending'"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.password_setups WHERE person_id = '{person}' AND expires_at - created_at = interval '24 hours'"));
        Assert.DoesNotContain(setup, string.Join('\n', await Strings("SELECT row_to_json(t)::text FROM identity.password_setups t")));
        Assert.DoesNotContain(setup[5..], string.Join('\n', await Strings("SELECT row_to_json(t)::text FROM identity.admin_audit_events t")));
        Assert.DoesNotContain("cpf", body, StringComparison.OrdinalIgnoreCase);
        using var doc = JsonDocument.Parse(body);
        Assert.True(doc.RootElement.GetProperty("passwordSetupExpiresAt").GetDateTimeOffset() > DateTimeOffset.UtcNow.AddHours(23));
        // a listagem administrativa do convite e a leitura do usuário não mostram a credencial
        var users = await Send(f.Client, Http.Get($"/api/admin/users/{person}", f.AdminToken));
        Assert.DoesNotContain(setup[5..], users.Body);
        var inv = await Send(f.Client, Http.Get("/api/admin/invitations", f.AdminToken));
        Assert.DoesNotContain(setup[5..], inv.Body);
    }

    [LabFact]
    public async Task O_token_do_convite_nao_serve_como_autorizacao_de_senha_nem_o_contrario()
    {
        var fake = new FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (setup, invite, person, _, _) = await Accepted(client);
        var r = await Send(client, Post(SetPath, Body(invite)));
        Assert.Equal(HttpStatusCode.BadRequest, r.Status);
        Assert.Equal("urn:accessgateway:problem:invalid-password-setup", r.Json.GetProperty("type").GetString());
        Assert.Equal(0, fake.Calls);
        var (invite2, _) = await NewInvitation();
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(client, Post(AcceptPath, new { token = setup, username = "outro.nome", fullName = "Convidado Senha", cpf = AdminApiCreateTests.Cpf() }))).Status); // agwp_ não aceita convite
        Assert.Equal("Pending", await StateOf(person));
        Assert.NotEmpty(invite2);
    }

    // ---------- contrato HTTP ----------

    [LabFact]
    public async Task Token_invalido_inexistente_malformado_e_campos_extras_sao_recusados_sem_chamar_o_diretorio()
    {
        var fake = new FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (setup, _, person, _, _) = await Accepted(client);
        var unknown = "agwp_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var bad = new[] { unknown, "agwp_curto", "", "agwi_" + setup[5..], setup + "x", setup[..^1], setup + "\n", " " + setup, setup.ToUpperInvariant() };
        var bodies = new List<string>();
        foreach (var t in bad)
        {
            var r = await Send(client, Post(SetPath, Body(t)));
            Assert.Equal(HttpStatusCode.BadRequest, r.Status);
            Assert.Equal("urn:accessgateway:problem:invalid-password-setup", r.Json.GetProperty("type").GetString());
            Assert.Contains("no-store", r.Res.Headers.CacheControl!.ToString());
            bodies.Add(r.Body);
        }

        Assert.Single(bodies.Distinct()); // uniforme: nenhuma pista sobre existir, expirar ou ter sido usado
        foreach (var raw in new[] { "{\"token\":null,\"password\":null}", "{\"token\":1,\"password\":2}", "[]", "\"x\"", "{", "" })
            Assert.Equal(HttpStatusCode.BadRequest, (await Send(client, new HttpRequestMessage(HttpMethod.Post, SetPath) { Content = new StringContent(raw, Encoding.UTF8, "application/json") })).Status);
        foreach (var extra in new[] { "email", "username", "status", "roles", "groups", "cpf", "userId", "dn", "oldPassword" })
        {
            var r = await Send(client, Post(SetPath, new Dictionary<string, string> { ["token"] = setup, ["password"] = GoodPassword, [extra] = "x" }));
            Assert.Equal(HttpStatusCode.BadRequest, r.Status);
            Assert.Equal("urn:accessgateway:problem:forbidden-field", r.Json.GetProperty("type").GetString());
            if (extra != "status") Assert.DoesNotContain($"\"{extra}\"", r.Body);
        }

        var huge = new HttpRequestMessage(HttpMethod.Post, SetPath) { Content = new StringContent(JsonSerializer.Serialize(new { token = setup, password = new string('a', 10_000) }), Encoding.UTF8, "application/json") };
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(client, huge)).Status);
        Assert.Equal(0, fake.Calls);
        Assert.Equal("Pending", await StateOf(person)); // nada foi consumido
        Assert.Equal(0, await Count($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'"));
        foreach (var m in new[] { HttpMethod.Get, HttpMethod.Put, HttpMethod.Delete })
            Assert.True((int)(await Send(client, new HttpRequestMessage(m, SetPath))).Status is 404 or 405);
    }

    [LabFact]
    public async Task Senha_fora_da_politica_e_recusada_sem_reservar_nem_consumir_a_autorizacao()
    {
        var fake = new FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (setup, _, person, _, _) = await Accepted(client);
        var tooShort = "Curta-1!";
        foreach (var pw in new string?[] { tooShort, "", null, new string('a', 129), "Senha-com-controle\u0007-123", "Senha-com-tab\t-123456", " Senha-com-espaco-nas-bordas1", "Senha-com-espaco-nas-bordas1 ", "Senha-com-nul\0-123456" })
        {
            var r = await Send(client, new HttpRequestMessage(HttpMethod.Post, SetPath) { Content = new StringContent(JsonSerializer.Serialize(new { token = setup, password = pw }), Encoding.UTF8, "application/json") });
            Assert.Equal(HttpStatusCode.BadRequest, r.Status);
            Assert.Equal("urn:accessgateway:problem:invalid-password", r.Json.GetProperty("type").GetString());
            Assert.Equal((12, 128), (r.Json.GetProperty("minLength").GetInt32(), r.Json.GetProperty("maxLength").GetInt32()));
            if (pw is { Length: > 3 }) Assert.DoesNotContain(pw.Trim(), r.Body); // sem eco da senha
        }

        Assert.Equal(0, fake.Calls);
        Assert.Equal(("Pending", 0L), (await StateOf(person), await Count($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'")));
        var ok = await Send(client, Post(SetPath, Body(setup))); // a mesma autorização continua utilizável
        Assert.Equal(HttpStatusCode.OK, ok.Status);
        Assert.Equal(1, fake.Calls);
    }

    // ---------- pré-condições ----------

    [LabFact]
    public async Task Conta_ainda_nao_provisionada_responde_pendente_sem_consumir_e_o_status_Active_nao_basta()
    {
        var fake = new FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (setup, _, person, _, _) = await Accepted(client, created: false);
        var pending = await Send(client, Post(SetPath, Body(setup))); // CreateUser ainda Pending
        Assert.Equal(HttpStatusCode.Conflict, pending.Status);
        Assert.Equal("urn:accessgateway:problem:provisioning-pending", pending.Json.GetProperty("type").GetString());
        Assert.Equal(60, r0(pending.Res));
        Assert.Contains("não foi consumida", pending.Body);
        var failed = await Accepted(client, created: false); // CreateUser Failed também não libera
        await SetOp(failed.PersonId, "Failed");
        Assert.Equal(HttpStatusCode.Conflict, (await Send(client, Post(SetPath, Body(failed.SetupToken)))).Status);
        Assert.Equal("Pending", await StateOf(failed.PersonId));

        await Admin($"UPDATE identity.identities SET status = 'Active' WHERE id = '{person}'"); // o PostgreSQL não prova a existência da conta no diretório
        Assert.Equal(HttpStatusCode.Conflict, (await Send(client, Post(SetPath, Body(setup)))).Status);
        Assert.Equal(0, fake.Calls);
        Assert.Equal(("Pending", 0L), (await StateOf(person), await Count($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'")));
        await Admin($"UPDATE identity.identities SET status = 'Pending' WHERE id = '{person}'");
        await MarkCreated(person);
        Assert.Equal(HttpStatusCode.OK, (await Send(client, Post(SetPath, Body(setup)))).Status); // depois de criada, a mesma autorização vale
        Assert.Equal(1, fake.Calls);
    }

    [LabFact]
    public async Task Autorizacao_expirada_e_invalida_e_a_conta_criada_mas_bloqueada_so_recebe_a_senha()
    {
        var fake = new FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (expired, _, p1, _, _) = await Accepted(client);
        await Admin("ALTER TABLE identity.password_setups DISABLE TRIGGER trg_password_setups_guard");
        await Admin($"UPDATE identity.password_setups SET created_at = now() - interval '2 days', expires_at = now() - interval '1 day' WHERE person_id = '{p1}'");
        await Admin("ALTER TABLE identity.password_setups ENABLE TRIGGER trg_password_setups_guard");
        var r = await Send(client, Post(SetPath, Body(expired)));
        Assert.Equal(("urn:accessgateway:problem:invalid-password-setup", HttpStatusCode.BadRequest), (r.Json.GetProperty("type").GetString()!, r.Status));
        Assert.Equal(0, fake.Calls);

        var (setup, _, p2, username, _) = await Accepted(client); // conta criada e BLOQUEADA (Pending)
        var ok = await Send(client, Post(SetPath, Body(setup)));
        Assert.Equal(HttpStatusCode.OK, ok.Status);
        Assert.Equal(("PasswordConfigured", false, p2, username), (ok.Json.GetProperty("state").GetString()!, ok.Json.GetProperty("accessReleased").GetBoolean(), ok.Json.GetProperty("personId").GetGuid(), ok.Json.GetProperty("username").GetString()!));
        Assert.Equal(["accessReleased", "message", "personId", "state", "username"], ok.Json.EnumerateObject().Select(x => x.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.Contains("BLOQUEADA", ok.Json.GetProperty("message").GetString());
        Assert.Contains("no-store", ok.Res.Headers.CacheControl!.ToString());
    }

    // ---------- sucesso, uso único, ausência de ativação ----------

    [LabFact]
    public async Task Sucesso_define_a_senha_uma_vez_consome_audita_e_nao_ativa_nem_libera_acesso()
    {
        var fake = new FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (setup, _, person, username, _) = await Accepted(client);
        var versionBefore = await Strings($"SELECT status || ':' || version FROM identity.identities WHERE id = '{person}'");
        var opsBefore = await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{person}'");
        var r = await Send(client, Post(SetPath, Body(setup)));
        Assert.Equal(HttpStatusCode.OK, r.Status);
        Assert.Equal([(username, GoodPassword)], fake.Seen); // o identificador no diretório vem do banco (a requisição só informa token e senha)
        Assert.Equal("PasswordConfigured", await StateOf(person));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.password_setups WHERE person_id = '{person}' AND configured_at IS NOT NULL AND claimed_at IS NULL AND attempts = 1"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword' AND person_id = '{person}' AND confirmed_change AND result = 'Succeeded' AND actor_issuer = 'system:password-setup' AND actor_subject = '{person}'"));
        Assert.Equal(versionBefore, await Strings($"SELECT status || ':' || version FROM identity.identities WHERE id = '{person}'")); // continua Pending, mesma versão
        Assert.Equal("Pending", (await Strings($"SELECT status FROM identity.identities WHERE id = '{person}'")).Single());
        Assert.Equal(opsBefore, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{person}'")); // nenhuma operação de ativação enfileirada
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'ActivateUser' AND person_id = '{person}'"));
        var view = await Send(f.Client, Http.Get($"/api/admin/users/{person}", f.AdminToken));
        Assert.Equal("Pending", view.Json.GetProperty("status").GetString());

        // reuso: a autorização não existe mais para o público
        var again = await Send(client, Post(SetPath, Body(setup, "Outra-Senha-Lab-77!xy")));
        Assert.Equal(HttpStatusCode.BadRequest, again.Status);
        Assert.Equal("urn:accessgateway:problem:invalid-password-setup", again.Json.GetProperty("type").GetString());
        Assert.Equal(1, fake.Calls);
    }

    [LabFact]
    public async Task Dez_requisicoes_simultaneas_com_o_mesmo_token_definem_a_senha_uma_unica_vez()
    {
        var fake = new FakeLdap { OnSet = (_, _) => Task.Delay(300) };
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (setup, _, person, _, _) = await Accepted(client);
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => Task.Run(() => Send(client, Post(SetPath, Body(setup, $"Senha-Concorrente-{i:00}-Lab!"))))));
        Assert.Equal(1, results.Count(x => x.Status == HttpStatusCode.OK));
        Assert.Equal(9, results.Count(x => x.Status == HttpStatusCode.BadRequest && x.Json.GetProperty("type").GetString() == "urn:accessgateway:problem:invalid-password-setup"));
        Assert.Equal(1, fake.Calls);
        Assert.Equal("PasswordConfigured", await StateOf(person));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword' AND person_id = '{person}'"));
    }

    // ---------- falhas do diretório ----------

    [LabFact]
    public async Task Falha_comprovada_do_diretorio_nao_consome_e_a_mesma_autorizacao_ainda_conclui()
    {
        var failing = true;
        var kind = LldapErrorKind.Unavailable;
        var fake = new FakeLdap { OnSet = (_, _) => failing ? throw Ldap(kind, WriteOutcome.NotApplied) : Task.CompletedTask };
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (setup, _, person, _, _) = await Accepted(client);
        foreach (var k in new[] { LldapErrorKind.Unavailable, LldapErrorKind.Timeout, LldapErrorKind.InvalidCredentials, LldapErrorKind.PermissionDenied, LldapErrorKind.NotFound })
        {
            kind = k;
            var r = await Send(client, Post(SetPath, Body(setup)));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
            Assert.Equal("urn:accessgateway:problem:directory-unavailable", r.Json.GetProperty("type").GetString());
            Assert.Contains("não foi definida", r.Body);
            Assert.Equal(("Pending", "Ldap" + k), (await StateOf(person), (await Strings($"SELECT last_code FROM identity.password_setups WHERE person_id = '{person}'")).Single()));
            foreach (var leak in new[] { GoodPassword, "Ldap", "uid=", "ou=people", "gateway-pw" }) Assert.DoesNotContain(leak, r.Body);
        }

        kind = LldapErrorKind.Rejected;
        var rej = await Send(client, Post(SetPath, Body(setup)));
        Assert.Equal(HttpStatusCode.BadRequest, rej.Status);
        Assert.Equal("urn:accessgateway:problem:password-rejected", rej.Json.GetProperty("type").GetString());
        Assert.Equal("Pending", await StateOf(person));
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword' AND person_id = '{person}'"));

        failing = false; // o diretório volta: a mesma autorização, sem nova emissão, conclui
        Assert.Equal(HttpStatusCode.OK, (await Send(client, Post(SetPath, Body(setup)))).Status);
        Assert.Equal(7, fake.Calls);
        Assert.Equal(7, await Count($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'"));
    }

    [LabFact]
    public async Task Resultado_desconhecido_nao_e_sucesso_nao_se_repete_sozinho_e_orienta_o_suporte()
    {
        foreach (var (name, thrown) in new (string, Func<Exception>)[]
                 {
                     ("OutcomeUnknown", () => Ldap(LldapErrorKind.OutcomeUnknown, WriteOutcome.Unknown)),
                     ("falha inesperada", () => new IOException("conexão caiu")),
                 })
        {
            var fake = new FakeLdap { OnSet = (_, _) => throw thrown() };
            await using var factory = With(fake);
            using var client = factory.CreateClient();
            var (setup, _, person, _, _) = await Accepted(client);
            var r = await Send(client, Post(SetPath, Body(setup)));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
            Assert.Equal("urn:accessgateway:problem:outcome-unknown", r.Json.GetProperty("type").GetString());
            Assert.Contains("procure o suporte", r.Body);
            Assert.DoesNotContain("senha foi definida com sucesso", r.Body, StringComparison.OrdinalIgnoreCase);
            foreach (var leak in new[] { GoodPassword, "conexão caiu", "IOException" }) Assert.DoesNotContain(leak, r.Body);
            Assert.Equal(("ReconciliationRequired", "OutcomeUnknown"), (await StateOf(person), (await Strings($"SELECT last_code FROM identity.password_setups WHERE person_id = '{person}'")).Single()));
            Assert.Equal(0, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword' AND person_id = '{person}'")); // sucesso nunca registrado

            // nenhuma repetição: nem do cliente (mesmo token) nem automática; o diretório foi chamado uma só vez
            for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.BadRequest, (await Send(client, Post(SetPath, Body(setup, "Outra-Senha-Lab-88!zz")))).Status);
            await Task.Delay(300);
            Assert.True(fake.Calls == 1, $"{name}: chamadas ao diretório = {fake.Calls}");
            Assert.Equal("ReconciliationRequired", await StateOf(person));
            Assert.Equal("Pending", (await Strings($"SELECT status FROM identity.identities WHERE id = '{person}'")).Single());
        }
    }

    [LabFact]
    public async Task Diretorio_confirmou_mas_o_registro_falhou_vira_reconciliacao_e_nunca_afirma_sucesso()
    {
        Guid person = Guid.Empty;
        var fake = new FakeLdap { OnSet = (_, _) => Admin($"UPDATE identity.password_setups SET state = 'ReconciliationRequired', claimed_at = NULL, reconciliation_at = now(), last_code = 'Concorrente' WHERE person_id = '{person}'") };
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var accepted = await Accepted(client);
        person = accepted.PersonId;
        var r = await Send(client, Post(SetPath, Body(accepted.SetupToken)));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
        Assert.Equal("urn:accessgateway:problem:outcome-unknown", r.Json.GetProperty("type").GetString());
        Assert.Equal("ReconciliationRequired", await StateOf(person));
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword' AND person_id = '{person}'"));
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(client, Post(SetPath, Body(accepted.SetupToken)))).Status);
        Assert.Equal(1, fake.Calls);
    }

    [LabFact]
    public async Task Sem_diretorio_configurado_ou_com_banco_indisponivel_responde_503_sem_consumir()
    {
        // sem LDAP configurado (padrão da configuração de laboratório): a aceitação funciona; a definição da senha não reserva a autorização
        await using var plain = f.Lab.Factory();
        using var pc = plain.CreateClient();
        var (setup, _, person, _, _) = await Accepted(pc);
        var r = await Send(pc, Post(SetPath, Body(setup)));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
        Assert.Equal("urn:accessgateway:problem:unavailable", r.Json.GetProperty("type").GetString());
        Assert.Equal(("Pending", 0L), (await StateOf(person), await Count($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'")));

        var cfg = f.Lab.Config(port: 1); // PostgreSQL inalcançável
        var fake = new FakeLdap();
        await using var down = With(fake, cfg);
        using var dc = down.CreateClient();
        var unknown = "agwp_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var d = await Send(dc, Post(SetPath, Body(unknown)));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, d.Status);
        Assert.Equal(0, fake.Calls);
        foreach (var leak in new[] { "Npgsql", "Host=", "Exception", "   at " }) Assert.DoesNotContain(leak, d.Body);
    }

    // ---------- segredos, limites, privilégios, configuração ----------

    [LabFact]
    public async Task Senha_e_token_nunca_aparecem_em_banco_logs_auditoria_ou_respostas()
    {
        var fake = new FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (setup, invite, person, username, acceptBody) = await Accepted(client);
        var password = "Senha-Sigilosa-Lab-4711!q";
        var responses = new List<string> { (await Send(client, Post(SetPath, Body(setup, password)))).Body, (await Send(client, Post(SetPath, Body(setup, password)))).Body, (await Send(client, Post(SetPath, Body(setup, "curta")))).Body };
        var secrets = new[] { password, setup, setup[5..], invite[5..], "curta" };
        foreach (var body in responses.Skip(1)) foreach (var s in secrets) Assert.DoesNotContain(s, body);
        Assert.DoesNotContain(password, responses[0]);
        Assert.DoesNotContain(setup[5..], responses[0]);
        var db = string.Join('\n', await Strings("SELECT row_to_json(t)::text FROM identity.password_setups t UNION ALL SELECT row_to_json(a)::text FROM identity.admin_audit_events a UNION ALL SELECT row_to_json(o)::text FROM identity.provisioning_operations o UNION ALL SELECT row_to_json(v)::text FROM identity.invitations v"));
        foreach (var s in new[] { password, setup[5..], invite[5..] }) Assert.DoesNotContain(s, db);
        var hex = Convert.ToHexString(Encoding.UTF8.GetBytes(password)).ToLowerInvariant();
        Assert.DoesNotContain(hex, db);
        var logs = string.Join('\n', factory.Logs.Lines);
        foreach (var s in new[] { password, setup, setup[5..], invite[5..], "curta" }) Assert.DoesNotContain(s, logs);
        Assert.Contains("set-password result=PasswordConfigured", logs);
        Assert.NotEmpty(acceptBody);
        _ = (person, username);
    }

    [LabFact]
    public async Task O_limite_publico_vale_tambem_para_a_definicao_de_senha_antes_de_qualquer_banco_ou_diretorio()
    {
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:AcceptPermitLimit"] = "3";
        var fake = new FakeLdap();
        await using var factory = With(fake, cfg);
        using var client = factory.CreateClient();
        var unknown = "agwp_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.BadRequest, (await Send(client, Post(SetPath, Body(unknown)))).Status);
        var blocked = await Send(client, Post(SetPath, Body(unknown)));
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.Status);
        Assert.NotNull(blocked.Res.Headers.RetryAfter);
        Assert.Equal(0, fake.Calls);
    }

    [LabFact]
    public async Task Privilegios_do_papel_publico_na_autorizacao_de_senha_sao_os_minimos_e_os_demais_papeis_nao_a_veem()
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

        Assert.Null(await Err(invite, "SELECT setup_id, person_id, token_hash, created_at, expires_at, state, claimed_at, configured_at, reconciliation_at, attempts, last_code FROM identity.password_setups"));
        Assert.Null(await Err(invite, "UPDATE identity.password_setups SET state = state, claimed_at = claimed_at, configured_at = configured_at, reconciliation_at = reconciliation_at, attempts = attempts, last_code = last_code WHERE false"));
        foreach (var sql in new[]
                 {
                     "DELETE FROM identity.password_setups", "TRUNCATE identity.password_setups", "UPDATE identity.password_setups SET token_hash = token_hash WHERE false", "UPDATE identity.password_setups SET person_id = person_id WHERE false",
                     "UPDATE identity.password_setups SET expires_at = expires_at WHERE false", "UPDATE identity.password_setups SET created_at = created_at WHERE false", "UPDATE identity.password_setups SET setup_id = setup_id WHERE false",
                     "ALTER TABLE identity.password_setups DISABLE TRIGGER ALL", "ALTER TABLE identity.password_setups ADD COLUMN senha text", "DROP TABLE identity.password_setups",
                 })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(invite, sql));
        foreach (var (name, ds) in new[] { ("agw_api", api), ("agw_api_ro", ro) })
        {
            foreach (var sql in new[] { name == "agw_api" ? "SELECT token_hash FROM identity.password_setups" : "SELECT count(*) FROM identity.password_setups", "INSERT INTO identity.password_setups (setup_id, person_id, token_hash, expires_at) VALUES (gen_random_uuid(), gen_random_uuid(), decode(repeat('ab', 32), 'hex'), now())", "UPDATE identity.password_setups SET state = 'Pending'", "DELETE FROM identity.password_setups" })
                Assert.True(PostgresErrorCodes.InsufficientPrivilege == await Err(ds, sql), $"{name}: {sql}");
        }

        await Admin("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_nobody') THEN CREATE ROLE agw_nobody NOLOGIN; END IF; END $$");
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        foreach (var role in new[] { "agw_worker", "agw_monitor", "agw_nobody" })
        {
            await using var cmd = new NpgsqlCommand($"SET ROLE {role}; SELECT token_hash FROM identity.password_setups", c);
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync())).SqlState);
            await using var reset = new NpgsqlCommand("RESET ROLE", c);
            await reset.ExecuteNonQueryAsync();
        }

        Assert.Equal(["attempts", "claimed_at", "configured_at", "last_code", "reconciliation_at", "state"], await Strings("SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'agw_invite' AND table_name = 'password_setups' AND privilege_type = 'UPDATE' ORDER BY 1"));
        Assert.Equal(["expires_at", "person_id", "setup_id", "token_hash"], await Strings("SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'agw_invite' AND table_name = 'password_setups' AND privilege_type = 'INSERT' ORDER BY 1"));
        Assert.Equal(["person_id", "state"], await Strings("SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'agw_api' AND table_name = 'password_setups' ORDER BY 1")); // T09.7.4: só a conferência da ativação
        Assert.Empty(await Strings("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee IN ('agw_api', 'agw_api_ro', 'agw_worker', 'agw_monitor', 'PUBLIC') AND table_name = 'password_setups'"));
    }

    [LabFact]
    public async Task Configuracao_invalida_da_senha_inicial_impede_a_API_de_iniciar()
    {
        var pwfile = Path.Combine(Path.GetTempPath(), "gw-" + Guid.NewGuid().ToString("N"));
        await File.WriteAllTextAsync(pwfile, "senha-fake-de-laboratorio");
        try
        {
            void Ldap(Dictionary<string, string?> c) { c["AdminApi:PasswordSetup:Host"] = "lldap"; c["AdminApi:PasswordSetup:BaseDn"] = "dc=example,dc=test"; c["AdminApi:PasswordSetup:PasswordFile"] = pwfile; }
            var cases = new Dictionary<string, Action<Dictionary<string, string?>>>
            {
                ["validade 0"] = c => c["AdminApi:PasswordSetup:ValidityHours"] = "0",
                ["validade 73"] = c => c["AdminApi:PasswordSetup:ValidityHours"] = "73",
                ["mínimo 7"] = c => c["AdminApi:PasswordSetup:MinPasswordLength"] = "7",
                ["máximo menor que o mínimo"] = c => { c["AdminApi:PasswordSetup:MinPasswordLength"] = "20"; c["AdminApi:PasswordSetup:MaxPasswordLength"] = "19"; },
                ["sem BaseDn"] = c => { Ldap(c); c.Remove("AdminApi:PasswordSetup:BaseDn"); },
                ["senha inexistente"] = c => { Ldap(c); c["AdminApi:PasswordSetup:PasswordFile"] = "/nao/existe.pw"; },
                ["conta administrativa"] = c => { Ldap(c); c["AdminApi:PasswordSetup:UserName"] = "admin"; },
                ["conta do authelia"] = c => { Ldap(c); c["AdminApi:PasswordSetup:UserName"] = "authelia"; },
                ["sem TLS e sem consentimento explícito"] = c => { Ldap(c); c["AdminApi:PasswordSetup:UseTls"] = "false"; },
                ["timeout 0"] = c => { Ldap(c); c["AdminApi:PasswordSetup:TimeoutSeconds"] = "0"; },
            };
            foreach (var (name, mutate) in cases)
            {
                var cfg = f.Lab.Config();
                mutate(cfg);
                await using var factory = f.Lab.Factory(cfg);
                Assert.True(Record.Exception(() => factory.CreateClient()) is not null, $"'{name}' deveria impedir a partida");
            }

            var ok = f.Lab.Config();
            Ldap(ok);
            await using var good = f.Lab.Factory(ok);
            using var client = good.CreateClient(); // LDAPS validado é o padrão; a conexão só ocorre sob demanda
            Assert.NotNull(client);
        }
        finally
        {
            File.Delete(pwfile);
        }
    }
}
