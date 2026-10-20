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

/// <summary>T09.6.4 — PUT /api/admin/users/{id}. Banco novo por classe.</summary>
[Collection("api-lab")]
public class AdminApiUpdateTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private static HttpRequestMessage Put(Guid id, string raw, string? token, string contentType = "application/json")
    {
        var r = new HttpRequestMessage(HttpMethod.Put, $"/api/admin/users/{id}");
        if (token is not null) r.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        r.Content = new StringContent(raw, System.Text.Encoding.UTF8, contentType);
        return r;
    }

    private static string J(object o) => JsonSerializer.Serialize(o);

    private async Task<(HttpStatusCode Status, string Body)> Do(Guid id, object body, string? token = null)
    {
        var (s, b, _) = await Http.SendAsync(f.Client, Put(id, J(body), token ?? f.AdminToken));
        return (s, b);
    }

    /// <summary>Cadastra pela API (POST) e devolve id, CPF e telefone usados.</summary>
    private async Task<(Guid Id, string Cpf, string Username)> NewUser(string? username = null, string? email = null, string? phone = "(51) 98888-0001")
    {
        var cpf = AdminApiCreateTests.Cpf();
        var n = Interlocked.Increment(ref AdminApiCreateTests._seq);
        username ??= $"edit.u{n}";
        var (status, body, _) = await Http.SendAsync(f.Client, AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: username, email: email ?? $"{username}@example.test", cpf: cpf, name: "Nome Original Silva", phone: phone), f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, status);
        return (JsonDocument.Parse(body).RootElement.GetProperty("personId").GetGuid(), cpf, username);
    }

    private async Task<long> Count(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    private async Task<string> Text(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToString(await cmd.ExecuteScalarAsync()) ?? "";
    }

    private Task<long> Ops(Guid id, string kind = "UpdateUser") => Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND kind = '{kind}'");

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

    private static string Type(string body) => JsonDocument.Parse(body).RootElement.GetProperty("type").GetString()!;

    // ---------- atualizações efetivas ----------

    [LabFact]
    public async Task Atualiza_o_nome_preservando_id_e_username_e_registra_exatamente_um_UpdateUser()
    {
        var (id, cpf, username) = await NewUser();
        var (status, body) = await Do(id, new { fullName = "Nome Novo Silva", expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.OK, status);
        var j = JsonDocument.Parse(body).RootElement;
        Assert.Equal(id, j.GetProperty("personId").GetGuid());
        Assert.Equal(username, j.GetProperty("username").GetString());
        Assert.Equal("Nome Novo Silva", j.GetProperty("fullName").GetString());
        Assert.Equal(2, j.GetProperty("identityVersion").GetInt64());
        Assert.True(j.GetProperty("changed").GetBoolean());
        Assert.Contains("outbox", j.GetProperty("message").GetString());
        Assert.Equal(["changed", "directoryProvisioning", "email", "fullName", "identityVersion", "message", "personId", "phone", "status", "username"], j.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        foreach (var w in new[] { cpf, "cpf", "hmac", "cipher", "key" }) Assert.DoesNotContain(w, body, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(1, await Ops(id));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND kind = 'UpdateUser' AND state = 'Pending' AND attempts = 0 AND identity_version = 2"));
        Assert.Equal(1, await Ops(id, "CreateUser")); // a criação não foi repetida
        Assert.Equal(username, await Text($"SELECT username FROM identity.identities WHERE id = '{id}'"));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.username_reservations WHERE username = '{username}' AND person_id = '{id}'"));
    }

    [LabFact]
    public async Task Atualiza_o_email_e_o_GET_reflete_a_nova_versao()
    {
        var (id, _, _) = await NewUser();
        var newMail = $"novo.{Guid.NewGuid():N}@example.test";
        var (status, body) = await Do(id, new { email = newMail, expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(newMail, JsonDocument.Parse(body).RootElement.GetProperty("email").GetString());
        var get = await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{id}", f.AdminToken));
        Assert.Equal(2, JsonDocument.Parse(get.Body).RootElement.GetProperty("identityVersion").GetInt64());
        Assert.Equal(newMail, JsonDocument.Parse(get.Body).RootElement.GetProperty("email").GetString());
        Assert.Equal(1, await Ops(id));
    }

    [LabFact]
    public async Task Atualiza_o_CPF_recifrando_com_nonce_novo_hmac_novo_e_vinculo_ao_PersonId()
    {
        var (id, oldCpf, _) = await NewUser();
        var cipherBefore = await Text($"SELECT encode(cpf_ciphertext, 'hex') FROM identity.identities WHERE id = '{id}'");
        var hmacBefore = await Text($"SELECT encode(cpf_hmac, 'hex') FROM identity.identities WHERE id = '{id}'");
        var newCpf = AdminApiCreateTests.Cpf();
        var (status, body) = await Do(id, new { cpf = newCpf, expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.OK, status);
        foreach (var w in new[] { newCpf, oldCpf, "cpf", "hmac", "cipher" }) Assert.DoesNotContain(w, body, StringComparison.OrdinalIgnoreCase);

        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand($"SELECT cpf_ciphertext, cpf_key_id, cpf_hmac FROM identity.identities WHERE id = '{id}'", c);
        await using var r = await cmd.ExecuteReaderAsync();
        Assert.True(await r.ReadAsync());
        var cipher = (byte[])r[0];
        Assert.NotEqual(cipherBefore, Convert.ToHexString(cipher).ToLowerInvariant());
        Assert.NotEqual(hmacBefore, Convert.ToHexString((byte[])r[2]).ToLowerInvariant());
        Assert.Equal("k1", r.GetString(1));
        Assert.Equal(f.Lab.Protector.ComputeUniquenessId(AccessGateway.Identity.Cpf.Create(newCpf).Value), (byte[])r[2]);
        Assert.Equal(newCpf, f.Lab.Protector.Recover(cipher, "k1", id).Digits);
        Assert.ThrowsAny<Exception>(() => f.Lab.Protector.Recover(cipher, "k1", Guid.NewGuid())); // o PersonId é dado autenticado: outro id não decifra
        Assert.DoesNotContain(newCpf, System.Text.Encoding.ASCII.GetString(cipher));
        Assert.Equal(1, await Ops(id));
    }

    [LabFact]
    public async Task Telefone_inclusao_substituicao_e_remocao()
    {
        var (id, _, _) = await NewUser(phone: null);
        var added = JsonDocument.Parse((await Do(id, new { phone = "(51) 97777-0001", expectedVersion = 1 })).Body).RootElement;
        Assert.Equal(2, added.GetProperty("identityVersion").GetInt64());
        var firstPhone = added.GetProperty("phone").GetString();
        Assert.False(string.IsNullOrEmpty(firstPhone));

        var replaced = JsonDocument.Parse((await Do(id, new { phone = "(51) 96666-0002", expectedVersion = 2 })).Body).RootElement;
        Assert.NotEqual(firstPhone, replaced.GetProperty("phone").GetString());
        Assert.Equal(3, replaced.GetProperty("identityVersion").GetInt64());

        var kept = JsonDocument.Parse((await Do(id, new { fullName = "Outro Nome Silva", expectedVersion = 3 })).Body).RootElement; // phone ausente = manter
        Assert.Equal(replaced.GetProperty("phone").GetString(), kept.GetProperty("phone").GetString());

        var (s, body) = await Do(id, new { phone = (string?)null, expectedVersion = 4 }); // null = remover
        Assert.Equal(HttpStatusCode.OK, s);
        var removed = JsonDocument.Parse(body).RootElement;
        Assert.Equal(JsonValueKind.Null, removed.GetProperty("phone").ValueKind);
        Assert.Equal(5, removed.GetProperty("identityVersion").GetInt64());
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.identities WHERE id = '{id}' AND phone IS NULL"));
        Assert.Equal(4, await Ops(id)); // uma UpdateUser por alteração efetiva
    }

    // ---------- sem alterações e versão ----------

    [LabFact]
    public async Task Edicao_identica_com_a_versao_atual_devolve_200_sem_mudanca_sem_nova_versao_e_sem_operacao()
    {
        var (id, cpf, _) = await NewUser();
        var snapshot = await Text($"SELECT encode(cpf_ciphertext, 'hex') || version::text FROM identity.identities WHERE id = '{id}'");
        var current = JsonDocument.Parse((await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{id}", f.AdminToken))).Body).RootElement;
        var (status, body) = await Do(id, new { fullName = current.GetProperty("fullName").GetString(), email = current.GetProperty("email").GetString(), phone = current.GetProperty("phone").GetString(), cpf, expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.OK, status);
        var j = JsonDocument.Parse(body).RootElement;
        Assert.False(j.GetProperty("changed").GetBoolean());
        Assert.Equal(1, j.GetProperty("identityVersion").GetInt64());
        Assert.Equal("NotRequired", j.GetProperty("directoryProvisioning").GetString());
        Assert.Equal(snapshot, await Text($"SELECT encode(cpf_ciphertext, 'hex') || version::text FROM identity.identities WHERE id = '{id}'")); // CPF não foi recifrado
        Assert.Equal(0, await Ops(id));
    }

    [LabFact]
    public async Task Edicao_identica_com_versao_antiga_ou_sem_campos_com_versao_antiga_e_conflito_de_versao()
    {
        var (id, cpf, _) = await NewUser();
        Assert.Equal(HttpStatusCode.OK, (await Do(id, new { fullName = "Nome Atual Silva", expectedVersion = 1 })).Status); // agora v2
        var ops = await Ops(id);

        var (s1, b1) = await Do(id, new { fullName = "Nome Atual Silva", expectedVersion = 1 }); // idêntica ao gravado, versão antiga
        Assert.Equal(HttpStatusCode.Conflict, s1);
        Assert.Equal("urn:accessgateway:problem:version-conflict", Type(b1));
        var (s2, b2) = await Do(id, new { fullName = "Nome Atual Silva", cpf, expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.Conflict, s2);
        Assert.Equal("urn:accessgateway:problem:version-conflict", Type(b2));
        var (s3, b3) = await Do(id, new { expectedVersion = 1 }); // sem campos, versão antiga
        Assert.Equal(HttpStatusCode.Conflict, s3);
        Assert.Equal("urn:accessgateway:problem:version-conflict", Type(b3));
        var (s4, b4) = await Do(id, new { expectedVersion = 2 }); // sem campos, versão atual
        Assert.Equal(HttpStatusCode.BadRequest, s4);
        Assert.Equal("urn:accessgateway:problem:no-fields", Type(b4));
        AssertSanitized(b1);
        Assert.Equal(ops, await Ops(id));
        Assert.Equal(2, await Count($"SELECT version FROM identity.identities WHERE id = '{id}'"));
    }

    [LabFact]
    public async Task Duas_edicoes_concorrentes_com_a_mesma_versao_resultam_em_uma_aplicada_e_o_resto_em_conflito()
    {
        var (id, _, _) = await NewUser();
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => Do(id, new { fullName = $"Concorrente Numero {(char)('A' + i)}", expectedVersion = 1 })));
        Assert.Equal(1, results.Count(r => r.Status == HttpStatusCode.OK));
        Assert.Equal(9, results.Count(r => r.Status == HttpStatusCode.Conflict));
        Assert.All(results.Where(r => r.Status == HttpStatusCode.Conflict), r => Assert.Equal("urn:accessgateway:problem:version-conflict", Type(r.Body)));
        Assert.Equal(2, await Count($"SELECT version FROM identity.identities WHERE id = '{id}'"));
        Assert.Equal(1, await Ops(id));
        var winner = results.Single(r => r.Status == HttpStatusCode.OK).Body;
        Assert.Equal(JsonDocument.Parse(winner).RootElement.GetProperty("fullName").GetString(), await Text($"SELECT full_name FROM identity.identities WHERE id = '{id}'")); // nada sobrescrito pelos perdedores
    }

    // ---------- unicidade, campos e entrada ----------

    [LabFact]
    public async Task Email_ou_CPF_de_outra_identidade_devolve_409_de_unicidade_distinto_do_de_versao()
    {
        var a = await NewUser(email: "a.dono@example.test");
        var b = await NewUser();
        var (s1, b1) = await Do(b.Id, new { email = "a.dono@example.test", expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.Conflict, s1);
        Assert.Equal("urn:accessgateway:problem:conflict", Type(b1));
        Assert.Contains("Email", JsonDocument.Parse(b1).RootElement.GetProperty("fields").EnumerateArray().Select(x => x.GetString()).ToArray());
        var (s2, b2) = await Do(b.Id, new { cpf = a.Cpf, expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.Conflict, s2);
        Assert.Equal("urn:accessgateway:problem:conflict", Type(b2));
        Assert.Contains("Cpf", JsonDocument.Parse(b2).RootElement.GetProperty("fields").EnumerateArray().Select(x => x.GetString()).ToArray());
        Assert.DoesNotContain(a.Cpf, b2);
        Assert.Equal(1, await Count($"SELECT version FROM identity.identities WHERE id = '{b.Id}'"));
        Assert.Equal(0, await Ops(b.Id));
    }

    [LabFact]
    public async Task Username_PersonId_e_status_sao_recusados_e_nada_muda()
    {
        var (id, _, username) = await NewUser();
        foreach (var body in new object[]
                 {
                     new { username = "outro.nome", expectedVersion = 1 },
                     new { personId = Guid.NewGuid(), fullName = "Nome Valido Silva", expectedVersion = 1 },
                     new { status = "Active", expectedVersion = 1 },
                     new { fullName = "Nome Valido Silva", Username = "x", expectedVersion = 1 },
                 })
        {
            var (status, text) = await Do(id, body);
            Assert.Equal(HttpStatusCode.BadRequest, status);
            Assert.Equal("urn:accessgateway:problem:forbidden-field", Type(text));
            Assert.DoesNotContain("outro.nome", text);
        }

        Assert.Equal(1, await Count($"SELECT version FROM identity.identities WHERE id = '{id}'"));
        Assert.Equal(username, await Text($"SELECT username FROM identity.identities WHERE id = '{id}'"));
        Assert.Equal("Pending", await Text($"SELECT status FROM identity.identities WHERE id = '{id}'"));
        Assert.Equal(0, await Ops(id));
    }

    [LabFact]
    public async Task Entrada_invalida_devolve_400_sem_ecoar_valores_e_inexistente_devolve_404()
    {
        var (id, _, _) = await NewUser();
        const string badMail = "isto-nao-e-email";
        const string badCpf = "11111111111";
        var (s1, b1) = await Do(id, new { fullName = "", email = badMail, cpf = badCpf, phone = "abc", expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.BadRequest, s1);
        var fields = JsonDocument.Parse(b1).RootElement.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("field").GetString()).ToArray();
        Assert.All(new[] { "FullName", "Email", "Cpf", "Phone" }, x => Assert.Contains(x, fields));
        foreach (var echoed in new[] { badMail, badCpf, "abc" }) Assert.DoesNotContain(echoed, b1);
        AssertSanitized(b1);

        Assert.Equal(HttpStatusCode.BadRequest, (await Do(id, new { fullName = "Nome Valido Silva" })).Status); // sem expectedVersion
        Assert.Equal(HttpStatusCode.BadRequest, (await Do(id, new { fullName = "Nome Valido Silva", expectedVersion = 0 })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Do(id, new { fullName = "Nome Valido Silva", expectedVersion = "1" })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Http.SendAsync(f.Client, Put(id, "{isto nao e json", f.AdminToken))).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Http.SendAsync(f.Client, Put(id, new string('x', 20_000), f.AdminToken))).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Http.SendAsync(f.Client, new HttpRequestMessage(HttpMethod.Put, "/api/admin/users/nao-e-guid") { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent("{}") })).Status);
        var (s404, b404) = await Do(Guid.NewGuid(), new { fullName = "Nome Valido Silva", expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.NotFound, s404);
        AssertSanitized(b404);
        var (s404c, _) = await Do(Guid.NewGuid(), new { cpf = AdminApiCreateTests.Cpf(), expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.NotFound, s404c);
        Assert.Equal(1, await Count($"SELECT version FROM identity.identities WHERE id = '{id}'"));
        Assert.Equal(0, await Ops(id));
    }

    // ---------- autenticação e autorização ----------

    [LabFact]
    public async Task Sem_token_token_invalido_ou_sem_gateway_admin_nao_altera_nada()
    {
        var (id, _, _) = await NewUser();
        var body = J(new { fullName = "Tentativa Nao Autorizada", expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Put(id, body, null))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Put(id, body, "lixo"))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Put(id, body, Forge.Token(d => d.Audience = LabEnv.OtherAudience)))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Put(id, body, f.OtherAppToken))).Status);
        var (s403, b403, _) = await Http.SendAsync(f.Client, Put(id, body, f.OwnerToken));
        Assert.Equal(HttpStatusCode.Forbidden, s403);
        AssertSanitized(b403);
        Assert.Equal(HttpStatusCode.Forbidden, (await Http.SendAsync(f.Client, Put(id, body, Forge.Token(groups: ["home-admin"])))).Status);
        Assert.Equal(1, await Count($"SELECT version FROM identity.identities WHERE id = '{id}'"));
        Assert.Equal("Nome Original Silva", await Text($"SELECT full_name FROM identity.identities WHERE id = '{id}'"));
    }

    // ---------- papéis, LDAP, atomicidade e falhas ----------

    [LabFact]
    public async Task GET_usa_agw_api_ro_e_PUT_usa_agw_api()
    {
        var (id, _, _) = await NewUser();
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
        Assert.Equal(HttpStatusCode.OK, (await Http.SendAsync(client, Http.Get($"/api/admin/users/{id}", f.AdminToken))).Status);
        Assert.Equal(writeBefore.Keys.Order(), (await Conns("agw-admin-api-write")).Keys.Order()); // consulta não abre conexão de escrita
        Assert.All((await Conns("agw-admin-api")).Where(x => !readBefore.ContainsKey(x.Key)), x => Assert.Equal("agw_api_ro", x.Value));

        var put = await Http.SendAsync(client, Put(id, J(new { fullName = "Nome Via Outro Host", expectedVersion = 1 }), f.AdminToken));
        Assert.Equal(HttpStatusCode.OK, put.Status);
        var writeAfter = await Conns("agw-admin-api-write");
        Assert.NotEmpty(writeAfter.Keys.Except(writeBefore.Keys));
        Assert.All(writeAfter.Where(x => !writeBefore.ContainsKey(x.Key)), x => Assert.Equal("agw_api", x.Value));
        Assert.All((await Conns("agw-admin-api")).Values, v => Assert.Equal("agw_api_ro", v));
    }

    [LabFact]
    public async Task O_PUT_nao_acessa_LDAP_e_a_operacao_fica_Pending_para_o_worker()
    {
        var (id, _, _) = await NewUser();
        Assert.Equal(HttpStatusCode.OK, (await Do(id, new { email = $"semldap.{Guid.NewGuid():N}@example.test", expectedVersion = 1 })).Status);
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND kind = 'UpdateUser' AND state = 'Pending' AND attempts = 0 AND lease_token IS NULL"));
        var refs = typeof(AdminApiApp).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        Assert.DoesNotContain(refs, n => n.Contains("Ldap", StringComparison.OrdinalIgnoreCase) || n.Contains("Lldap", StringComparison.OrdinalIgnoreCase)
            || n.Contains("Provisioning", StringComparison.OrdinalIgnoreCase) || n.Contains("Worker", StringComparison.OrdinalIgnoreCase));
    }

    [LabFact]
    public async Task Falha_na_outbox_desfaz_a_edicao_inteira()
    {
        var (id, cpf, _) = await NewUser();
        var snapshot = await Text($"SELECT full_name || encode(cpf_ciphertext, 'hex') || version::text FROM identity.identities WHERE id = '{id}'");
        await Admin("CREATE FUNCTION public.lab_fail_outbox_u() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na outbox'; END $$; "
                    + "CREATE TRIGGER lab_fail_outbox_u BEFORE INSERT ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION public.lab_fail_outbox_u()");
        try
        {
            var (status, body) = await Do(id, new { fullName = "Nao Deve Persistir", cpf = AdminApiCreateTests.Cpf(), expectedVersion = 1 });
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            AssertSanitized(body);
            Assert.DoesNotContain("falha de laboratorio", body);
            Assert.DoesNotContain("outcome-unknown", body); // comprovado: nada gravado
            Assert.Equal(snapshot, await Text($"SELECT full_name || encode(cpf_ciphertext, 'hex') || version::text FROM identity.identities WHERE id = '{id}'"));
        }
        finally
        {
            await Admin("DROP TRIGGER lab_fail_outbox_u ON identity.provisioning_operations; DROP FUNCTION public.lab_fail_outbox_u()");
        }

        Assert.Equal(HttpStatusCode.OK, (await Do(id, new { fullName = "Agora Persiste Silva", expectedVersion = 1 })).Status); // a versão não foi consumida
        Assert.Equal(1, await Ops(id));
        _ = cpf;
    }

    [LabFact]
    public async Task Falha_criptografica_e_banco_indisponivel_devolvem_503_sem_alterar()
    {
        var (id, _, _) = await NewUser();
        await using (var crypto = f.Lab.Factory(services: s =>
                     {
                         s.RemoveAll<ICpfProtector>();
                         s.AddSingleton<ICpfProtector, ThrowingProtector>();
                     }))
        {
            using var client = crypto.CreateClient();
            var (status, body, _) = await Http.SendAsync(client, Put(id, J(new { cpf = AdminApiCreateTests.Cpf(), expectedVersion = 1 }), f.AdminToken));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            Assert.Contains("crypto-unavailable", body);
            AssertSanitized(body);
        }

        await using (var down = f.Lab.Factory(f.Lab.Config(host: "banco-inexistente.invalid")))
        {
            using var client = down.CreateClient();
            var (status, body, _) = await Http.SendAsync(client, Put(id, J(new { fullName = "Nome Valido Silva", expectedVersion = 1 }), f.AdminToken));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            AssertSanitized(body);
            Assert.DoesNotContain("banco-inexistente", body);
            Assert.Matches("outcome-unknown|problem:unavailable", body); // sem banco não há como PROVAR que nada foi gravado: o serviço responde "desconhecido" (conservador)
        }

        Assert.Equal(1, await Count($"SELECT version FROM identity.identities WHERE id = '{id}'"));
        Assert.Equal(0, await Ops(id));
    }

    [LabFact]
    public async Task Resultado_desconhecido_nao_e_tratado_como_falha_nem_repetido()
    {
        var stub = new UnknownOutcomeService();
        await using var factory = f.Lab.Factory(services: s =>
        {
            s.RemoveAll<IIdentityService>();
            s.AddSingleton<IIdentityService>(stub);
        });
        using var client = factory.CreateClient();
        var (status, body, _) = await Http.SendAsync(client, Put(Guid.NewGuid(), J(new { fullName = "Talvez Gravado Silva", expectedVersion = 3 }), f.AdminToken));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        var j = JsonDocument.Parse(body).RootElement;
        Assert.Equal("urn:accessgateway:problem:outcome-unknown", j.GetProperty("type").GetString());
        Assert.Equal("unknown", j.GetProperty("outcome").GetString());
        Assert.Contains("identityVersion", j.GetProperty("detail").GetString());
        AssertSanitized(body);
        Assert.Equal(1, stub.Calls); // nenhuma repetição automática
    }

    // ---------- logs ----------

    [LabFact]
    public async Task Logs_da_edicao_nao_levam_dados_pessoais_nem_tokens()
    {
        var (id, cpf, username) = await NewUser();
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        var newCpf = AdminApiCreateTests.Cpf();
        await Http.SendAsync(client, Put(id, J(new { fullName = "Nome Para Log Edicao", email = "log.edicao@example.test", cpf = newCpf, phone = "(51) 95555-0009", expectedVersion = 1 }), f.AdminToken));
        await Http.SendAsync(client, Put(id, J(new { fullName = "Nome Para Log Edicao", expectedVersion = 1 }), f.AdminToken)); // 409 versão
        await Http.SendAsync(client, Put(id, J(new { cpf = "123", expectedVersion = 2 }), f.AdminToken)); // 400
        await Http.SendAsync(client, Put(id, J(new { fullName = "Nome Valido Silva", expectedVersion = 2 }), f.OwnerToken)); // 403
        string text;
        lock (factory.Logs.Lines) text = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("admin-update", text);
        foreach (var secret in new[] { "Nome Para Log Edicao", "log.edicao@example.test", newCpf, cpf, username, id.ToString(), f.AdminToken, f.OwnerToken, LabEnv.RolePassword, LabEnv.WritePassword, "95555-0009" })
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

        public Task<IdentityResult<IdentityView>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null)
        {
            Interlocked.Increment(ref Calls);
            var failed = typeof(IdentityResult<IdentityView>).GetMethod("Failed", BindingFlags.NonPublic | BindingFlags.Static)!;
            return Task.FromResult((IdentityResult<IdentityView>)failed.Invoke(null, [ApplicationError.StorageFailure, StorageOutcome.Unknown])!);
        }

        public Task<IdentityResult<IdentityView>> CreateAsync(CreateIdentityCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> GetAsync(Guid personId, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> ActivateAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> DisableAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => throw new NotSupportedException();
    }
}
