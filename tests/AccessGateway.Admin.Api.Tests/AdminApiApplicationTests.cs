using System.Net;
using System.Text;
using System.Text.Json;
using AccessGateway.Identity.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.9.1 — catálogo de aplicações e permissões por usuário (/api/admin/applications e /api/admin/users/{id}/applications). Banco novo por classe.</summary>
[Collection("api-lab")]
public class AdminApiApplicationTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private static int _seq = 5000;

    private static string NewKey() => $"app{Interlocked.Increment(ref _seq)}";

    private static async Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Send(HttpClient c, HttpRequestMessage r)
    {
        var (s, b, res) = await Http.SendAsync(c, r);
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b, res);
    }

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Call(HttpMethod m, string path, object? body = null, string? token = null, HttpClient? client = null)
    {
        var r = Http.Req(m, path, token ?? f.AdminToken);
        if (body is not null) r.Content = new StringContent(body as string ?? JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        return Send(client ?? f.Client, r);
    }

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

    private async Task<(Guid Id, string Key, long Version)> NewApp(bool enabled = true, string? key = null)
    {
        key ??= NewKey();
        var r = await Call(HttpMethod.Post, "/api/admin/applications", new { key, name = "Aplicação " + key, description = "Descrição " + key, isEnabled = enabled });
        Assert.Equal(HttpStatusCode.Created, r.Status);
        var a = r.Json.GetProperty("application");
        return (a.GetProperty("applicationId").GetGuid(), key, a.GetProperty("version").GetInt64());
    }

    private async Task<Guid> NewPerson(string status = "Pending")
    {
        var username = $"perm{Interlocked.Increment(ref _seq)}";
        var r = await Send(f.Client, AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: username, email: $"{username}@example.test", cpf: AdminApiCreateTests.Cpf(), name: "Pessoa Permissoes Silva"), f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, r.Status);
        var id = r.Json.GetProperty("personId").GetGuid();
        if (status != "Pending") await Admin($"UPDATE identity.identities SET status = '{status}' WHERE id = '{id}'");
        return id;
    }

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Put(Guid person, Guid app, string level, long version)
        => Call(HttpMethod.Put, $"/api/admin/users/{person}/applications/{app}", new { accessLevel = level, expectedVersion = version });

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Delete(Guid person, Guid app, long version)
        => Call(HttpMethod.Delete, $"/api/admin/users/{person}/applications/{app}?expectedVersion={version}");

    private Task<long> Confirmed(string op, Guid? app = null) => Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = '{op}' AND confirmed_change{(app is null ? "" : $" AND application_id = '{app}'")}");

    private async Task<JsonElement> UserApps(Guid person) => (await Call(HttpMethod.Get, $"/api/admin/users/{person}/applications")).Json;

    private static JsonElement Item(JsonElement userApps, string key) => userApps.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("key").GetString() == key);

    // ---------- catálogo ----------

    [LabFact]
    public async Task Catalogo_comeca_vazio_e_cadastro_e_edicao_respeitam_chave_unica_imutavel_e_versao()
    {
        var first = await Call(HttpMethod.Get, "/api/admin/applications");
        Assert.Equal(HttpStatusCode.OK, first.Status);
        Assert.DoesNotContain(first.Json.GetProperty("items").EnumerateArray(), i => i.GetProperty("key").GetString()!.StartsWith("zz", StringComparison.Ordinal));
        Assert.Contains("não provisiona clientes OIDC", first.Json.GetProperty("note").GetString());

        var created = await Call(HttpMethod.Post, "/api/admin/applications", new { key = "zzhomeautomation", name = "  Automação  ", description = "  Casa  " });
        Assert.Equal(HttpStatusCode.Created, created.Status);
        Assert.Contains("no-store", created.Res.Headers.CacheControl!.ToString());
        var a = created.Json.GetProperty("application");
        Assert.Equal(("zzhomeautomation", "Automação", "Casa", true, 1L), (a.GetProperty("key").GetString()!, a.GetProperty("name").GetString()!, a.GetProperty("description").GetString()!, a.GetProperty("isEnabled").GetBoolean(), a.GetProperty("version").GetInt64()));
        var id = a.GetProperty("applicationId").GetGuid();
        Assert.Equal(0, await Count("SELECT count(*) FROM identity.application_accesses")); // cadastrar não concede nada
        Assert.Equal(0, await Count("SELECT count(*) FROM identity.provisioning_operations WHERE kind NOT IN ('CreateUser', 'UpdateUser', 'SetAccessState')"));

        var dup = await Call(HttpMethod.Post, "/api/admin/applications", new { key = "zzhomeautomation", name = "Outra" });
        Assert.Equal((HttpStatusCode.Conflict, "urn:accessgateway:problem:application-key-in-use"), (dup.Status, dup.Json.GetProperty("type").GetString()!));

        var upd = await Call(HttpMethod.Put, $"/api/admin/applications/{id}", new { name = "Automação residencial", description = (string?)null, isEnabled = false, expectedVersion = 1 });
        Assert.Equal(HttpStatusCode.OK, upd.Status);
        var u = upd.Json.GetProperty("application");
        Assert.Equal(("Automação residencial", JsonValueKind.Null, false, 2L, true), (u.GetProperty("name").GetString()!, u.GetProperty("description").ValueKind, u.GetProperty("isEnabled").GetBoolean(), u.GetProperty("version").GetInt64(), upd.Json.GetProperty("changed").GetBoolean()));
        var again = await Call(HttpMethod.Put, $"/api/admin/applications/{id}", new { name = "Automação residencial", expectedVersion = 2 });
        Assert.False(again.Json.GetProperty("changed").GetBoolean());
        Assert.Equal(2, again.Json.GetProperty("application").GetProperty("version").GetInt64()); // sem nova versão
        var stale = await Call(HttpMethod.Put, $"/api/admin/applications/{id}", new { name = "Outro", expectedVersion = 1 });
        Assert.Equal((HttpStatusCode.Conflict, "urn:accessgateway:problem:version-conflict"), (stale.Status, stale.Json.GetProperty("type").GetString()!));
        Assert.Equal((1L, 1L), (await Confirmed("CreateApplication", id), await Confirmed("UpdateApplication", id))); // um evento por alteração confirmada
        // chave imutável e campos fora do contrato
        foreach (var body in new object[] { new { key = "zzhomeautomation", expectedVersion = 2 }, new { key = "outra", expectedVersion = 2 }, new { clientId = "x", expectedVersion = 2 }, new { redirectUris = new[] { "https://x" }, expectedVersion = 2 } })
            Assert.Equal("urn:accessgateway:problem:forbidden-field", (await Call(HttpMethod.Put, $"/api/admin/applications/{id}", body)).Json.GetProperty("type").GetString());
        Assert.Equal("zzhomeautomation", await Text($"SELECT \"key\" FROM identity.applications WHERE application_id = '{id}'"));
        Assert.Equal(HttpStatusCode.NotFound, (await Call(HttpMethod.Put, $"/api/admin/applications/{Guid.NewGuid()}", new { name = "X", expectedVersion = 1 })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Put, $"/api/admin/applications/{id}", new { name = "X" })).Status); // sem expectedVersion
        Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Put, "/api/admin/applications/nao-guid", new { name = "X", expectedVersion = 1 })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Put, $"/api/admin/applications/{id}", new { name = "", expectedVersion = 2 })).Status);
        // não há exclusão
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await Call(HttpMethod.Delete, $"/api/admin/applications/{id}")).Status);
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.applications WHERE application_id = '{id}'"));
    }

    [LabFact]
    public async Task Chaves_invalidas_reservadas_e_campos_de_OIDC_sao_recusados_sem_efeito()
    {
        var before = await Count("SELECT count(*) FROM identity.applications");
        foreach (var key in new[] { "", "A", "Home", "home_auto", "1home", "home--auto", "home-", "gateway", "gateway-admin", "gateway-x", "admin", "authelia", "lldap", "home-admin", "home-user", "roles-saldo", "service-accounts", new string('a', 33) })
        {
            var r = await Call(HttpMethod.Post, "/api/admin/applications", new { key, name = "Nome" });
            Assert.True(r.Status == HttpStatusCode.BadRequest && r.Json.GetProperty("type").GetString() == "urn:accessgateway:problem:validation", $"'{key}': {(int)r.Status}");
            var err = r.Json.GetProperty("errors").EnumerateArray().Single();
            Assert.Equal("key", err.GetProperty("field").GetString());
            Assert.DoesNotContain($"\"{key}\"", r.Body); // sem eco do valor
        }

        foreach (var body in new object[]
                 {
                     new { key = "okkey", name = "N", clientId = "x" }, new { key = "okkey", name = "N", clientSecret = "s" }, new { key = "okkey", name = "N", redirectUris = new[] { "https://x" } },
                     new { key = "okkey", name = "N", groups = new[] { "roles-okkey" } }, new { key = "okkey", name = "N", oidc = new { } },
                 })
            Assert.Equal("urn:accessgateway:problem:forbidden-field", (await Call(HttpMethod.Post, "/api/admin/applications", body)).Json.GetProperty("type").GetString());
        foreach (var body in new object[] { new { key = "okkey" }, new { key = "okkey", name = new string('x', 101) }, new { key = "okkey", name = "N", description = new string('x', 501) }, new { key = 5, name = "N" } })
            Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Post, "/api/admin/applications", body)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Post, "/api/admin/applications", "{ruim")).Status);
        Assert.Equal(before, await Count("SELECT count(*) FROM identity.applications"));
    }

    // ---------- permissões por usuário ----------

    [LabFact]
    public async Task Conceder_alterar_manter_e_revogar_com_versao_esperada_e_sem_evento_duplicado()
    {
        var person = await NewPerson();
        var app = await NewApp();
        var other = await NewApp();
        var empty = await UserApps(person);
        Assert.Equal("NotProjected", empty.GetProperty("projection").GetString());
        Assert.Contains("não libera acesso", empty.GetProperty("note").GetString());
        var item0 = Item(empty, app.Key);
        Assert.Equal((JsonValueKind.Null, 0L, false, "NoBinding"), (item0.GetProperty("accessLevel").ValueKind, item0.GetProperty("accessVersion").GetInt64(), item0.GetProperty("effective").GetBoolean(), item0.GetProperty("reason").GetString()!)); // ausência de vínculo = sem permissão

        var grant = await Put(person, app.Id, "User", 0);
        Assert.Equal(HttpStatusCode.Created, grant.Status);
        Assert.Equal(("User", 1L, true, true), (grant.Json.GetProperty("accessLevel").GetString()!, grant.Json.GetProperty("accessVersion").GetInt64(), grant.Json.GetProperty("changed").GetBoolean(), grant.Json.GetProperty("created").GetBoolean()));
        Assert.Equal(("IdentityNotActive", false, "NotProjected"), (grant.Json.GetProperty("reason").GetString()!, grant.Json.GetProperty("effective").GetBoolean(), grant.Json.GetProperty("projection").GetString()!)); // identidade Pending: vínculo guardado, sem uso
        var same = await Put(person, app.Id, "User", 1);
        Assert.Equal((HttpStatusCode.OK, false, 1L), (same.Status, same.Json.GetProperty("changed").GetBoolean(), same.Json.GetProperty("accessVersion").GetInt64()));
        var change = await Put(person, app.Id, "Admin", 1);
        Assert.Equal(("Admin", 2L, true), (change.Json.GetProperty("accessLevel").GetString()!, change.Json.GetProperty("accessVersion").GetInt64(), change.Json.GetProperty("changed").GetBoolean()));
        Assert.Equal("urn:accessgateway:problem:version-conflict", (await Put(person, app.Id, "User", 1)).Json.GetProperty("type").GetString());
        Assert.Equal("urn:accessgateway:problem:version-conflict", (await Put(person, app.Id, "User", 0)).Json.GetProperty("type").GetString());
        Assert.Equal(HttpStatusCode.Created, (await Put(person, other.Id, "User", 0)).Status); // níveis diferentes em aplicações diferentes
        var list = await UserApps(person);
        Assert.Equal(("Admin", "User"), (Item(list, app.Key).GetProperty("accessLevel").GetString()!, Item(list, other.Key).GetProperty("accessLevel").GetString()!));
        Assert.Equal((1L, 1L), (await Confirmed("GrantApplicationAccess", app.Id), await Confirmed("ChangeApplicationAccess", app.Id)));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'ChangeApplicationAccess' AND result = 'NoChanges' AND NOT confirmed_change AND application_id = '{app.Id}'")); // o "sem alteração" é tentativa, não evento confirmado

        var stale = await Delete(person, app.Id, 1);
        Assert.Equal(HttpStatusCode.Conflict, stale.Status);
        var revoke = await Delete(person, app.Id, 2);
        Assert.Equal((HttpStatusCode.OK, true), (revoke.Status, revoke.Json.GetProperty("changed").GetBoolean()));
        Assert.Equal(JsonValueKind.Null, Item(await UserApps(person), app.Key).GetProperty("accessLevel").ValueKind);
        var repeated = await Delete(person, app.Id, 0);
        Assert.Equal((HttpStatusCode.OK, false), (repeated.Status, repeated.Json.GetProperty("changed").GetBoolean()));
        Assert.Equal(HttpStatusCode.Conflict, (await Delete(person, app.Id, 2)).Status);
        Assert.Equal(1, await Confirmed("RevokeApplicationAccess", app.Id)); // revogação repetida não duplica evento
        // Admin e User valem só dentro da aplicação: nenhum grupo, papel ou privilégio do Access Gateway muda
        Assert.Equal(0, await Count("SELECT count(*) FROM identity.provisioning_operations WHERE kind = 'SetAccessState'"));
    }

    [LabFact]
    public async Task Identidade_ou_aplicacao_inexistente_ids_invalidos_corpo_estranho_e_nivel_invalido()
    {
        var person = await NewPerson();
        var app = await NewApp();
        Assert.Equal("urn:accessgateway:problem:person-not-found", (await Put(Guid.NewGuid(), app.Id, "User", 0)).Json.GetProperty("type").GetString());
        Assert.Equal("urn:accessgateway:problem:application-not-found", (await Put(person, Guid.NewGuid(), "User", 0)).Json.GetProperty("type").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await Delete(Guid.NewGuid(), app.Id, 0)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await Delete(person, Guid.NewGuid(), 0)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await Call(HttpMethod.Get, $"/api/admin/users/{Guid.NewGuid()}/applications")).Status);
        foreach (var path in new[] { "nao-guid/applications/" + Guid.NewGuid(), $"{person}/applications/nao-guid", $"{Guid.Empty}/applications/{app.Id}" })
            Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Put, "/api/admin/users/" + path, new { accessLevel = "User", expectedVersion = 0 })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Get, "/api/admin/users/nao-guid/applications")).Status);
        // a identidade e a aplicação vêm só da rota
        foreach (var body in new object[]
                 {
                     new { accessLevel = "User", expectedVersion = 0, personId = Guid.NewGuid() }, new { accessLevel = "User", expectedVersion = 0, applicationId = Guid.NewGuid() },
                     new { accessLevel = "User", expectedVersion = 0, roles = new[] { "gateway-admin" } }, new { accessLevel = "User", expectedVersion = 0, groups = new[] { "home-admin" } },
                 })
            Assert.Equal("urn:accessgateway:problem:forbidden-field", (await Call(HttpMethod.Put, $"/api/admin/users/{person}/applications/{app.Id}", body)).Json.GetProperty("type").GetString());
        foreach (var level in new[] { "Owner", "user", "ADMIN", "FamilyMember", "", "gateway-admin", "0" })
            Assert.Equal("urn:accessgateway:problem:invalid-access-level", (await Put(person, app.Id, level, 0)).Json.GetProperty("type").GetString());
        foreach (var body in new object[] { new { accessLevel = "User" }, new { accessLevel = "User", expectedVersion = -1 }, new { accessLevel = "User", expectedVersion = "0" } })
            Assert.Equal("urn:accessgateway:problem:invalid-version", (await Call(HttpMethod.Put, $"/api/admin/users/{person}/applications/{app.Id}", body)).Json.GetProperty("type").GetString());
        foreach (var q in new[] { "", "?expectedVersion=-1", "?expectedVersion=x", "?expectedVersion=1&expectedVersion=2", "?outro=1&expectedVersion=0" })
            Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Delete, $"/api/admin/users/{person}/applications/{app.Id}{q}")).Status);
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.application_accesses WHERE person_id = '{person}'"));
    }

    [LabFact]
    public async Task Acesso_efetivo_so_com_identidade_Active_aplicacao_habilitada_e_vinculo()
    {
        var person = await NewPerson();
        var on = await NewApp();
        var off = await NewApp(enabled: false);
        var none = await NewApp();
        Assert.Equal(HttpStatusCode.Created, (await Put(person, on.Id, "Admin", 0)).Status);
        Assert.Equal(HttpStatusCode.Created, (await Put(person, off.Id, "User", 0)).Status); // aplicação desabilitada aceita o vínculo, mas nunca concede
        foreach (var (status, onEffective) in new[] { ("Pending", false), ("Active", true), ("Disabled", false) })
        {
            await Admin($"UPDATE identity.identities SET status = '{status}' WHERE id = '{person}'");
            var list = await UserApps(person);
            Assert.Equal(status, list.GetProperty("identityStatus").GetString());
            Assert.Equal(onEffective, Item(list, on.Key).GetProperty("effective").GetBoolean());
            Assert.Equal(status == "Active" ? "Granted" : "IdentityNotActive", Item(list, on.Key).GetProperty("reason").GetString());
            Assert.False(Item(list, off.Key).GetProperty("effective").GetBoolean());
            Assert.Equal(status == "Active" ? "ApplicationDisabled" : "IdentityNotActive", Item(list, off.Key).GetProperty("reason").GetString());
            Assert.False(Item(list, none.Key).GetProperty("effective").GetBoolean());
            Assert.Equal("NoBinding", Item(list, none.Key).GetProperty("reason").GetString());
        }

        // desabilitar a aplicação tira o acesso efetivo sem apagar o vínculo; reabilitar devolve
        await Admin($"UPDATE identity.identities SET status = 'Active' WHERE id = '{person}'");
        Assert.Equal(HttpStatusCode.OK, (await Call(HttpMethod.Put, $"/api/admin/applications/{on.Id}", new { isEnabled = false, expectedVersion = on.Version })).Status);
        var disabled = Item(await UserApps(person), on.Key);
        Assert.Equal((false, "ApplicationDisabled", "Admin"), (disabled.GetProperty("effective").GetBoolean(), disabled.GetProperty("reason").GetString()!, disabled.GetProperty("accessLevel").GetString()!));
        Assert.Equal(HttpStatusCode.OK, (await Call(HttpMethod.Put, $"/api/admin/applications/{on.Id}", new { isEnabled = true, expectedVersion = on.Version + 1 })).Status);
        Assert.True(Item(await UserApps(person), on.Key).GetProperty("effective").GetBoolean());
    }

    [LabFact]
    public async Task Nenhuma_permissao_nasce_de_grupos_tecnicos_ou_de_criar_identidades_e_aplicacoes_e_o_diretorio_nao_e_tocado()
    {
        var fake = new AdminApiPasswordSetupTests.FakeLdap();
        await using var factory = f.Lab.Factory(f.Lab.Config(), s => { s.RemoveAll<PasswordDirectory>(); s.AddSingleton(new PasswordDirectory(fake)); });
        using var client = factory.CreateClient();
        var ops = await Count("SELECT count(*) FROM identity.provisioning_operations");
        var app = await NewApp();
        var person = await NewPerson("Active");
        var opsAfterIdentity = await Count("SELECT count(*) FROM identity.provisioning_operations"); // a criação da identidade enfileira o CreateUser, como sempre
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.application_accesses WHERE person_id = '{person}'"));
        Assert.Equal(HttpStatusCode.Created, (await Call(HttpMethod.Put, $"/api/admin/users/{person}/applications/{app.Id}", new { accessLevel = "Admin", expectedVersion = 0 }, client: client)).Status);
        Assert.Equal(HttpStatusCode.OK, (await Call(HttpMethod.Delete, $"/api/admin/users/{person}/applications/{app.Id}?expectedVersion=1", client: client)).Status);
        Assert.Equal(opsAfterIdentity, await Count("SELECT count(*) FROM identity.provisioning_operations")); // conceder/revogar não enfileira nada para o diretório
        Assert.True(opsAfterIdentity >= ops);
        Assert.Equal(0, fake.Calls); // nenhuma chamada LDAP
        Assert.Equal(0, await Count("SELECT count(*) FROM identity.provisioning_operations WHERE kind = 'SetAccessState'"));
        // o nível Admin da aplicação não vira nada no Access Gateway: o token de quem só tem home-admin/home-user continua sem acesso administrativo
        Assert.Equal(HttpStatusCode.Forbidden, (await Call(HttpMethod.Get, "/api/admin/applications", token: f.OwnerToken)).Status);
        var refs = typeof(AdminApiApp).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        Assert.DoesNotContain(refs, n => n.Contains("Provisioning", StringComparison.OrdinalIgnoreCase) || n.Contains("Worker", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("roles-", string.Join('\n', await Strings("SELECT row_to_json(a)::text FROM identity.applications a UNION ALL SELECT row_to_json(x)::text FROM identity.application_accesses x")));
    }

    [LabFact]
    public async Task Concessoes_simultaneas_geram_um_unico_vinculo_e_um_unico_evento()
    {
        var person = await NewPerson();
        var app = await NewApp();
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => Task.Run(() => Put(person, app.Id, i % 2 == 0 ? "User" : "Admin", 0))));
        Assert.Equal(1, results.Count(r => r.Status == HttpStatusCode.Created));
        Assert.Equal(9, results.Count(r => r.Status == HttpStatusCode.Conflict && r.Json.GetProperty("type").GetString() == "urn:accessgateway:problem:version-conflict"));
        Assert.Equal((1L, 1L), (await Count($"SELECT count(*) FROM identity.application_accesses WHERE person_id = '{person}'"), await Confirmed("GrantApplicationAccess", app.Id)));
        var edits = await Task.WhenAll(Enumerable.Range(0, 6).Select(i => Task.Run(() => Call(HttpMethod.Put, $"/api/admin/applications/{app.Id}", new { name = "Edicao " + i, expectedVersion = 1 }))));
        Assert.Equal(1, edits.Count(r => r.Status == HttpStatusCode.OK));
        Assert.Equal(5, edits.Count(r => r.Status == HttpStatusCode.Conflict));
        Assert.Equal(1, await Confirmed("UpdateApplication", app.Id));
    }

    // ---------- auditoria ----------

    [LabFact]
    public async Task Auditoria_registra_administrador_identidade_aplicacao_e_correlacao_na_mesma_transacao()
    {
        var person = await NewPerson();
        var app = await NewApp();
        await Put(person, app.Id, "User", 0);
        await Put(person, app.Id, "Admin", 1);
        await Delete(person, app.Id, 2);
        await Call(HttpMethod.Put, $"/api/admin/applications/{app.Id}", new { name = "Editada", expectedVersion = 1 });
        foreach (var (op, withPerson) in new[] { ("CreateApplication", false), ("UpdateApplication", false), ("GrantApplicationAccess", true), ("ChangeApplicationAccess", true), ("RevokeApplicationAccess", true) })
            Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = '{op}' AND confirmed_change AND result = 'Succeeded' AND application_id = '{app.Id}' AND actor_issuer = '{LabEnv.Issuer}' AND actor_subject <> '' AND correlation_id <> '' AND (person_id IS NOT NULL) = {withPerson.ToString().ToLowerInvariant()}{(withPerson ? $" AND person_id = '{person}'" : "")}"));
        // mesmo now() da alteração (mesma transação)
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.applications p ON p.application_id = a.application_id WHERE a.operation = 'CreateApplication' AND a.occurred_at = p.created_at AND p.application_id = '{app.Id}'"));
        // tentativas recusadas (conflito, inexistente, validação) ficam como tentativas
        await Put(person, app.Id, "User", 7);
        await Put(person, Guid.NewGuid(), "User", 0);
        await Call(HttpMethod.Post, "/api/admin/applications", new { key = "gateway", name = "N" });
        Assert.True(await Count("SELECT count(*) FROM identity.admin_audit_events WHERE NOT confirmed_change AND operation IN ('GrantApplicationAccess', 'ChangeApplicationAccess', 'CreateApplication') AND result IN ('VersionConflict', 'NotFound', 'ValidationRejected')") >= 3);
        // nada sensível: sem token, sem e-mail, sem CPF
        var dump = string.Join('\n', await Strings("SELECT row_to_json(a)::text FROM identity.admin_audit_events a WHERE a.application_id IS NOT NULL"));
        Assert.DoesNotContain("@example.test", dump);
        Assert.DoesNotContain("eyJ", dump);
        Assert.DoesNotContain("cpf", dump, StringComparison.OrdinalIgnoreCase);
    }

    [LabFact]
    public async Task Falha_na_auditoria_desfaz_a_alteracao_inteira()
    {
        var person = await NewPerson();
        var app = await NewApp();
        await Put(person, app.Id, "User", 0);
        await Admin("CREATE FUNCTION public.lab_fail_app_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na auditoria'; END $$; "
                    + "CREATE TRIGGER lab_fail_app_audit BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW WHEN (NEW.confirmed_change AND NEW.application_id IS NOT NULL) EXECUTE FUNCTION public.lab_fail_app_audit()");
        try
        {
            var other = await NewPerson();
            var responses = new[]
            {
                await Call(HttpMethod.Post, "/api/admin/applications", new { key = NewKey(), name = "Falha" }),
                await Call(HttpMethod.Put, $"/api/admin/applications/{app.Id}", new { name = "Falha", expectedVersion = 1 }),
                await Put(other, app.Id, "User", 0),
                await Put(person, app.Id, "Admin", 1),
                await Delete(person, app.Id, 1),
            };
            Assert.All(responses, r => { Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status); Assert.DoesNotContain("falha de laboratorio", r.Body); });
            Assert.Equal(("User", 1L), (await Text($"SELECT access_level FROM identity.application_accesses WHERE person_id = '{person}'"), await Count($"SELECT version FROM identity.application_accesses WHERE person_id = '{person}'")));
            Assert.Equal(0, await Count($"SELECT count(*) FROM identity.application_accesses WHERE person_id = '{other}'"));
            Assert.Equal(("Aplicação " + app.Key, 1L), (await Text($"SELECT name FROM identity.applications WHERE application_id = '{app.Id}'"), await Count($"SELECT version FROM identity.applications WHERE application_id = '{app.Id}'")));
            Assert.Equal(0, await Count("SELECT count(*) FROM identity.applications WHERE name = 'Falha'"));
        }
        finally
        {
            await Admin("DROP TRIGGER lab_fail_app_audit ON identity.admin_audit_events; DROP FUNCTION public.lab_fail_app_audit()");
        }

        Assert.Equal(HttpStatusCode.OK, (await Put(person, app.Id, "Admin", 1)).Status); // a versão não foi consumida
    }

    // ---------- segurança ----------

    [LabFact]
    public async Task Todos_os_endpoints_exigem_JWT_valido_audiencia_e_gateway_admin()
    {
        var person = await NewPerson();
        var app = await NewApp();
        var calls = new (HttpMethod M, string Path, object? Body)[]
        {
            (HttpMethod.Get, "/api/admin/applications", null), (HttpMethod.Post, "/api/admin/applications", new { key = "naoentra", name = "N" }), (HttpMethod.Put, $"/api/admin/applications/{app.Id}", new { name = "X", expectedVersion = 1 }),
            (HttpMethod.Get, $"/api/admin/users/{person}/applications", null), (HttpMethod.Put, $"/api/admin/users/{person}/applications/{app.Id}", new { accessLevel = "User", expectedVersion = 0 }),
            (HttpMethod.Delete, $"/api/admin/users/{person}/applications/{app.Id}?expectedVersion=0", null),
        };
        var before = (await Count("SELECT count(*) FROM identity.applications"), await Count("SELECT count(*) FROM identity.application_accesses"), await Count("SELECT count(*) FROM identity.admin_audit_events WHERE application_id IS NOT NULL"));
        foreach (var (m, path, body) in calls)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(f.Client, MakeRequest(m, path, body, null))).Status);
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(f.Client, MakeRequest(m, path, body, "lixo.lixo.lixo"))).Status);
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(f.Client, MakeRequest(m, path, body, Forge.Unsigned()))).Status);
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(f.Client, MakeRequest(m, path, body, f.OtherAppToken))).Status); // audiência de outra API
            Assert.Equal(HttpStatusCode.Forbidden, (await Send(f.Client, MakeRequest(m, path, body, f.OwnerToken))).Status); // home-admin/home-user não bastam
            Assert.Equal(HttpStatusCode.Forbidden, (await Send(f.Client, MakeRequest(m, path, body, Forge.Token(groups: ["roles-app", "home-admin"])))).Status); // grupos de outras aplicações não autorizam
        }

        Assert.Equal(before, (await Count("SELECT count(*) FROM identity.applications"), await Count("SELECT count(*) FROM identity.application_accesses"), await Count("SELECT count(*) FROM identity.admin_audit_events WHERE application_id IS NOT NULL")));
    }

    private static HttpRequestMessage MakeRequest(HttpMethod m, string path, object? body, string? token)
    {
        var r = Http.Req(m, path, token);
        if (body is not null) r.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        return r;
    }

    [LabFact]
    public async Task Limite_de_escrita_vale_para_as_permissoes_antes_do_banco()
    {
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:WritePermitLimit"] = "2";
        await using var factory = f.Lab.Factory(cfg);
        using var client = factory.CreateClient();
        var person = await NewPerson();
        var app = await NewApp();
        Assert.Equal(HttpStatusCode.Created, (await Call(HttpMethod.Put, $"/api/admin/users/{person}/applications/{app.Id}", new { accessLevel = "User", expectedVersion = 0 }, client: client)).Status);
        Assert.Equal(HttpStatusCode.OK, (await Call(HttpMethod.Delete, $"/api/admin/users/{person}/applications/{app.Id}?expectedVersion=1", client: client)).Status);
        var blocked = await Call(HttpMethod.Put, $"/api/admin/users/{person}/applications/{app.Id}", new { accessLevel = "User", expectedVersion = 0 }, client: client);
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.Status);
        Assert.NotNull(blocked.Res.Headers.RetryAfter);
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.application_accesses WHERE person_id = '{person}'")); // a requisição bloqueada não chegou ao banco
    }

    [LabFact]
    public async Task Respostas_e_logs_nao_levam_tokens_nem_dados_pessoais()
    {
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        var person = await NewPerson();
        var app = await NewApp();
        var bodies = new List<string>
        {
            (await Call(HttpMethod.Put, $"/api/admin/users/{person}/applications/{app.Id}", new { accessLevel = "User", expectedVersion = 0 }, client: client)).Body,
            (await Call(HttpMethod.Get, $"/api/admin/users/{person}/applications", client: client)).Body,
            (await Call(HttpMethod.Get, "/api/admin/applications", client: client)).Body,
        };
        var logs = string.Join('\n', factory.Logs.Lines);
        foreach (var secret in new[] { f.AdminToken, f.AdminToken[..30], ApiLab.SeededCpf })
        {
            foreach (var b in bodies) Assert.DoesNotContain(secret, b);
            Assert.DoesNotContain(secret, logs);
        }

        foreach (var b in bodies.Take(2)) Assert.DoesNotContain("@example.test", b); // sem e-mail, nome ou CPF do usuário
        Assert.DoesNotContain(app.Key, logs); // nem a chave da aplicação vai a log
        Assert.Contains("admin-access-set result=Done", logs);
    }

    [LabFact]
    public async Task Privilegios_do_banco_sao_os_minimos_para_catalogo_e_vinculos()
    {
        NpgsqlDataSource For(string role, string pw) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = role, Password = pw }.ConnectionString);
        await using var api = For("agw_api", LabEnv.WritePassword);
        await using var ro = For("agw_api_ro", LabEnv.RolePassword);
        await using var invite = For("agw_invite", LabEnv.InvitePassword);
        static async Task<string?> Err(NpgsqlDataSource ds, string sql)
        {
            await using var cmd = ds.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        Assert.Null(await Err(api, "SELECT application_id, \"key\", name, description, is_enabled, version FROM identity.applications"));
        Assert.Null(await Err(api, "SELECT person_id, application_id, access_level, version FROM identity.application_accesses"));
        Assert.Null(await Err(api, "UPDATE identity.applications SET name = name, description = description, is_enabled = is_enabled, updated_at = updated_at, version = version WHERE false"));
        Assert.Null(await Err(api, "UPDATE identity.application_accesses SET access_level = access_level, updated_at = updated_at, version = version WHERE false"));
        Assert.Null(await Err(api, "DELETE FROM identity.application_accesses WHERE false"));
        foreach (var sql in new[]
                 {
                     "UPDATE identity.applications SET \"key\" = \"key\" WHERE false", "UPDATE identity.applications SET application_id = application_id WHERE false", "UPDATE identity.applications SET created_at = created_at WHERE false",
                     "DELETE FROM identity.applications", "TRUNCATE identity.applications", "TRUNCATE identity.application_accesses",
                     "UPDATE identity.application_accesses SET person_id = person_id WHERE false", "UPDATE identity.application_accesses SET application_id = application_id WHERE false", "UPDATE identity.application_accesses SET created_at = created_at WHERE false",
                     "CREATE TABLE identity.intruso (id int)", "ALTER TABLE identity.applications DISABLE TRIGGER ALL", "DROP TABLE identity.application_accesses",
                 })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, sql));
        // leitura: só SELECT
        Assert.Null(await Err(ro, "SELECT count(*) FROM identity.applications"));
        Assert.Null(await Err(ro, "SELECT count(*) FROM identity.application_accesses"));
        foreach (var sql in new[] { "INSERT INTO identity.applications (application_id, \"key\", name, is_enabled) VALUES (gen_random_uuid(), 'roinsert', 'N', true)", "UPDATE identity.applications SET name = 'x' WHERE false", "DELETE FROM identity.application_accesses WHERE false", "UPDATE identity.application_accesses SET access_level = 'Admin' WHERE false" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(ro, sql));
        // aceitação pública e demais papéis: nenhum acesso
        foreach (var sql in new[] { "SELECT count(*) FROM identity.applications", "SELECT count(*) FROM identity.application_accesses", "INSERT INTO identity.application_accesses (access_id, person_id, application_id, access_level) VALUES (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'Admin')" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(invite, sql));
        await Admin("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_nobody') THEN CREATE ROLE agw_nobody NOLOGIN; END IF; END $$");
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        foreach (var role in new[] { "agw_worker", "agw_monitor", "agw_nobody" })
            foreach (var table in new[] { "applications", "application_accesses" })
            {
                await using var cmd = new NpgsqlCommand($"SET ROLE {role}; SELECT count(*) FROM identity.{table}", c);
                Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync())).SqlState);
                await using var reset = new NpgsqlCommand("RESET ROLE", c);
                await reset.ExecuteNonQueryAsync();
            }

        Assert.Equal(["description", "is_enabled", "name", "updated_at", "version"], await Strings("SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'agw_api' AND table_name = 'applications' AND privilege_type = 'UPDATE' ORDER BY 1"));
        Assert.Equal(["access_level", "updated_at", "version"], await Strings("SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'agw_api' AND table_name = 'application_accesses' AND privilege_type = 'UPDATE' ORDER BY 1"));
        Assert.Empty(await Strings("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee IN ('agw_worker', 'agw_monitor', 'agw_invite', 'PUBLIC') AND table_name IN ('applications', 'application_accesses')"));
    }
}
