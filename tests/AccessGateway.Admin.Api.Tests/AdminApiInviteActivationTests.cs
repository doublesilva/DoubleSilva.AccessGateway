using System.Net;
using System.Text;
using System.Text.Json;
using AccessGateway.Lldap;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>
/// T09.7.4 — POST /api/admin/users/{id}/activate para identidades criadas por convite: só com CreateUser Succeeded e senha PasswordConfigured, verificado na mesma
/// transação da ativação. O endpoint nunca fala com o LDAP (o duplo de diretório conta as chamadas). Banco novo por classe.
/// </summary>
[Collection("api-lab")]
public class AdminApiInviteActivationTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private readonly AdminApiPasswordSetupTests _h = new(f);

    private ApiFactory With(AdminApiPasswordSetupTests.FakeLdap fake)
        => f.Lab.Factory(f.Lab.Config(), s =>
        {
            s.RemoveAll<PasswordDirectory>();
            s.AddSingleton(new PasswordDirectory(fake));
        });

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

    private Task<string> StatusOf(Guid id) => Text($"SELECT status || ':' || version FROM identity.identities WHERE id = '{id}'");

    private Task<long> Ops(Guid id) => Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}' AND kind = 'SetAccessState'");

    private Task<long> Confirmed(Guid id) => Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'ActivateUser' AND person_id = '{id}' AND confirmed_change");

    private async Task<(HttpStatusCode Status, JsonElement Json, string Body)> Activate(HttpClient client, Guid id, long version)
    {
        var r = Http.Req(HttpMethod.Post, $"/api/admin/users/{id}/activate", f.AdminToken);
        r.Content = new StringContent(JsonSerializer.Serialize(new { expectedVersion = version }), Encoding.UTF8, "application/json");
        var (s, b, _) = await Http.SendAsync(client, r);
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b);
    }

    private static string[] Pending(JsonElement j) => j.GetProperty("pendingSteps").EnumerateArray().Select(x => x.GetString()!).ToArray();

    /// <summary>Aceita o convite, simula o worker (CreateUser Succeeded) e define a senha inicial (diretório simulado).</summary>
    private async Task<(Guid Person, string Setup)> Ready(HttpClient client)
    {
        var a = await _h.Accepted(client);
        var r = await AdminApiPasswordSetupTests.Send(client, AdminApiPasswordSetupTests.Post(AdminApiPasswordSetupTests.SetPath, new { token = a.SetupToken, password = AdminApiPasswordSetupTests.GoodPassword }));
        Assert.Equal(HttpStatusCode.OK, r.Status);
        return (a.PersonId, a.SetupToken);
    }

    private async Task AssertRefused(Guid person, HttpStatusCode status, JsonElement json, string body, string[] steps, string expectedStatus = "Pending:1")
    {
        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Equal("urn:accessgateway:problem:activation-not-ready", json.GetProperty("type").GetString());
        Assert.Equal(steps, Pending(json));
        Assert.Equal(expectedStatus, await StatusOf(person)); // não alterou o status nem a versão
        Assert.Equal(0, await Ops(person)); // nenhuma SetAccessState
        Assert.Equal(0, await Confirmed(person)); // nenhuma alteração confirmada na auditoria
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'ActivateUser' AND person_id = '{person}' AND result = 'Conflict' AND error_code = 'ActivationNotReady' AND NOT confirmed_change"));
        foreach (var leak in new[] { "agwp_", "agwi_", "token", "hash", "ldap", "Ldap", "cpf", "Npgsql", "   at " }) Assert.DoesNotContain(leak, body, StringComparison.OrdinalIgnoreCase);
    }

    [LabFact]
    public async Task Sem_CreateUser_Succeeded_ou_sem_senha_configurada_a_ativacao_e_recusada_sem_efeito()
    {
        var fake = new AdminApiPasswordSetupTests.FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();

        var none = await _h.Accepted(client, created: false); // nada pronto
        var r1 = await Activate(client, none.PersonId, 1);
        await AssertRefused(none.PersonId, r1.Status, r1.Json, r1.Body, ["directoryAccount", "initialPassword"]);

        var created = await _h.Accepted(client); // conta criada, senha ainda não definida
        var r2 = await Activate(client, created.PersonId, 1);
        await AssertRefused(created.PersonId, r2.Status, r2.Json, r2.Body, ["initialPassword"]);

        var applying = await _h.Accepted(client); // reservada, ainda sem desfecho: não é PasswordConfigured
        await Admin($"UPDATE identity.password_setups SET state = 'Applying', claimed_at = now() WHERE person_id = '{applying.PersonId}'");
        var r3 = await Activate(client, applying.PersonId, 1);
        await AssertRefused(applying.PersonId, r3.Status, r3.Json, r3.Body, ["initialPassword"]);

        var passwordOnly = await _h.Accepted(client, created: false); // senha configurada, mas a conta ainda não existe no diretório
        await Admin($"UPDATE identity.password_setups SET state = 'PasswordConfigured', configured_at = now() WHERE person_id = '{passwordOnly.PersonId}'");
        var r4 = await Activate(client, passwordOnly.PersonId, 1);
        await AssertRefused(passwordOnly.PersonId, r4.Status, r4.Json, r4.Body, ["directoryAccount"]);
        Assert.Equal(0, fake.Calls);
    }

    [LabFact]
    public async Task Senha_em_reconciliacao_nao_conta_como_concluida()
    {
        var fake = new AdminApiPasswordSetupTests.FakeLdap { OnSet = (_, _) => throw AdminApiPasswordSetupTests.Ldap(LldapErrorKind.OutcomeUnknown, WriteOutcome.Unknown) };
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var a = await _h.Accepted(client);
        var set = await AdminApiPasswordSetupTests.Send(client, AdminApiPasswordSetupTests.Post(AdminApiPasswordSetupTests.SetPath, new { token = a.SetupToken, password = AdminApiPasswordSetupTests.GoodPassword }));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, set.Status);
        Assert.Equal("ReconciliationRequired", await Text($"SELECT state FROM identity.password_setups WHERE person_id = '{a.PersonId}'"));
        var r = await Activate(client, a.PersonId, 1);
        await AssertRefused(a.PersonId, r.Status, r.Json, r.Body, ["initialPasswordReconciliation"]);
        Assert.Equal(1, fake.Calls); // só a tentativa de definir a senha; a ativação não chamou o diretório
    }

    [LabFact]
    public async Task Convite_vinculado_a_outra_pessoa_nao_libera_a_ativacao()
    {
        var fake = new AdminApiPasswordSetupTests.FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (person, _) = await Ready(client);
        // o convite consumido passa a apontar para OUTRA identidade (manutenção privilegiada, só no laboratório)
        await Admin("ALTER TABLE identity.invitations DISABLE TRIGGER USER");
        await Admin($"UPDATE identity.invitations SET consumed_person_id = '{f.Lab.PersonIdNoPhone}' WHERE consumed_person_id = '{person}'");
        await Admin("ALTER TABLE identity.invitations ENABLE TRIGGER USER");
        var r = await Activate(client, person, 1);
        await AssertRefused(person, r.Status, r.Json, r.Body, ["invitation"]);
        await Admin("ALTER TABLE identity.invitations DISABLE TRIGGER USER");
        await Admin($"UPDATE identity.invitations SET consumed_person_id = '{person}' WHERE consumed_person_id = '{f.Lab.PersonIdNoPhone}'"); // restaura o vínculo
        await Admin("ALTER TABLE identity.invitations ENABLE TRIGGER USER");
    }

    [LabFact]
    public async Task Ativacao_com_tudo_pronto_registra_uma_SetAccessState_audita_e_mantem_o_bloqueio_ate_o_worker()
    {
        var fake = new AdminApiPasswordSetupTests.FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (person, setup) = await Ready(client);
        var calls = fake.Calls;
        var r = await Activate(client, person, 1);
        Assert.Equal(HttpStatusCode.OK, r.Status);
        Assert.Equal(("Active", 2L, "Pending"), (r.Json.GetProperty("status").GetString()!, r.Json.GetProperty("identityVersion").GetInt64(), r.Json.GetProperty("directoryProvisioning").GetString()!));
        Assert.Contains("ainda depende do processamento da outbox", r.Json.GetProperty("message").GetString());
        Assert.DoesNotContain("liberado", r.Body, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("Active:2", await StatusOf(person));
        Assert.Equal(1, await Ops(person));
        Assert.Equal("Pending", await Text($"SELECT state FROM identity.provisioning_operations WHERE person_id = '{person}' AND kind = 'SetAccessState'")); // o worker é quem libera; aqui só a intenção
        Assert.Equal(1, await Confirmed(person));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.identities i ON i.id = a.person_id WHERE a.operation = 'ActivateUser' AND a.confirmed_change AND a.person_id = '{person}' AND a.occurred_at = i.updated_at"));
        Assert.Equal(calls, fake.Calls); // o endpoint não chamou o LDAP
        Assert.Equal("PasswordConfigured", await Text($"SELECT state FROM identity.password_setups WHERE person_id = '{person}'"));

        // a resposta e os logs não carregam credenciais
        var logs = string.Join('\n', factory.Logs.Lines);
        foreach (var s in new[] { setup, setup[5..], AdminApiPasswordSetupTests.GoodPassword }) { Assert.DoesNotContain(s, r.Body); Assert.DoesNotContain(s, logs); }
        Assert.Equal(["personId", "fullName", "username", "email", "phone", "status", "identityVersion"], new[] { "personId", "fullName", "username", "email", "phone", "status", "identityVersion" }.Where(k => r.Json.TryGetProperty(k, out _)).ToArray()); // os sete campos públicos seguem presentes

        // repetir com a versão antiga: conflito de versão, nada duplicado
        var again = await Activate(client, person, 1);
        Assert.Equal(HttpStatusCode.Conflict, again.Status);
        Assert.Equal("urn:accessgateway:problem:version-conflict", again.Json.GetProperty("type").GetString());
        Assert.Equal((1L, 1L), (await Ops(person), await Confirmed(person)));
    }

    [LabFact]
    public async Task Versao_desatualizada_e_recusada_mesmo_com_tudo_pronto_e_dez_ativacoes_simultaneas_geram_uma_so_operacao()
    {
        var fake = new AdminApiPasswordSetupTests.FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (stale, _) = await Ready(client);
        var s = await Activate(client, stale, 7);
        Assert.Equal(("urn:accessgateway:problem:version-conflict", HttpStatusCode.Conflict), (s.Json.GetProperty("type").GetString()!, s.Status));
        Assert.Equal(("Pending:1", 0L, 0L), (await StatusOf(stale), await Ops(stale), await Confirmed(stale)));

        var (person, _) = await Ready(client);
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => Task.Run(() => Activate(client, person, 1))));
        Assert.Equal(1, results.Count(x => x.Status == HttpStatusCode.OK));
        Assert.Equal(9, results.Count(x => x.Status == HttpStatusCode.Conflict && x.Json.GetProperty("type").GetString() == "urn:accessgateway:problem:version-conflict"));
        Assert.Equal(("Active:2", 1L, 1L), (await StatusOf(person), await Ops(person), await Confirmed(person)));
    }

    [LabFact]
    public async Task Identidade_nao_originada_de_convite_segue_as_regras_anteriores()
    {
        var fake = new AdminApiPasswordSetupTests.FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var plain = f.Lab.PersonIdNoPhone; // cadastro administrativo semeado: sem convite, sem credencial de senha
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.invitations WHERE consumed_person_id = '{plain}'") + await Count($"SELECT count(*) FROM identity.password_setups WHERE person_id = '{plain}'"));
        var r = await Activate(client, plain, 1);
        Assert.Equal(HttpStatusCode.OK, r.Status);
        Assert.Equal(("Active:2", 1L, 1L), (await StatusOf(plain), await Ops(plain), await Confirmed(plain)));
    }

    [LabFact]
    public async Task Falha_na_auditoria_ou_na_outbox_desfaz_a_ativacao_do_convite_inteira()
    {
        var fake = new AdminApiPasswordSetupTests.FakeLdap();
        await using var factory = With(fake);
        using var client = factory.CreateClient();
        var (person, _) = await Ready(client);
        await Admin("CREATE FUNCTION public.lab_fail_act_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na auditoria'; END $$; "
                    + "CREATE TRIGGER lab_fail_act_audit BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW WHEN (NEW.confirmed_change AND NEW.operation = 'ActivateUser') EXECUTE FUNCTION public.lab_fail_act_audit()");
        try
        {
            var r = await Activate(client, person, 1);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
            Assert.DoesNotContain("falha de laboratorio", r.Body);
            Assert.Equal(("Pending:1", 0L, 0L), (await StatusOf(person), await Ops(person), await Confirmed(person))); // identidade, outbox e auditoria: nada ficou
        }
        finally
        {
            await Admin("DROP TRIGGER lab_fail_act_audit ON identity.admin_audit_events; DROP FUNCTION public.lab_fail_act_audit()");
        }

        await Admin("CREATE FUNCTION public.lab_fail_act_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na outbox'; END $$; "
                    + "CREATE TRIGGER lab_fail_act_outbox BEFORE INSERT ON identity.provisioning_operations FOR EACH ROW WHEN (NEW.kind = 'SetAccessState') EXECUTE FUNCTION public.lab_fail_act_outbox()");
        try
        {
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Activate(client, person, 1)).Status);
            Assert.Equal(("Pending:1", 0L, 0L), (await StatusOf(person), await Ops(person), await Confirmed(person)));
        }
        finally
        {
            await Admin("DROP TRIGGER lab_fail_act_outbox ON identity.provisioning_operations; DROP FUNCTION public.lab_fail_act_outbox()");
        }

        Assert.Equal(HttpStatusCode.OK, (await Activate(client, person, 1)).Status); // a versão não foi consumida
        Assert.Equal(("Active:2", 1L, 1L), (await StatusOf(person), await Ops(person), await Confirmed(person)));
    }

    [LabFact]
    public async Task Privilegios_da_API_para_a_conferencia_sao_so_leitura_de_colunas_sem_segredo()
    {
        NpgsqlDataSource For(string role, string pw) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = role, Password = pw }.ConnectionString);
        await using var api = For("agw_api", LabEnv.WritePassword);
        static async Task<string?> Err(NpgsqlDataSource ds, string sql)
        {
            await using var cmd = ds.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        Assert.Null(await Err(api, "SELECT person_id, state FROM identity.password_setups"));
        Assert.Null(await Err(api, "SELECT consumed_person_id FROM identity.invitations"));
        foreach (var sql in new[] { "SELECT token_hash FROM identity.password_setups", "SELECT last_code FROM identity.password_setups", "SELECT token_hash FROM identity.invitations", "UPDATE identity.password_setups SET state = state WHERE false",
                                     "UPDATE identity.invitations SET consumed_person_id = consumed_person_id WHERE false", "DELETE FROM identity.password_setups" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, sql));
        await Task.CompletedTask;
    }
}
