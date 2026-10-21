using System.Net;
using System.Reflection;
using System.Text.Json;
using AccessGateway.Identity.Application;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Protection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.6.8 — auditoria dos endpoints modificadores. Banco novo por classe.</summary>
[Collection("api-lab")]
public class AdminApiAuditTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private sealed record Ev(string Operation, string Result, bool Confirmed, Guid? PersonId, string Issuer, string Subject, string Correlation, string? ErrorCode, DateTimeOffset At);

    private static string J(object o) => JsonSerializer.Serialize(o);

    private static string SubOf(string jwt)
    {
        var payload = jwt.Split('.')[1].Replace('-', '+').Replace('_', '/');
        payload = payload.PadRight(payload.Length + ((4 - (payload.Length % 4)) % 4), '=');
        return JsonDocument.Parse(Convert.FromBase64String(payload)).RootElement.GetProperty("sub").GetString()!;
    }

    private async Task<List<Ev>> Events(string where = "true")
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand($"SELECT operation, result, confirmed_change, person_id, actor_issuer, actor_subject, correlation_id, error_code, occurred_at FROM identity.admin_audit_events WHERE {where} ORDER BY occurred_at, event_id", c);
        await using var r = await cmd.ExecuteReaderAsync();
        var l = new List<Ev>();
        while (await r.ReadAsync()) l.Add(new Ev(r.GetString(0), r.GetString(1), r.GetBoolean(2), r.IsDBNull(3) ? null : r.GetGuid(3), r.GetString(4), r.GetString(5), r.GetString(6), r.IsDBNull(7) ? null : r.GetString(7), r.GetFieldValue<DateTimeOffset>(8)));
        return l;
    }

    private async Task<long> Count(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    private Task<long> TotalEvents() => Count("SELECT count(*) FROM identity.admin_audit_events");

    private async Task Admin(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await cmd.ExecuteNonQueryAsync();
    }

    private static string Corr(HttpResponseMessage r) => r.Headers.GetValues("X-Correlation-Id").Single();

    private static HttpRequestMessage Mutate(HttpMethod m, string path, object body, string? token)
    {
        var r = new HttpRequestMessage(m, path) { Content = new StringContent(J(body), System.Text.Encoding.UTF8, "application/json") };
        if (m == HttpMethod.Post && path == "/api/admin/users") r.Headers.TryAddWithoutValidation("Idempotency-Key", Guid.NewGuid().ToString());
        if (token is not null) r.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return r;
    }

    private async Task<(HttpStatusCode Status, string Body, HttpResponseMessage Res)> Do(HttpRequestMessage r, HttpClient? client = null) => await Http.SendAsync(client ?? f.Client, r);

    private async Task<(Guid Id, string Username, string Cpf)> NewUser(string? token = null)
    {
        var cpf = AdminApiCreateTests.Cpf();
        var n = Interlocked.Increment(ref AdminApiCreateTests._seq);
        var username = $"audit.u{n}";
        var (status, body, _) = await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: username, email: $"{username}@example.test", cpf: cpf, name: "Nome Para Auditoria Silva"), token ?? f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, status);
        return (JsonDocument.Parse(body).RootElement.GetProperty("personId").GetGuid(), username, cpf);
    }

    private HttpRequestMessage Put(Guid id, object body, string? token = null) => Mutate(HttpMethod.Put, $"/api/admin/users/{id}", body, token ?? f.AdminToken);

    private HttpRequestMessage Status(Guid id, string action, object body, string? token = null) => Mutate(HttpMethod.Post, $"/api/admin/users/{id}/{action}", body, token ?? f.AdminToken);

    // ---------- alterações confirmadas (mesma transação) ----------

    [LabFact]
    public async Task Cadastro_audita_na_mesma_transacao_com_ator_issuer_mais_sub_e_correlacao()
    {
        var cpf = AdminApiCreateTests.Cpf();
        var (status, body, res) = await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: "audit.cadastro", email: "audit.cadastro@example.test", cpf: cpf), f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, status);
        var id = JsonDocument.Parse(body).RootElement.GetProperty("personId").GetGuid();
        var corr = Corr(res);
        var ev = Assert.Single(await Events($"correlation_id = '{corr}'"));
        Assert.Equal(("CreateUser", "Succeeded", true, id), (ev.Operation, ev.Result, ev.Confirmed, ev.PersonId));
        Assert.Equal(LabEnv.Issuer, ev.Issuer);
        Assert.Equal(SubOf(f.AdminToken), ev.Subject);
        Assert.Null(ev.ErrorCode);
        // mesma transação: o carimbo now() do evento é o mesmo da identidade e da operação da outbox
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.identities i ON i.id = a.person_id JOIN identity.provisioning_operations o ON o.person_id = a.person_id WHERE a.correlation_id = '{corr}' AND a.occurred_at = i.created_at AND a.occurred_at = o.created_at"));
    }

    [LabFact]
    public async Task Edicao_ativacao_e_desativacao_geram_um_evento_confirmado_cada_na_transacao_da_outbox()
    {
        var (id, _, _) = await NewUser();
        var (s1, _, r1) = await Do(Put(id, new { fullName = "Nome Editado Auditado", expectedVersion = 1 }));
        var (s2, _, r2) = await Do(Status(id, "activate", new { expectedVersion = 2 }));
        var (s3, _, r3) = await Do(Status(id, "disable", new { expectedVersion = 3 }));
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.OK], [s1, s2, s3]);
        foreach (var (res, op) in new[] { (r1, "UpdateUser"), (r2, "ActivateUser"), (r3, "DisableUser") })
        {
            var ev = Assert.Single(await Events($"correlation_id = '{Corr(res)}'"));
            Assert.Equal((op, "Succeeded", true, id), (ev.Operation, ev.Result, ev.Confirmed, ev.PersonId));
            Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.provisioning_operations o ON o.person_id = a.person_id AND o.created_at = a.occurred_at WHERE a.correlation_id = '{Corr(res)}'")); // a operação da outbox nasceu na mesma transação
        }

        Assert.Equal(4, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE person_id = '{id}'")); // criação + 3 alterações, e nada mais
    }

    // ---------- tentativas (registro independente) ----------

    [LabFact]
    public async Task Sem_alteracao_registra_NoChanges_como_tentativa_e_nao_como_alteracao_confirmada()
    {
        var (id, _, cpf) = await NewUser();
        var current = JsonDocument.Parse((await Do(new HttpRequestMessage(HttpMethod.Get, $"/api/admin/users/{id}") { Headers = { Authorization = new("Bearer", f.AdminToken) } })).Body).RootElement;
        var (s1, _, r1) = await Do(Put(id, new { fullName = current.GetProperty("fullName").GetString(), cpf, expectedVersion = 1 })); // idêntica ao gravado
        Assert.Equal(HttpStatusCode.OK, s1);
        var (s2, _, r2) = await Do(Put(id, new { expectedVersion = 1 })); // nenhum campo
        Assert.Equal(HttpStatusCode.BadRequest, s2);
        Assert.Equal(HttpStatusCode.OK, (await Do(Status(id, "activate", new { expectedVersion = 1 }))).Status);
        var (s4, _, r4) = await Do(Status(id, "activate", new { expectedVersion = 2 })); // já Active, versão atual
        Assert.Equal(HttpStatusCode.OK, s4);
        foreach (var (res, op, code) in new[] { (r1, "UpdateUser", "NoChange"), (r2, "UpdateUser", "NoFields"), (r4, "ActivateUser", "NoChange") })
        {
            var ev = Assert.Single(await Events($"correlation_id = '{Corr(res)}'"));
            Assert.Equal((op, "NoChanges", false, id, code), (ev.Operation, ev.Result, ev.Confirmed, ev.PersonId, ev.ErrorCode));
        }

        Assert.Equal(2, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE person_id = '{id}' AND confirmed_change")); // só criação e ativação efetiva
    }

    [LabFact]
    public async Task Validacao_recusada_na_borda_ou_no_dominio_registra_ValidationRejected_sem_valores()
    {
        var (id, _, _) = await NewUser();
        const string secretMail = "isto-nao-e-email-secreto";
        var (_, _, rDomain) = await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(email: secretMail), f.AdminToken));
        var (_, _, rForbidden) = await Do(Put(id, new { username = "outro.nome", expectedVersion = 1 }));
        var (_, _, rVersion) = await Do(Put(id, new { fullName = "Nome Valido Silva" }));
        var (_, _, rBadId) = await Do(Mutate(HttpMethod.Put, "/api/admin/users/nao-e-guid", new { expectedVersion = 1 }, f.AdminToken));
        var (_, _, rStatusBody) = await Do(Status(id, "disable", new { expectedVersion = 1, status = "Active" }));
        var badJson = new HttpRequestMessage(HttpMethod.Post, "/api/admin/users") { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent("{ilegivel", System.Text.Encoding.UTF8, "application/json") };
        badJson.Headers.TryAddWithoutValidation("Idempotency-Key", Guid.NewGuid().ToString());
        var (_, _, rJson) = await Do(badJson);
        foreach (var (res, op, person, code) in new (HttpResponseMessage, string, Guid?, string)[]
                 {
                     (rDomain, "CreateUser", null, "Validation"), (rForbidden, "UpdateUser", id, "ForbiddenField"), (rVersion, "UpdateUser", id, "InvalidVersion"),
                     (rBadId, "UpdateUser", null, "InvalidId"), (rStatusBody, "DisableUser", id, "ForbiddenField"), (rJson, "CreateUser", null, "InvalidRequest"),
                 })
        {
            var ev = Assert.Single(await Events($"correlation_id = '{Corr(res)}'"));
            Assert.Equal((op, "ValidationRejected", false, person, code), (ev.Operation, ev.Result, ev.Confirmed, ev.PersonId, ev.ErrorCode));
        }

        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE position('{secretMail}' in concat_ws(' ', error_code, correlation_id, actor_subject)) > 0"));
        Assert.Equal(1, await Count($"SELECT version FROM identity.identities WHERE id = '{id}'"));
    }

    [LabFact]
    public async Task Conflito_de_unicidade_versao_e_inexistente_tem_resultados_distintos()
    {
        var a = await NewUser();
        var b = await NewUser();
        var (sDup, _, rDup) = await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: a.Username), f.AdminToken));
        var (sMail, _, rMail) = await Do(Put(b.Id, new { cpf = a.Cpf, expectedVersion = 1 }));
        var (sStale, _, rStale) = await Do(Put(b.Id, new { fullName = "Qualquer Nome Silva", expectedVersion = 9 }));
        var (sAct, _, rAct) = await Do(Status(b.Id, "activate", new { expectedVersion = 9 }));
        var (sNf, _, rNf) = await Do(Put(Guid.NewGuid(), new { fullName = "Qualquer Nome Silva", expectedVersion = 1 }));
        var (sNf2, _, rNf2) = await Do(Status(Guid.NewGuid(), "disable", new { expectedVersion = 1 }));
        Assert.Equal([HttpStatusCode.Conflict, HttpStatusCode.Conflict, HttpStatusCode.Conflict, HttpStatusCode.Conflict, HttpStatusCode.NotFound, HttpStatusCode.NotFound], [sDup, sMail, sStale, sAct, sNf, sNf2]);
        foreach (var (res, op, result, code, person) in new (HttpResponseMessage, string, string, string, Guid?)[]
                 {
                     (rDup, "CreateUser", "Conflict", "Conflict", null), (rMail, "UpdateUser", "Conflict", "Conflict", b.Id), (rStale, "UpdateUser", "VersionConflict", "VersionConflict", b.Id),
                     (rAct, "ActivateUser", "VersionConflict", "VersionConflict", b.Id), (rNf, "UpdateUser", "NotFound", "NotFound", null), (rNf2, "DisableUser", "NotFound", "NotFound", null),
                 })
        {
            var ev = Assert.Single(await Events($"correlation_id = '{Corr(res)}'"));
            Assert.Equal((op, result, false, code), (ev.Operation, ev.Result, ev.Confirmed, ev.ErrorCode));
            if (person is not null) Assert.Equal(person, ev.PersonId);
        }
    }

    // ---------- falhas, rollback conjunto e resultado desconhecido ----------

    [LabFact]
    public async Task Falha_da_auditoria_confirmada_desfaz_identidade_reserva_outbox_e_auditoria_e_nao_devolve_sucesso()
    {
        // laboratório: recusa SOMENTE o evento de alteração confirmada; as tentativas continuam sendo gravadas
        await Admin("CREATE FUNCTION public.lab_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na auditoria'; END $$; "
                    + "CREATE TRIGGER lab_fail_audit BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW WHEN (NEW.confirmed_change) EXECUTE FUNCTION public.lab_fail_audit()");
        Guid existing;
        try
        {
            var before = (await Count("SELECT count(*) FROM identity.identities"), await Count("SELECT count(*) FROM identity.username_reservations"), await Count("SELECT count(*) FROM identity.provisioning_operations"), await TotalEvents());
            var (status, body, res) = await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: "audit.rollback"), f.AdminToken));
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            Assert.DoesNotContain("falha de laboratorio", body);
            Assert.DoesNotContain("outcome-unknown", body); // comprovado: nada gravado
            var after = (await Count("SELECT count(*) FROM identity.identities"), await Count("SELECT count(*) FROM identity.username_reservations"), await Count("SELECT count(*) FROM identity.provisioning_operations"));
            Assert.Equal((before.Item1, before.Item2, before.Item3), after); // identidade, reserva e outbox desfeitas
            var ev = Assert.Single(await Events($"correlation_id = '{Corr(res)}'")); // só a TENTATIVA falhada
            Assert.Equal(("CreateUser", "Failed", false, "StorageFailure"), (ev.Operation, ev.Result, ev.Confirmed, ev.ErrorCode));
            Assert.Equal(0, await Count("SELECT count(*) FROM identity.admin_audit_events WHERE result = 'Succeeded' AND person_id IS NULL"));

            // o mesmo vale para uma edição de identidade existente: nada muda
            await Admin("DROP TRIGGER lab_fail_audit ON identity.admin_audit_events");
            existing = (await NewUser()).Id;
            await Admin("CREATE TRIGGER lab_fail_audit BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW WHEN (NEW.confirmed_change) EXECUTE FUNCTION public.lab_fail_audit()");
            var snapshot = await Count($"SELECT version FROM identity.identities WHERE id = '{existing}'");
            var opsBefore = await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{existing}'");
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Do(Put(existing, new { fullName = "Nao Deve Persistir Silva", expectedVersion = 1 }))).Status);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Do(Status(existing, "activate", new { expectedVersion = 1 }))).Status);
            Assert.Equal((snapshot, opsBefore), (await Count($"SELECT version FROM identity.identities WHERE id = '{existing}'"), await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{existing}'")));
            Assert.Equal("Nome Para Auditoria Silva", await Text($"SELECT full_name FROM identity.identities WHERE id = '{existing}'"));
        }
        finally
        {
            await Admin("DROP TRIGGER IF EXISTS lab_fail_audit ON identity.admin_audit_events; DROP FUNCTION IF EXISTS public.lab_fail_audit()");
        }

        Assert.Equal(HttpStatusCode.Created, (await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: "audit.rollback"), f.AdminToken))).Status); // o username não foi queimado
        Assert.Equal(HttpStatusCode.OK, (await Do(Put(existing, new { fullName = "Agora Persiste Silva", expectedVersion = 1 }))).Status);
    }

    private async Task<string> Text(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToString(await cmd.ExecuteScalarAsync()) ?? "";
    }

    [LabFact]
    public async Task Falha_ao_gravar_uma_tentativa_nao_muda_a_resposta_nem_confirma_ou_nega_a_operacao()
    {
        var (id, _, _) = await NewUser();
        await Admin("CREATE FUNCTION public.lab_fail_attempt() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na tentativa'; END $$; "
                    + "CREATE TRIGGER lab_fail_attempt BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW WHEN (NOT NEW.confirmed_change) EXECUTE FUNCTION public.lab_fail_attempt()");
        try
        {
            await using var factory = f.Lab.Factory();
            using var client = factory.CreateClient();
            var before = await TotalEvents();
            Assert.Equal(HttpStatusCode.BadRequest, (await Do(Put(id, new { username = "x", expectedVersion = 1 }), client)).Status); // recusa continua 400
            Assert.Equal(HttpStatusCode.Conflict, (await Do(Put(id, new { fullName = "Nome Silva Qualquer", expectedVersion = 7 }), client)).Status); // 409 continua 409
            Assert.Equal(HttpStatusCode.OK, (await Do(Status(id, "disable", new { expectedVersion = 1 }), client)).Status); // alteração confirmada: auditada na transação, não é tentativa
            Assert.Equal(HttpStatusCode.OK, (await Do(Status(id, "disable", new { expectedVersion = 2 }), client)).Status); // NoChanges: 200 mesmo sem registrar
            Assert.Equal(before + 1, await TotalEvents()); // só o evento confirmado da desativação
            string text;
            lock (factory.Logs.Lines) text = string.Join('\n', factory.Logs.Lines);
            Assert.Contains("audit-write-failed", text);
            Assert.DoesNotContain("falha de laboratorio", text);
            Assert.DoesNotContain(id.ToString(), text);
            Assert.DoesNotContain(SubOf(f.AdminToken), text);
        }
        finally
        {
            await Admin("DROP TRIGGER IF EXISTS lab_fail_attempt ON identity.admin_audit_events; DROP FUNCTION IF EXISTS public.lab_fail_attempt()");
        }
    }

    [LabFact]
    public async Task Falha_criptografica_e_falha_de_infraestrutura_sao_Failed_sem_evento_confirmado()
    {
        var (id, _, _) = await NewUser();
        await using var crypto = f.Lab.Factory(services: s =>
        {
            s.RemoveAll<ICpfProtector>();
            s.AddSingleton<ICpfProtector, ThrowingProtector>();
        });
        using var client = crypto.CreateClient();
        var (status, _, res) = await Do(Put(id, new { cpf = AdminApiCreateTests.Cpf(), expectedVersion = 1 }), client);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        var ev = Assert.Single(await Events($"correlation_id = '{Corr(res)}'"));
        Assert.Equal(("UpdateUser", "Failed", false, "CryptoFailure"), (ev.Operation, ev.Result, ev.Confirmed, ev.ErrorCode));
        Assert.Equal(1, await Count($"SELECT version FROM identity.identities WHERE id = '{id}'"));
    }

    [LabFact]
    public async Task Resultado_de_commit_desconhecido_vira_OutcomeUnknown_sem_repeticao_e_sem_afirmar_commit()
    {
        var stub = new UnknownService();
        await using var factory = f.Lab.Factory(services: s =>
        {
            s.RemoveAll<IIdentityService>();
            s.AddSingleton<IIdentityService>(stub);
        });
        using var client = factory.CreateClient();
        var target = Guid.NewGuid();
        var results = new List<(string Op, HttpResponseMessage Res)>();
        foreach (var (req, op) in new[] { (AdminApiCreateTests.Post(AdminApiCreateTests.Body(), f.AdminToken), "CreateUser"), (Put(target, new { fullName = "Talvez Gravado Silva", expectedVersion = 2 }), "UpdateUser"),
                                          (Status(target, "activate", new { expectedVersion = 2 }), "ActivateUser"), (Status(target, "disable", new { expectedVersion = 2 }), "DisableUser") })
        {
            var (status, body, res) = await Do(req, client);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
            Assert.Contains("outcome-unknown", body);
            results.Add((op, res));
        }

        Assert.Equal(4, stub.Calls); // uma chamada por requisição, nenhuma repetição
        foreach (var (op, res) in results)
        {
            var ev = Assert.Single(await Events($"correlation_id = '{Corr(res)}'"));
            Assert.Equal((op, "OutcomeUnknown", false, "StorageUnknown"), (ev.Operation, ev.Result, ev.Confirmed, ev.ErrorCode)); // nunca "Succeeded" nem "Failed"
        }
    }

    [LabFact]
    public async Task Criacoes_e_edicoes_concorrentes_geram_um_evento_confirmado_e_os_demais_como_tentativas_com_correlacoes_distintas()
    {
        var (id, _, _) = await NewUser();
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => Do(Put(id, new { fullName = $"Concorrente Numero {(char)('A' + i)} Silva", expectedVersion = 1 }))));
        Assert.Equal(1, results.Count(r => r.Status == HttpStatusCode.OK));
        var corrs = results.Select(r => Corr(r.Res)).ToArray();
        Assert.Equal(10, corrs.Distinct().Count());
        var all = await Events($"person_id = '{id}' AND operation = 'UpdateUser'");
        Assert.Equal(10, all.Count);
        Assert.Equal(1, all.Count(e => e.Result == "Succeeded" && e.Confirmed));
        Assert.Equal(9, all.Count(e => e.Result == "VersionConflict" && !e.Confirmed));
        Assert.Equal(corrs.Order(), all.Select(e => e.Correlation).Order());
        var winner = results.Single(r => r.Status == HttpStatusCode.OK);
        Assert.Equal("Succeeded", (await Events($"correlation_id = '{Corr(winner.Res)}'")).Single().Result);

        var creates = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: "audit.corrida"), f.AdminToken))));
        var cev = await Events("operation = 'CreateUser' AND result IN ('Succeeded', 'Conflict') AND correlation_id IN (" + string.Join(",", creates.Select(c => $"'{Corr(c.Res)}'")) + ")");
        Assert.Equal((1, 7), (cev.Count(e => e.Result == "Succeeded"), cev.Count(e => e.Result == "Conflict")));
    }

    // ---------- ator ----------

    [LabFact]
    public async Task O_ator_e_issuer_mais_sub_do_token_validado_e_nao_username_nem_email()
    {
        var token = Forge.Token(d => d.Claims["sub"] = "ator-forjado-123");
        var (status, _, res) = await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(), token));
        Assert.Equal(HttpStatusCode.Created, status);
        var ev = Assert.Single(await Events($"correlation_id = '{Corr(res)}'"));
        Assert.Equal((LabEnv.Issuer, "ator-forjado-123"), (ev.Issuer, ev.Subject));
        // o mesmo administrador (mesmo sub) em duas sessões aparece como o mesmo ator
        var (_, _, r2) = await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(), f.AdminToken));
        var (_, _, r3) = await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(), await Authelia.AccessTokenAsync("gateway-admin", LabEnv.Secret("LAB_GATEWAY_ADMIN_PW"), LabEnv.PortalClient)));
        Assert.Equal((await Events($"correlation_id = '{Corr(r2)}'")).Single().Subject, (await Events($"correlation_id = '{Corr(r3)}'")).Single().Subject);
        Assert.NotEqual("gateway-admin", ev.Subject);
        Assert.DoesNotContain(await Events("actor_subject = 'gateway-admin' OR actor_subject LIKE '%@%'"), _ => true); // nunca username ou e-mail
    }

    [LabFact]
    public async Task Ator_nao_identificavel_falha_fechado_sem_executar_nem_auditar()
    {
        var before = (await Count("SELECT count(*) FROM identity.identities"), await TotalEvents());
        foreach (var token in new[]
                 {
                     Forge.Token(d => d.Claims.Remove("sub")),
                     Forge.Token(d => d.Claims["sub"] = "tem espaco"),
                     Forge.Token(d => d.Claims["sub"] = "acentuação-não-ASCII"),
                     Forge.Token(d => d.Claims["sub"] = new string('x', 300)),
                 })
        {
            var (status, body, _) = await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(), token));
            Assert.Equal(HttpStatusCode.Forbidden, status);
            Assert.Contains("actor-unidentified", body);
        }

        Assert.Equal(before, (await Count("SELECT count(*) FROM identity.identities"), await TotalEvents()));
    }

    [LabFact]
    public async Task Recusas_de_autenticacao_e_autorizacao_nao_geram_evento_e_GET_nao_e_auditado()
    {
        var (id, _, _) = await NewUser();
        var before = await TotalEvents();
        var body = new { fullName = "Nao Autorizado Silva", expectedVersion = 1 };
        Assert.Equal(HttpStatusCode.Unauthorized, (await Do(Mutate(HttpMethod.Put, $"/api/admin/users/{id}", body, null))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Do(Put(id, body, "lixo"))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Do(Put(id, body, f.OtherAppToken))).Status); // audiência de outra aplicação
        Assert.Equal(HttpStatusCode.Unauthorized, (await Do(Put(id, body, Forge.Token(d => d.Audience = LabEnv.OtherAudience)))).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await Do(Put(id, body, f.OwnerToken))).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await Do(Status(id, "activate", new { expectedVersion = 1 }, f.OwnerToken))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Do(AdminApiCreateTests.Post(AdminApiCreateTests.Body(), null))).Status);
        Assert.Equal(before, await TotalEvents());

        foreach (var path in new[] { $"/api/admin/users/{id}", "/api/admin/users", $"/api/admin/users/{id}/provisioning", "/api/admin/users/by-username/audit.nao" })
            await Do(new HttpRequestMessage(HttpMethod.Get, path) { Headers = { Authorization = new("Bearer", f.AdminToken) } });
        Assert.Equal(before, await TotalEvents()); // consultas não são auditadas nesta tarefa
    }

    // ---------- proteção dos registros ----------

    [LabFact]
    public async Task Eventos_nao_guardam_cpf_dados_pessoais_corpo_token_ou_segredos()
    {
        var (id, username, cpf) = await NewUser();
        await Do(Put(id, new { fullName = "Outro Nome Para Silva", email = "outro.mail.auditoria@example.test", phone = "(51) 94444-0001", cpf = AdminApiCreateTests.Cpf(), expectedVersion = 1 }));
        await Do(Put(id, new { fullName = "Conflito Silva Teste", expectedVersion = 1 }));
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT string_agg(concat_ws('|', event_id, occurred_at, actor_issuer, actor_subject, person_id, operation, result, correlation_id, error_code, confirmed_change), E'\\n') FROM identity.admin_audit_events", c);
        var dump = (string)(await cmd.ExecuteScalarAsync())!;
        foreach (var secret in new[] { cpf, "Nome Para Auditoria", "Outro Nome", username, "outro.mail", "@example.test", "94444", f.AdminToken, f.OwnerToken, LabEnv.RolePassword, LabEnv.WritePassword, "Host=", "Password", "eyJ" })
            Assert.DoesNotContain(secret, dump);
        Assert.Equal(["event_id", "occurred_at", "actor_issuer", "actor_subject", "person_id", "operation", "result", "correlation_id", "error_code", "confirmed_change", "invitation_id", "application_id"],
            await Strings("SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='admin_audit_events' ORDER BY ordinal_position"));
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
    public async Task Permissoes_agw_api_so_insere_e_agw_api_ro_nao_alcanca_a_tabela()
    {
        var (id, _, _) = await NewUser();
        NpgsqlDataSource For(string role, string pw) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = role, Password = pw }.ConnectionString);
        await using var api = For("agw_api", LabEnv.WritePassword);
        await using var ro = For("agw_api_ro", LabEnv.RolePassword);
        static async Task<string?> Err(NpgsqlDataSource ds, string sql)
        {
            await using var cmd = ds.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        var insert = "INSERT INTO identity.admin_audit_events (event_id, actor_issuer, actor_subject, person_id, operation, result, correlation_id, confirmed_change) VALUES (gen_random_uuid(), 'https://i', 's', NULL, 'CreateUser', 'Failed', 'c', false)";
        Assert.Null(await Err(api, insert)); // a credencial operacional da API consegue registrar
        foreach (var sql in new[] { "SELECT * FROM identity.admin_audit_events", "SELECT count(*) FROM identity.admin_audit_events", "UPDATE identity.admin_audit_events SET result = 'Succeeded'", "DELETE FROM identity.admin_audit_events",
                                    "TRUNCATE identity.admin_audit_events", "ALTER TABLE identity.admin_audit_events DISABLE TRIGGER ALL", "DROP TABLE identity.admin_audit_events", "ALTER TABLE identity.admin_audit_events ADD COLUMN x int" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, sql));
        foreach (var sql in new[] { "SELECT * FROM identity.admin_audit_events", "SELECT count(*) FROM identity.admin_audit_events", insert, "UPDATE identity.admin_audit_events SET result = 'Succeeded'", "DELETE FROM identity.admin_audit_events", "TRUNCATE identity.admin_audit_events" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(ro, sql));
        Assert.Equal(["INSERT"], await Strings("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'agw_api' AND table_name = 'admin_audit_events' ORDER BY 1"));
        Assert.Empty(await Strings("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee IN ('agw_api_ro', 'agw_worker', 'agw_monitor', 'PUBLIC') AND table_name = 'admin_audit_events'"));
        _ = id;
    }

    // ---------- util ----------

    private sealed class ThrowingProtector : ICpfProtector
    {
        public string ActiveKeyId => "k1";

        public ProtectedCpfValue Protect(AccessGateway.Identity.Cpf cpf, Guid personId) => throw new CpfProtectionException(CpfProtectionErrorCode.KeyMissing);

        public byte[] ComputeUniquenessId(AccessGateway.Identity.Cpf cpf) => throw new CpfProtectionException(CpfProtectionErrorCode.KeyMissing);
    }

    private sealed class UnknownService : IIdentityService
    {
        public int Calls;

        private Task<IdentityResult<IdentityView>> Unknown()
        {
            Interlocked.Increment(ref Calls);
            var failed = typeof(IdentityResult<IdentityView>).GetMethod("Failed", BindingFlags.NonPublic | BindingFlags.Static)!;
            return Task.FromResult((IdentityResult<IdentityView>)failed.Invoke(null, [ApplicationError.StorageFailure, StorageOutcome.Unknown])!);
        }

        public Task<IdentityResult<IdentityView>> CreateAsync(CreateIdentityCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null) => Unknown();

        public Task<IdentityResult<IdentityView>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => Unknown();

        public Task<IdentityResult<IdentityView>> ActivateAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => Unknown();

        public Task<IdentityResult<IdentityView>> DisableAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null) => Unknown();

        public Task<IdentityResult<IdentityView>> GetAsync(Guid personId, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IdentityResult<IdentityView>> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
