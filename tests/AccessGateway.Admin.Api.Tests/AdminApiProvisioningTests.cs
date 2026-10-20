using System.Net;
using System.Text.Json;
using AccessGateway.Identity.Persistence;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.6.7 — GET /api/admin/users/{id}/provisioning (estado derivado da outbox). Banco novo por classe; as operações são conduzidas pelo mesmo armazenamento do worker (sem worker, sem LDAP).</summary>
[Collection("api-lab")]
public class AdminApiProvisioningTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private NpgsqlDataSource Owner => _owner ??= NpgsqlDataSource.Create(f.Lab.AdminConnection);

    private NpgsqlDataSource? _owner;

    private ProvisioningStore Queue => new(Owner);

    private async Task<(Guid Id, string Username)> NewUser(bool drain = true)
    {
        if (drain) await Drain(); // deixa a fila só com o que este teste criar
        var n = Interlocked.Increment(ref AdminApiCreateTests._seq);
        var username = $"prov.u{n}";
        var (status, body, _) = await Http.SendAsync(f.Client, AdminApiCreateTests.Post(AdminApiCreateTests.Body(username: username, email: $"{username}@example.test", name: "Nome Para Prov Silva"), f.AdminToken));
        Assert.Equal(HttpStatusCode.Created, status);
        return (JsonDocument.Parse(body).RootElement.GetProperty("personId").GetGuid(), username);
    }

    private async Task Drain()
    {
        while (await Queue.AcquireNextAsync(TimeSpan.FromMinutes(5)) is { } lease) Assert.True((await Queue.CompleteAsync(lease)).Succeeded);
    }

    private async Task<ProvisioningLease> Lease(Guid expectedPerson)
    {
        var lease = await Queue.AcquireNextAsync(TimeSpan.FromMinutes(5));
        Assert.NotNull(lease);
        Assert.Equal(expectedPerson, lease!.Operation.PersonId);
        return lease;
    }

    private async Task Send(Guid id, string verbPath, object body)
    {
        var r = new HttpRequestMessage(verbPath == "PUT" ? HttpMethod.Put : HttpMethod.Post, verbPath == "PUT" ? $"/api/admin/users/{id}" : $"/api/admin/users/{id}/{verbPath}")
        {
            Headers = { Authorization = new("Bearer", f.AdminToken) },
            Content = new StringContent(JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, "application/json"),
        };
        Assert.Equal(HttpStatusCode.OK, (await Http.SendAsync(f.Client, r)).Status);
    }

    private async Task<(HttpStatusCode Status, JsonElement Json, string Body)> Prov(Guid id, string? token = null)
    {
        var (s, b, _) = await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{id}/provisioning", token ?? f.AdminToken));
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b);
    }

    private static string Overall(JsonElement j) => j.GetProperty("overallStatus").GetString()!;

    private static void AssertSanitized(string body)
    {
        foreach (var forbidden in new[] { "Exception", "   at ", "Npgsql", "SELECT ", "identity.", "StackTrace", "password", "Host=", "lease", "token" })
            Assert.DoesNotContain(forbidden, body, StringComparison.OrdinalIgnoreCase);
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

    // ---------- contrato e estados ----------

    [LabFact]
    public async Task Identidade_sem_operacoes_e_NotProvisioned_com_campos_do_contrato()
    {
        var (id, _) = await NewUser();
        // laboratório: remove a CreateUser (o gatilho de imutabilidade é desligado só aqui, como dono do banco)
        await Admin($"ALTER TABLE identity.provisioning_operations DISABLE TRIGGER USER; DELETE FROM identity.provisioning_operations WHERE person_id = '{id}'; ALTER TABLE identity.provisioning_operations ENABLE TRIGGER USER");
        var (status, j, body) = await Prov(id);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("NotProvisioned", Overall(j));
        Assert.Equal(id, j.GetProperty("personId").GetGuid());
        Assert.Equal(1, j.GetProperty("identityVersion").GetInt64());
        Assert.Equal(JsonValueKind.Null, j.GetProperty("lastOperationType").ValueKind);
        Assert.Equal(JsonValueKind.Null, j.GetProperty("lastOperationStatus").ValueKind);
        Assert.Equal(JsonValueKind.Null, j.GetProperty("lastOperationAt").ValueKind);
        Assert.Equal((0, 0, 0, 0), (j.GetProperty("pendingCount").GetInt32(), j.GetProperty("processingCount").GetInt32(), j.GetProperty("failedCount").GetInt32(), j.GetProperty("reconciliationRequiredCount").GetInt32()));
        Assert.Equal(["failedCount", "identityVersion", "lastOperationAt", "lastOperationStatus", "lastOperationType", "lastSucceededIdentityVersion", "message", "overallStatus", "pendingCount", "personId", "processingCount", "reconciliationRequiredCount", "source"],
            j.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal("outbox", j.GetProperty("source").GetString());
        Assert.Contains("Não consulta o LLDAP", j.GetProperty("message").GetString());
        AssertSanitized(body);
    }

    [LabFact]
    public async Task CreateUser_Pending_Processing_e_Succeeded()
    {
        var (id, _) = await NewUser();
        var (_, pending, _) = await Prov(id);
        Assert.Equal("Pending", Overall(pending));
        Assert.Equal(("CreateUser", "Pending", 1, 1), (pending.GetProperty("lastOperationType").GetString(), pending.GetProperty("lastOperationStatus").GetString(), pending.GetProperty("pendingCount").GetInt32(), (int)pending.GetProperty("identityVersion").GetInt64()));
        Assert.Equal(JsonValueKind.String, pending.GetProperty("lastOperationAt").ValueKind);
        Assert.True(DateTimeOffset.TryParse(pending.GetProperty("lastOperationAt").GetString(), out _));

        var lease = await Lease(id);
        var (_, processing, _) = await Prov(id);
        Assert.Equal(("Processing", 1, 0), (Overall(processing), processing.GetProperty("processingCount").GetInt32(), processing.GetProperty("pendingCount").GetInt32()));

        Assert.True((await Queue.CompleteAsync(lease)).Succeeded);
        var (_, done, _) = await Prov(id);
        Assert.Equal("Synchronized", Overall(done));
        Assert.Equal(("CreateUser", "Succeeded", 1L), (done.GetProperty("lastOperationType").GetString(), done.GetProperty("lastOperationStatus").GetString(), done.GetProperty("lastSucceededIdentityVersion").GetInt64()));
        Assert.Equal(0, done.GetProperty("pendingCount").GetInt32());
    }

    [LabFact]
    public async Task UpdateUser_e_SetAccessState_pendentes_apos_a_criacao_concluida_nao_contam_como_sincronizados()
    {
        var (id, _) = await NewUser();
        Assert.True((await Queue.CompleteAsync(await Lease(id))).Succeeded);
        Assert.Equal("Synchronized", Overall((await Prov(id)).Json));

        await Send(id, "PUT", new { fullName = "Nome Editado Silva", expectedVersion = 1 });
        var (_, upd, _) = await Prov(id);
        Assert.Equal("Pending", Overall(upd)); // a Succeeded da v1 não prova a v2
        Assert.Equal(("UpdateUser", 2L, 1L), (upd.GetProperty("lastOperationType").GetString(), upd.GetProperty("identityVersion").GetInt64(), upd.GetProperty("lastSucceededIdentityVersion").GetInt64()));

        Assert.True((await Queue.CompleteAsync(await Lease(id))).Succeeded);
        await Send(id, "activate", new { expectedVersion = 2 });
        var (_, acc, _) = await Prov(id);
        Assert.Equal(("Pending", "SetAccessState", 3L, 2L), (Overall(acc), acc.GetProperty("lastOperationType").GetString(), acc.GetProperty("identityVersion").GetInt64(), acc.GetProperty("lastSucceededIdentityVersion").GetInt64()));
        Assert.Equal("Active", JsonDocument.Parse((await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{id}", f.AdminToken))).Body).RootElement.GetProperty("status").GetString()); // o status do domínio muda; o de provisionamento segue Pending
    }

    [LabFact]
    public async Task Falha_bloqueia_as_operacoes_posteriores_e_o_estado_geral_e_Failed()
    {
        var (id, _) = await NewUser();
        Assert.True((await Queue.FailAsync(await Lease(id), "Ldap.Timeout", TimeSpan.FromMinutes(10))).Succeeded);
        await Send(id, "PUT", new { fullName = "Editado Apos Falha Silva", expectedVersion = 1 }); // UpdateUser entra Pending, atrás da Failed
        var (_, j, body) = await Prov(id);
        Assert.Equal("Failed", Overall(j));
        Assert.Equal((1, 1, "UpdateUser", "Pending"), (j.GetProperty("failedCount").GetInt32(), j.GetProperty("pendingCount").GetInt32(), j.GetProperty("lastOperationType").GetString(), j.GetProperty("lastOperationStatus").GetString()));
        Assert.Null(await Queue.AcquireNextAsync(TimeSpan.FromMinutes(1))); // de fato bloqueada pela Failed
        Assert.DoesNotContain("Timeout", body); // o código de erro interno não é exposto
    }

    [LabFact]
    public async Task ReconciliationRequired_e_reportado_com_precedencia_sobre_as_demais()
    {
        var (id, _) = await NewUser();
        Assert.True((await Queue.MarkUnknownAsync(await Lease(id), "Ldap.Unknown")).Succeeded);
        await Send(id, "activate", new { expectedVersion = 1 });
        var (_, j, body) = await Prov(id);
        Assert.Equal("ReconciliationRequired", Overall(j));
        Assert.Equal((1, 1), (j.GetProperty("reconciliationRequiredCount").GetInt32(), j.GetProperty("pendingCount").GetInt32()));
        Assert.DoesNotContain("Unknown", body);
    }

    [LabFact]
    public async Task Operacao_Succeeded_de_versao_antiga_nao_prova_sincronizacao_da_versao_atual()
    {
        var (id, _) = await NewUser();
        Assert.True((await Queue.CompleteAsync(await Lease(id))).Succeeded);
        await Admin($"UPDATE identity.identities SET full_name = 'Alterado Fora da Outbox' WHERE id = '{id}'"); // versão sobe sem intenção (laboratório, como dono)
        var (_, j, _) = await Prov(id);
        Assert.Equal("OutOfSync", Overall(j));
        Assert.Equal((2L, 1L), (j.GetProperty("identityVersion").GetInt64(), j.GetProperty("lastSucceededIdentityVersion").GetInt64()));
        Assert.Equal(0, j.GetProperty("pendingCount").GetInt32());
    }

    [LabFact]
    public async Task Varias_operacoes_da_mesma_identidade_e_isolamento_entre_identidades()
    {
        var (a, _) = await NewUser();
        Assert.True((await Queue.CompleteAsync(await Lease(a))).Succeeded);
        await Send(a, "PUT", new { fullName = "Primeira Edicao Silva", expectedVersion = 1 });
        await Send(a, "PUT", new { fullName = "Segunda Edicao Silva", expectedVersion = 2 });
        await Send(a, "activate", new { expectedVersion = 3 });
        var (b, _) = await NewUser(drain: false);
        var (_, ja, _) = await Prov(a);
        Assert.Equal(("Pending", 3, 4L, "SetAccessState"), (Overall(ja), ja.GetProperty("pendingCount").GetInt32(), ja.GetProperty("identityVersion").GetInt64(), ja.GetProperty("lastOperationType").GetString()));
        var (_, jb, _) = await Prov(b);
        Assert.Equal(("Pending", 1, "CreateUser", 1L), (Overall(jb), jb.GetProperty("pendingCount").GetInt32(), jb.GetProperty("lastOperationType").GetString(), jb.GetProperty("identityVersion").GetInt64()));

        // conclui as operações de "a" em ordem: nada muda em "b"
        for (var i = 0; i < 3; i++) Assert.True((await Queue.CompleteAsync(await Lease(a))).Succeeded);
        Assert.Equal("Synchronized", Overall((await Prov(a)).Json));
        Assert.Equal("Pending", Overall((await Prov(b)).Json));
        Assert.Equal(4, (await Prov(a)).Json.GetProperty("lastSucceededIdentityVersion").GetInt64());
    }

    [LabFact]
    public async Task Alteracao_concorrente_durante_a_consulta_nao_gera_resumo_contraditorio()
    {
        var (id, _) = await NewUser();
        using var stop = new CancellationTokenSource();
        var writer = Task.Run(async () =>
        {
            try
            {
                for (long v = 1; v <= 15; v++)
                {
                    await Send(id, "PUT", new { fullName = $"Nome Concorrente {(char)('A' + (int)(v % 26))} Silva", expectedVersion = v });
                    while (await Queue.AcquireNextAsync(TimeSpan.FromMinutes(5)) is { } lease) Assert.True((await Queue.CompleteAsync(lease)).Succeeded);
                }
            }
            finally
            {
                stop.Cancel();
            }
        });

        var reads = 0;
        var bad = new List<string>();
        while (!stop.IsCancellationRequested)
        {
            var (s, j, _) = await Prov(id);
            Assert.Equal(HttpStatusCode.OK, s);
            reads++;
            var overall = Overall(j);
            var open = j.GetProperty("pendingCount").GetInt32() + j.GetProperty("processingCount").GetInt32() + j.GetProperty("failedCount").GetInt32() + j.GetProperty("reconciliationRequiredCount").GetInt32();
            if (overall is "OutOfSync" or "NotProvisioned") bad.Add(overall);
            if (overall == "Synchronized" && (open != 0 || j.GetProperty("lastSucceededIdentityVersion").GetInt64() != j.GetProperty("identityVersion").GetInt64())) bad.Add("Synchronized incoerente");
            if (overall == "Pending" && j.GetProperty("pendingCount").GetInt32() == 0) bad.Add("Pending sem pendência");
        }

        await writer;
        Assert.True(reads > 3);
        Assert.Empty(bad);
        Assert.Equal("Synchronized", Overall((await Prov(id)).Json)); // depois da última conclusão não sobra pendência órfã
    }

    // ---------- entrada, autenticação e erros ----------

    [LabFact]
    public async Task Id_invalido_400_e_inexistente_404_sem_virar_NotProvisioned()
    {
        var (s400, b400, _) = await Http.SendAsync(f.Client, Http.Get("/api/admin/users/nao-e-guid/provisioning", f.AdminToken));
        Assert.Equal(HttpStatusCode.BadRequest, s400);
        AssertSanitized(b400);
        Assert.Equal(HttpStatusCode.BadRequest, (await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{Guid.Empty}/provisioning", f.AdminToken))).Status);
        var (s404, j, body) = await Prov(Guid.NewGuid());
        Assert.Equal(HttpStatusCode.NotFound, s404);
        Assert.False(j.TryGetProperty("overallStatus", out _));
        AssertSanitized(body);
    }

    [LabFact]
    public async Task Sem_token_token_invalido_ou_sem_gateway_admin_nao_consulta()
    {
        var (id, _) = await NewUser();
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{id}/provisioning", null))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{id}/provisioning", "lixo"))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{id}/provisioning", f.OtherAppToken))).Status);
        var (s403, b403, _) = await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{id}/provisioning", f.OwnerToken));
        Assert.Equal(HttpStatusCode.Forbidden, s403);
        Assert.DoesNotContain("overallStatus", b403);
        Assert.Equal(HttpStatusCode.Forbidden, (await Http.SendAsync(f.Client, Http.Get($"/api/admin/users/{id}/provisioning", Forge.Token(groups: ["home-admin"])))).Status);
    }

    [LabFact]
    public async Task Banco_indisponivel_devolve_503_e_nunca_NotProvisioned()
    {
        var (id, _) = await NewUser();
        await using var down = f.Lab.Factory(f.Lab.Config(host: "banco-inexistente.invalid"));
        using var client = down.CreateClient();
        var (status, body, res) = await Http.SendAsync(client, Http.Get($"/api/admin/users/{id}/provisioning", f.AdminToken));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, status);
        Assert.Equal("application/problem+json", res.Content.Headers.ContentType?.MediaType);
        Assert.DoesNotContain("NotProvisioned", body);
        Assert.DoesNotContain("overallStatus", body);
        AssertSanitized(body);
        Assert.DoesNotContain("banco-inexistente", body);
    }

    [LabFact]
    public async Task Somente_leitura_nenhum_verbo_de_escrita_na_rota()
    {
        var (id, _) = await NewUser();
        foreach (var m in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch })
        {
            var (status, _, _) = await Http.SendAsync(f.Client, Http.Req(m, $"/api/admin/users/{id}/provisioning", f.AdminToken));
            Assert.True((int)status is 404 or 405, $"{m} devolveu {(int)status}");
        }

        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{id}'")); // a consulta não cria, requeue nem reconcilia
    }

    // ---------- papel, privilégios e LDAP ----------

    [LabFact]
    public async Task A_consulta_usa_agw_api_ro_que_nao_alcanca_lease_token_nem_a_tabela_da_outbox()
    {
        var (id, _) = await NewUser();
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
        Assert.Equal(HttpStatusCode.OK, (await Http.SendAsync(client, Http.Get($"/api/admin/users/{id}/provisioning", f.AdminToken))).Status);
        var readAfter = await Conns("agw-admin-api");
        Assert.NotEmpty(readAfter.Keys.Except(readBefore.Keys));
        Assert.All(readAfter.Where(x => !readBefore.ContainsKey(x.Key)), x => Assert.Equal("agw_api_ro", x.Value));
        Assert.Equal(writeBefore.Keys.Order(), (await Conns("agw-admin-api-write")).Keys.Order());

        await using var ro = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = "agw_api_ro", Password = LabEnv.RolePassword }.ConnectionString);
        async Task<string?> Err(string sql)
        {
            await using var cmd = ro.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        Assert.Null(await Err("SELECT person_id, sequence, kind, state, identity_version, attempts, created_at, updated_at FROM identity.provisioning_status_for_admin_read"));
        foreach (var col in new[] { "lease_token", "lease_expires_at", "last_error_code", "operation_id", "next_attempt_at", "version" })
            Assert.Equal(PostgresErrorCodes.UndefinedColumn, await Err($"SELECT {col} FROM identity.provisioning_status_for_admin_read")); // a visão nem tem a coluna
        foreach (var sql in new[] { "SELECT lease_token FROM identity.provisioning_operations", "SELECT * FROM identity.provisioning_operations", "SELECT count(*) FROM identity.provisioning_operations",
                                    "UPDATE identity.provisioning_operations SET state = 'Failed'", "DELETE FROM identity.provisioning_operations", "INSERT INTO identity.provisioning_operations (person_id) VALUES (gen_random_uuid())",
                                    "UPDATE identity.provisioning_status_for_admin_read SET state = 'Failed'", "SELECT cpf_hmac FROM identity.identities" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(sql));
    }

    [LabFact]
    public async Task A_consulta_nao_acessa_LDAP_e_respostas_e_logs_sao_sanitizados()
    {
        var (id, username) = await NewUser();
        Assert.True((await Queue.FailAsync(await Lease(id), "Ldap.Timeout", TimeSpan.FromMinutes(1))).Succeeded);
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        var (status, body, _) = await Http.SendAsync(client, Http.Get($"/api/admin/users/{id}/provisioning", f.AdminToken));
        Assert.Equal(HttpStatusCode.OK, status);
        foreach (var w in new[] { "cpf", "hmac", "cipher", "key", "lease", "token", "Timeout", username, "Nome Para Prov", "@example.test" }) Assert.DoesNotContain(w, body, StringComparison.OrdinalIgnoreCase);
        await Http.SendAsync(client, Http.Get($"/api/admin/users/{id}/provisioning", f.OwnerToken)); // 403
        await Http.SendAsync(client, Http.Get($"/api/admin/users/{Guid.NewGuid()}/provisioning", f.AdminToken)); // 404
        string text;
        lock (factory.Logs.Lines) text = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("admin-provisioning", text);
        foreach (var secret in new[] { id.ToString(), username, "Nome Para Prov", "Timeout", f.AdminToken, f.OwnerToken, LabEnv.RolePassword, LabEnv.WritePassword }) Assert.DoesNotContain(secret, text);
        var refs = typeof(AdminApiApp).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        Assert.DoesNotContain(refs, n => n.Contains("Ldap", StringComparison.OrdinalIgnoreCase) || n.Contains("Lldap", StringComparison.OrdinalIgnoreCase)
            || n.Contains("Provisioning", StringComparison.OrdinalIgnoreCase) || n.Contains("Worker", StringComparison.OrdinalIgnoreCase));
    }
}
