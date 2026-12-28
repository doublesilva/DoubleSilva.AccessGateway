using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.5.5 — controle durável de provisionamento. Nada aqui fala com o LLDAP: só estados no PostgreSQL descartável.</summary>
public class ProvisioningTests
{
    private static readonly TimeSpan Lease = TimeSpan.FromMinutes(5);

    private static async Task<Guid> PersonAsync(TestDatabase db, string? cpf = null)
    {
        var identity = Fake.Identity(cpf: cpf);
        Assert.True((await db.Store.AddAsync(identity, Fake.Protected())).Succeeded);
        return identity.PersonId;
    }

    private static async Task<ProvisioningOperation> EnqueueAsync(ProvisioningStore s, Guid person, ProvisioningKind kind = ProvisioningKind.CreateUser)
        => (await s.EnqueueAsync(Guid.NewGuid(), person, kind)).Value.Operation;

    [PgFact]
    public async Task Registro_de_operacao_pendente()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var id = Guid.NewGuid();

        var r = await store.EnqueueAsync(id, person, ProvisioningKind.CreateUser);

        Assert.True(r.Succeeded);
        Assert.True(r.Value.Created);
        var op = r.Value.Operation;
        Assert.Equal((id, person, ProvisioningKind.CreateUser, ProvisioningState.Pending, 0, 1L), (op.OperationId, op.PersonId, op.Kind, op.State, op.Attempts, op.Version));
        Assert.Null(op.LastErrorCode);
        Assert.Null(op.LeaseExpiresAt);
        Assert.True(op.NextAttemptAt <= DateTimeOffset.UtcNow.AddSeconds(5));
        Assert.Equal(op, await store.GetAsync(id));
        Assert.Null(await store.GetAsync(Guid.NewGuid()));
    }

    [PgFact]
    public async Task Os_tres_tipos_sao_aceitos_e_pessoa_inexistente_e_recusada()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        foreach (var kind in Enum.GetValues<ProvisioningKind>()) Assert.True((await store.EnqueueAsync(Guid.NewGuid(), person, kind)).Succeeded);
        Assert.Equal([ProvisioningKind.CreateUser, ProvisioningKind.UpdateUser, ProvisioningKind.SetAccessState], (await store.ListForPersonAsync(person)).Select(o => o.Kind));

        var r = await store.EnqueueAsync(Guid.NewGuid(), Guid.NewGuid(), ProvisioningKind.CreateUser);
        Assert.Equal(ProvisioningError.UnknownPerson, r.Error);
        Assert.Equal(3, await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"));
    }

    [PgFact]
    public async Task Persiste_apos_reinicio_do_processo()
    {
        await using var db = await TestDatabase.CreateAsync();
        var person = await PersonAsync(db);
        var first = new ProvisioningStore(db.DataSource);
        var queued = await EnqueueAsync(first, person);
        var lease = (await first.AcquireNextAsync(Lease))!;
        var unknown = (await first.MarkUnknownAsync(lease, "Timeout")).Value;
        var second = await EnqueueAsync(first, person, ProvisioningKind.SetAccessState);

        // "reinício": outra fonte de dados e outro store, sem nenhum estado em memória
        await using var reopened = NpgsqlDataSource.Create(db.ConnectionString);
        var again = new ProvisioningStore(reopened);
        var list = await again.ListForPersonAsync(person);

        Assert.Equal([unknown, second], list);
        Assert.Equal(queued.OperationId, list[0].OperationId);
        Assert.Equal([ProvisioningState.ReconciliationRequired, ProvisioningState.Pending], list.Select(o => o.State));
        Assert.Equal("Timeout", list[0].LastErrorCode);
        Assert.Equal(1, list[0].Attempts);
        Assert.Equal([unknown], await again.ListByStateAsync(ProvisioningState.ReconciliationRequired));
    }

    [PgFact]
    public async Task Operacoes_da_mesma_identidade_executam_em_ordem()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var a = await EnqueueAsync(store, person, ProvisioningKind.CreateUser);
        var b = await EnqueueAsync(store, person, ProvisioningKind.UpdateUser);
        var c = await EnqueueAsync(store, person, ProvisioningKind.SetAccessState);
        Assert.True(a.Sequence < b.Sequence && b.Sequence < c.Sequence);
        Assert.Equal([a.OperationId, b.OperationId, c.OperationId], (await store.ListForPersonAsync(person)).Select(o => o.OperationId));

        var l1 = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal(a.OperationId, l1.Operation.OperationId);
        Assert.Null(await store.AcquireNextAsync(Lease)); // b e c esperam a
        Assert.True((await store.CompleteAsync(l1)).Succeeded);

        var l2 = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal(b.OperationId, l2.Operation.OperationId);
        Assert.Null(await store.AcquireNextAsync(Lease));
        Assert.True((await store.CompleteAsync(l2)).Succeeded);

        var l3 = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal(c.OperationId, l3.Operation.OperationId);
        Assert.True((await store.CompleteAsync(l3)).Succeeded);
        Assert.Null(await store.AcquireNextAsync(Lease));
    }

    [PgFact]
    public async Task Falha_desconhecido_ou_em_andamento_de_uma_identidade_nao_bloqueia_outra()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var pa = await PersonAsync(db);
        var pb = await PersonAsync(db);
        await EnqueueAsync(store, pa);
        await EnqueueAsync(store, pa, ProvisioningKind.UpdateUser);
        var b1 = await EnqueueAsync(store, pb);

        var la = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal(pa, la.Operation.PersonId);
        Assert.True((await store.MarkUnknownAsync(la, "Timeout")).Succeeded); // A fica travada para reconciliação

        var lb = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal(b1.OperationId, lb.Operation.OperationId); // B segue
        Assert.Null(await store.AcquireNextAsync(Lease)); // o segundo de A continua esperando
    }

    [PgFact]
    public async Task Aquisicao_concorrente_da_mesma_operacao_tem_um_unico_vencedor()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var op = await EnqueueAsync(store, person);

        var gate = new TaskCompletionSource();
        var tasks = Enumerable.Range(0, 24).Select(async _ =>
        {
            await gate.Task;
            return await store.AcquireNextAsync(Lease);
        }).ToArray();
        gate.SetResult();
        var leases = (await Task.WhenAll(tasks)).Where(l => l is not null).ToList();

        var winner = Assert.Single(leases)!;
        Assert.Equal(op.OperationId, winner.Operation.OperationId);
        var current = (await store.GetAsync(op.OperationId))!;
        Assert.Equal((ProvisioningState.Processing, 1), (current.State, current.Attempts));
    }

    [PgFact]
    public async Task Aquisicao_concorrente_entre_varias_identidades_nunca_entrega_a_mesma_operacao_duas_vezes()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var ids = new List<Guid>();
        for (var i = 0; i < 20; i++)
        {
            var p = await PersonAsync(db);
            ids.Add((await EnqueueAsync(store, p)).OperationId);
            ids.Add((await EnqueueAsync(store, p, ProvisioningKind.UpdateUser)).OperationId);
        }

        var gate = new TaskCompletionSource();
        var workers = Enumerable.Range(0, 12).Select(async _ =>
        {
            await gate.Task;
            var got = new List<Guid>();
            while (await store.AcquireNextAsync(Lease) is { } l) got.Add(l.Operation.OperationId);
            return got;
        }).ToArray();
        gate.SetResult();
        var all = (await Task.WhenAll(workers)).SelectMany(x => x).ToList();

        // só a 1ª de cada identidade é liberável (a 2ª espera): 20 aquisições, todas distintas
        Assert.Equal(20, all.Count);
        Assert.Equal(20, all.Distinct().Count());
        Assert.All(all, id => Assert.Contains(id, ids));
        Assert.Equal(20, await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations WHERE state = 'Processing' AND attempts = 1"));
    }

    [PgFact]
    public async Task Operacao_interrompida_em_Processing_vai_para_reconciliacao_e_nao_volta_a_Pending()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var op = await EnqueueAsync(store, person);
        var lease = (await store.AcquireNextAsync(TimeSpan.FromMilliseconds(300)))!;

        Assert.Empty(await store.RecoverExpiredAsync()); // concessão ainda vigente
        await Task.Delay(700);
        var recovered = Assert.Single(await store.RecoverExpiredAsync());

        Assert.Equal((op.OperationId, ProvisioningState.ReconciliationRequired, "LeaseExpired"), (recovered.OperationId, recovered.State, recovered.LastErrorCode));
        Assert.Null(recovered.LeaseExpiresAt);
        Assert.Null(await store.AcquireNextAsync(Lease)); // não é repetida antes de reconciliar
        Assert.Equal(ProvisioningError.LeaseLost, (await store.CompleteAsync(lease)).Error); // o trabalhador atrasado perdeu a posse
        Assert.Empty(await store.RecoverExpiredAsync());
    }

    [PgFact]
    public async Task Concessao_vencida_mas_nao_recuperada_ainda_aceita_a_confirmacao_do_resultado_externo()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        await EnqueueAsync(store, await PersonAsync(db));
        var lease = (await store.AcquireNextAsync(TimeSpan.FromMilliseconds(200)))!;
        await Task.Delay(500);

        Assert.Equal(ProvisioningState.Succeeded, (await store.CompleteAsync(lease)).Value.State);
    }

    [PgFact]
    public async Task Sucesso_e_falha_marcados_com_a_concessao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var op = await EnqueueAsync(store, person);

        var l1 = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal(1, l1.Operation.Attempts);
        Assert.NotNull(l1.Operation.LeaseExpiresAt);
        var failed = (await store.FailAsync(l1, "LdapUnavailable", TimeSpan.FromMilliseconds(800))).Value;
        Assert.Equal((ProvisioningState.Failed, "LdapUnavailable"), (failed.State, failed.LastErrorCode));
        Assert.Null(failed.LeaseExpiresAt);
        Assert.Null(await store.AcquireNextAsync(Lease)); // Failed não é executada sozinha

        var requeued = (await store.RequeueAsync(op.OperationId, failed.Version, TimeSpan.FromMilliseconds(800))).Value;
        Assert.Equal(ProvisioningState.Pending, requeued.State);
        Assert.Null(await store.AcquireNextAsync(Lease)); // ainda não venceu o próximo processamento
        await Task.Delay(1100);
        var l2 = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal(2, l2.Operation.Attempts);
        var done = (await store.CompleteAsync(l2)).Value;
        Assert.Equal((ProvisioningState.Succeeded, null), (done.State, done.LastErrorCode));
        Assert.Equal(ProvisioningError.LeaseLost, (await store.CompleteAsync(l2)).Error); // concluir duas vezes não vale
    }

    [PgFact]
    public async Task Falha_confirmada_de_uma_operacao_bloqueia_as_seguintes_da_mesma_identidade_ate_ser_tratada()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        await EnqueueAsync(store, person);
        var second = await EnqueueAsync(store, person, ProvisioningKind.UpdateUser);
        var failed = (await store.FailAsync((await store.AcquireNextAsync(Lease))!, "Rejected", TimeSpan.Zero)).Value;

        Assert.Null(await store.AcquireNextAsync(Lease));
        Assert.True((await store.RequeueAsync(failed.OperationId, failed.Version, TimeSpan.Zero)).Succeeded);
        var again = (await store.AcquireNextAsync(Lease))!;
        Assert.NotEqual(second.OperationId, again.Operation.OperationId); // a primeira volta antes da segunda
    }

    [PgFact]
    public async Task Resultado_desconhecido_exige_reconciliacao_antes_de_qualquer_repeticao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var first = await EnqueueAsync(store, person);
        var next = await EnqueueAsync(store, person, ProvisioningKind.SetAccessState);

        var unknown = (await store.MarkUnknownAsync((await store.AcquireNextAsync(Lease))!, "ConnectionLost")).Value;
        Assert.Equal(ProvisioningState.ReconciliationRequired, unknown.State);
        Assert.Null(await store.AcquireNextAsync(Lease)); // nem ela nem a seguinte

        // versão velha não decide nada
        Assert.Equal(ProvisioningError.VersionConflict, (await store.ResolveReconciliationAsync(first.OperationId, unknown.Version - 1, ReconciliationOutcome.NotApplied)).Error);
        // Requeue é só para Failed
        Assert.Equal(ProvisioningError.InvalidTransition, (await store.RequeueAsync(first.OperationId, unknown.Version, TimeSpan.Zero)).Error);

        // reconciliado como NÃO aplicada: volta a Pending e só então pode ser repetida
        var pending = (await store.ResolveReconciliationAsync(first.OperationId, unknown.Version, ReconciliationOutcome.NotApplied)).Value;
        Assert.Equal((ProvisioningState.Pending, null), (pending.State, pending.LastErrorCode));
        var l2 = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal((first.OperationId, 2), (l2.Operation.OperationId, l2.Operation.Attempts));

        // desconhecido de novo; agora o diretório mostra que FOI aplicada: conclui sem repetir
        var unknown2 = (await store.MarkUnknownAsync(l2, "Timeout")).Value;
        var applied = (await store.ResolveReconciliationAsync(first.OperationId, unknown2.Version, ReconciliationOutcome.Applied)).Value;
        Assert.Equal(ProvisioningState.Succeeded, applied.State);
        Assert.Equal(next.OperationId, (await store.AcquireNextAsync(Lease))!.Operation.OperationId); // a seguinte é liberada
        Assert.Equal(2, (await store.GetAsync(first.OperationId))!.Attempts);
    }

    [PgFact]
    public async Task Transicoes_invalidas_sao_recusadas_pela_API_e_pelo_banco()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var op = await EnqueueAsync(store, person);

        // API
        Assert.Equal(ProvisioningError.InvalidTransition, (await store.ResolveReconciliationAsync(op.OperationId, op.Version, ReconciliationOutcome.Applied)).Error);
        Assert.Equal(ProvisioningError.InvalidTransition, (await store.RequeueAsync(op.OperationId, op.Version, TimeSpan.Zero)).Error);
        Assert.Equal(ProvisioningError.NotFound, (await store.RequeueAsync(Guid.NewGuid(), 1, TimeSpan.Zero)).Error);
        var fake = new ProvisioningLease(op, Guid.NewGuid());
        Assert.Equal(ProvisioningError.LeaseLost, (await store.CompleteAsync(fake)).Error); // sem aquisição
        Assert.Equal(ProvisioningError.NotFound, (await store.CompleteAsync(new ProvisioningLease(op with { OperationId = Guid.NewGuid() }, Guid.NewGuid()))).Error);
        var real = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal(ProvisioningError.LeaseLost, (await store.CompleteAsync(real with { Token = Guid.NewGuid() })).Error); // token alheio

        // banco (defesa em profundidade): mesmo SQL direto não burla a máquina de estados
        var other = await EnqueueAsync(store, await PersonAsync(db));
        var o = ("o", (object?)other.OperationId);
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.provisioning_operations SET state = 'Succeeded' WHERE operation_id = @o", o)); // Pending → Succeeded
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.provisioning_operations SET state = 'Failed' WHERE operation_id = @o", o));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.provisioning_operations SET state = 'Processing' WHERE operation_id = @o", o)); // sem lease
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.provisioning_operations SET person_id = @p WHERE operation_id = @o", o, ("p", await PersonAsync(db))));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.provisioning_operations SET kind = 'UpdateUser' WHERE operation_id = @o", o));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.provisioning_operations SET operation_id = gen_random_uuid() WHERE operation_id = @o", o));
        await store.CompleteAsync(real);
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.provisioning_operations SET state = 'Pending' WHERE operation_id = @o", ("o", real.Operation.OperationId))); // Succeeded é terminal
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.provisioning_operations SET attempts = 9 WHERE operation_id = @o", ("o", real.Operation.OperationId)));
        Assert.Equal(PostgresErrorCodes.RestrictViolation, await db.ErrorOfAsync("DELETE FROM identity.provisioning_operations"));
        Assert.Equal(PostgresErrorCodes.RestrictViolation, await db.ErrorOfAsync("TRUNCATE identity.provisioning_operations"));
    }

    [PgFact]
    public async Task Idempotencia_por_identificador_da_operacao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var other = await PersonAsync(db);
        var id = Guid.NewGuid();

        var first = await store.EnqueueAsync(id, person, ProvisioningKind.UpdateUser);
        var repeat = await store.EnqueueAsync(id, person, ProvisioningKind.UpdateUser);
        Assert.True(first.Value.Created);
        Assert.False(repeat.Value.Created);
        Assert.Equal(first.Value.Operation, repeat.Value.Operation);

        Assert.Equal(ProvisioningError.IdempotencyConflict, (await store.EnqueueAsync(id, other, ProvisioningKind.UpdateUser)).Error);
        Assert.Equal(ProvisioningError.IdempotencyConflict, (await store.EnqueueAsync(id, person, ProvisioningKind.SetAccessState)).Error);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"));

        // repetir não "reabre" uma operação já em andamento ou concluída
        var lease = (await store.AcquireNextAsync(Lease))!;
        Assert.Equal(ProvisioningState.Processing, (await store.EnqueueAsync(id, person, ProvisioningKind.UpdateUser)).Value.Operation.State);
        await store.CompleteAsync(lease);
        var afterDone = (await store.EnqueueAsync(id, person, ProvisioningKind.UpdateUser)).Value;
        Assert.False(afterDone.Created);
        Assert.Equal(ProvisioningState.Succeeded, afterDone.Operation.State);
    }

    [PgFact]
    public async Task Registros_concorrentes_com_o_mesmo_identificador_geram_uma_unica_operacao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var id = Guid.NewGuid();
        var gate = new TaskCompletionSource();
        var tasks = Enumerable.Range(0, 20).Select(async _ =>
        {
            await gate.Task;
            return await store.EnqueueAsync(id, person, ProvisioningKind.CreateUser);
        }).ToArray();
        gate.SetResult();
        var results = await Task.WhenAll(tasks);

        Assert.All(results, r => Assert.True(r.Succeeded));
        Assert.Equal(1, results.Count(r => r.Value.Created));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"));
    }

    [PgFact]
    public async Task Registros_concorrentes_da_mesma_identidade_mantem_a_sequencia_crescente()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var person = await PersonAsync(db);
        var gate = new TaskCompletionSource();
        var tasks = Enumerable.Range(0, 20).Select(async _ =>
        {
            await gate.Task;
            return await store.EnqueueAsync(Guid.NewGuid(), person, ProvisioningKind.UpdateUser);
        }).ToArray();
        gate.SetResult();
        await Task.WhenAll(tasks);

        var list = await store.ListForPersonAsync(person);
        Assert.Equal(20, list.Count);
        Assert.Equal(list.Select(o => o.Sequence).Order(), list.Select(o => o.Sequence));
        Assert.Equal(20, list.Select(o => o.Sequence).Distinct().Count()); // a ordem é a de sequence (não a de created_at, que é o início da transação)
    }

    [PgFact]
    public async Task Intencao_e_mudanca_de_identidade_na_mesma_transacao_confirmam_ou_desfazem_juntas()
    {
        await using var db = await TestDatabase.CreateAsync();
        var person = await PersonAsync(db);
        var op1 = Guid.NewGuid();
        var op2 = Guid.NewGuid();

        await using (var c = await db.DataSource.OpenConnectionAsync())
        {
            await using var tx = await c.BeginTransactionAsync();
            await using (var up = new NpgsqlCommand("UPDATE identity.identities SET status = 'Active' WHERE id = @p", c, tx))
            {
                up.Parameters.AddWithValue("p", person);
                await up.ExecuteNonQueryAsync();
            }

            Assert.True((await ProvisioningStore.EnqueueAsync(tx, op1, person, ProvisioningKind.SetAccessState)).Succeeded);
            await tx.RollbackAsync();
        }

        Assert.Equal("Pending", await db.ScalarAsync<string>("SELECT status FROM identity.identities WHERE id = @p", ("p", person)));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"));

        await using (var c = await db.DataSource.OpenConnectionAsync())
        {
            await using var tx = await c.BeginTransactionAsync();
            await using (var up = new NpgsqlCommand("UPDATE identity.identities SET status = 'Active' WHERE id = @p", c, tx))
            {
                up.Parameters.AddWithValue("p", person);
                await up.ExecuteNonQueryAsync();
            }

            Assert.True((await ProvisioningStore.EnqueueAsync(tx, op2, person, ProvisioningKind.SetAccessState)).Succeeded);
            await tx.CommitAsync();
        }

        Assert.Equal("Active", await db.ScalarAsync<string>("SELECT status FROM identity.identities WHERE id = @p", ("p", person)));
        Assert.Equal(ProvisioningState.Pending, (await new ProvisioningStore(db.DataSource).GetAsync(op2))!.State);
    }

    [PgFact]
    public async Task Sem_cpf_senha_token_ou_texto_livre_nos_registros()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ProvisioningStore(db.DataSource);
        var cpf = Fake.Cpf(777);
        var person = await PersonAsync(db, cpf);
        var op = await EnqueueAsync(store, person);

        // colunas: lista fechada, sem nenhum campo de dado pessoal ou segredo
        var columns = new List<string>();
        await using (var cmd = db.DataSource.CreateCommand("SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='provisioning_operations' ORDER BY 1"))
        await using (var r = await cmd.ExecuteReaderAsync())
            while (await r.ReadAsync()) columns.Add(r.GetString(0));
        Assert.Equal(
            ["attempts", "created_at", "identity_version", "kind", "last_error_code", "lease_expires_at", "lease_token", "next_attempt_at", "operation_id", "person_id", "sequence", "state", "updated_at", "version"],
            columns);

        // o erro é um código curto: texto livre (que poderia carregar CPF, senha ou token) é recusado na API e no banco
        var lease = (await store.AcquireNextAsync(Lease))!;
        foreach (var bad in new[] { "cpf " + cpf, "falha: senha=abc", "", "x y", new string('a', 65), "1abc", "bind password=hunter2", cpf })
            Assert.Equal(ProvisioningError.InvalidErrorCode, (await store.MarkUnknownAsync(lease, bad)).Error);
        Assert.Equal(ProvisioningState.Processing, (await store.GetAsync(op.OperationId))!.State);
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.provisioning_operations SET last_error_code = 'cpf ' || @c WHERE operation_id = @o", ("c", cpf), ("o", op.OperationId)));

        await store.MarkUnknownAsync(lease, "Timeout");
        var dump = await db.ScalarAsync<string>("SELECT string_agg(row_to_json(p)::text, ' ') FROM identity.provisioning_operations p");
        Assert.DoesNotContain(cpf, dump);
        Assert.DoesNotContain("example.test", dump);
        Assert.DoesNotContain("Pessoa", dump);
        Assert.DoesNotContain(cpf, string.Join(' ', (await store.ListForPersonAsync(person)).Select(o => o.ToString())));
    }

    [PgFact]
    public async Task Migration_aplica_e_reverte_sem_tocar_nas_identidades()
    {
        await using var db = await TestDatabase.CreateAsync();
        var person = await PersonAsync(db);
        await new ProvisioningStore(db.DataSource).EnqueueAsync(Guid.NewGuid(), person, ProvisioningKind.CreateUser);
        Assert.Equal(["fk_prov_ops_identity"], await Names(db, "SELECT conname FROM pg_constraint WHERE contype='f' AND conrelid='identity.provisioning_operations'::regclass"));
        Assert.Equal(["trg_prov_ops_before_update", "trg_prov_ops_no_delete", "trg_prov_ops_no_truncate"],
            await Names(db, "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgrelid='identity.provisioning_operations'::regclass ORDER BY 1"));

        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames()[0]);

        Assert.Empty(await Names(db, "SELECT table_name FROM information_schema.tables WHERE table_schema='identity' AND table_name = 'provisioning_operations'"));
        Assert.Empty(await Names(db, "SELECT proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' AND proname LIKE 'prov\\_ops%'"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.__ef_migrations_history"));

        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"));
        Assert.True((await new ProvisioningStore(db.DataSource).EnqueueAsync(Guid.NewGuid(), person, ProvisioningKind.CreateUser)).Succeeded);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
    }

    [Fact]
    public void Superficie_publica_nao_oferece_exclusao_nem_payload()
    {
        var store = typeof(ProvisioningStore);
        Assert.DoesNotContain(store.GetMethods(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.DeclaredOnly),
            m => new[] { "delete", "remove", "purge", "truncate", "drop" }.Any(f => m.Name.Contains(f, StringComparison.OrdinalIgnoreCase)));
        // a operação não carrega dados pessoais nem segredos
        Assert.DoesNotContain(typeof(ProvisioningOperation).GetProperties(),
            p => new[] { "cpf", "password", "senha", "email", "name", "phone", "payload", "secret", "token" }.Any(f => p.Name.Contains(f, StringComparison.OrdinalIgnoreCase)));
        Assert.Equal("ProvisioningLease(" + Guid.Empty + ")", new ProvisioningLease(new ProvisioningOperation(Guid.Empty, Guid.Empty, ProvisioningKind.CreateUser, ProvisioningState.Pending, 1, 0, default, default, default, null, null, 1, 1), Guid.NewGuid()).ToString());
    }

    private static async Task<List<string>> Names(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        await using var r = await cmd.ExecuteReaderAsync();
        var list = new List<string>();
        while (await r.ReadAsync()) list.Add(r.GetString(0));
        return list;
    }
}
