namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.6.7 — visão <c>provisioning_status_for_admin_read</c>, classificação do estado geral e leitura em um único snapshot.</summary>
public class AdminProvisioningStatusTests
{
    private static readonly Guid P = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly DateTimeOffset T0 = new(2026, 10, 20, 12, 0, 0, TimeSpan.Zero);

    private static AdminProvisioningOperation Op(long seq, string kind, string state, long version, int minutes = 0) => new(seq, kind, state, version, T0.AddMinutes(minutes));

    private static AdminProvisioningSummary C(long identityVersion, params AdminProvisioningOperation[] ops) => AdminProvisioningSummary.Classify(P, identityVersion, ops);

    // ---------- regras de classificação (puras) ----------

    [Fact]
    public void Sem_operacoes_e_NotProvisioned_sem_ultima_operacao()
    {
        var s = C(1);
        Assert.Equal(AdminProvisioningState.NotProvisioned, s.OverallStatus);
        Assert.Null(s.LastOperationType);
        Assert.Null(s.LastOperationStatus);
        Assert.Null(s.LastOperationAt);
        Assert.Null(s.LastSucceededIdentityVersion);
        Assert.Equal((0, 0, 0, 0), (s.PendingCount, s.ProcessingCount, s.FailedCount, s.ReconciliationRequiredCount));
    }

    [Fact]
    public void Estados_simples_Pending_Processing_Failed_e_ReconciliationRequired()
    {
        Assert.Equal(AdminProvisioningState.Pending, C(1, Op(1, "CreateUser", "Pending", 1)).OverallStatus);
        Assert.Equal(AdminProvisioningState.Processing, C(1, Op(1, "CreateUser", "Processing", 1)).OverallStatus);
        Assert.Equal(AdminProvisioningState.Failed, C(1, Op(1, "CreateUser", "Failed", 1)).OverallStatus);
        Assert.Equal(AdminProvisioningState.ReconciliationRequired, C(1, Op(1, "CreateUser", "ReconciliationRequired", 1)).OverallStatus);
    }

    [Fact]
    public void Succeeded_cobrindo_a_versao_atual_e_Synchronized()
    {
        var s = C(1, Op(1, "CreateUser", "Succeeded", 1, 5));
        Assert.Equal(AdminProvisioningState.Synchronized, s.OverallStatus);
        Assert.Equal(("CreateUser", "Succeeded", T0.AddMinutes(5), 1L), (s.LastOperationType, s.LastOperationStatus, s.LastOperationAt, s.LastSucceededIdentityVersion));
        Assert.Equal(AdminProvisioningState.Synchronized, C(3, Op(1, "CreateUser", "Succeeded", 1), Op(2, "UpdateUser", "Succeeded", 2), Op(3, "SetAccessState", "Succeeded", 3)).OverallStatus);
    }

    [Fact]
    public void Succeeded_de_versao_antiga_nao_prova_que_a_versao_atual_foi_sincronizada()
    {
        var s = C(2, Op(1, "CreateUser", "Succeeded", 1)); // identidade na v2 sem operação correspondente
        Assert.Equal(AdminProvisioningState.OutOfSync, s.OverallStatus);
        Assert.Equal(1L, s.LastSucceededIdentityVersion);
        Assert.Equal(AdminProvisioningState.Pending, C(2, Op(1, "CreateUser", "Succeeded", 1), Op(2, "UpdateUser", "Pending", 2)).OverallStatus); // a v2 está na fila
        var mixed = C(3, Op(1, "CreateUser", "Succeeded", 1), Op(2, "UpdateUser", "Succeeded", 2));
        Assert.Equal(AdminProvisioningState.OutOfSync, mixed.OverallStatus); // falta a v3
    }

    [Fact]
    public void Precedencia_ReconciliationRequired_Failed_Processing_Pending_e_contagens()
    {
        var all = C(5, Op(1, "CreateUser", "Succeeded", 1), Op(2, "UpdateUser", "Failed", 2), Op(3, "UpdateUser", "Pending", 3), Op(4, "SetAccessState", "Processing", 4), Op(5, "UpdateUser", "ReconciliationRequired", 5));
        Assert.Equal(AdminProvisioningState.ReconciliationRequired, all.OverallStatus);
        Assert.Equal((1, 1, 1, 1), (all.PendingCount, all.ProcessingCount, all.FailedCount, all.ReconciliationRequiredCount));
        Assert.Equal(("UpdateUser", "ReconciliationRequired"), (all.LastOperationType, all.LastOperationStatus));
        Assert.Equal(AdminProvisioningState.Failed, C(3, Op(1, "CreateUser", "Failed", 1), Op(2, "UpdateUser", "Pending", 2), Op(3, "UpdateUser", "Processing", 3)).OverallStatus); // Failed bloqueia as seguintes
        Assert.Equal(AdminProvisioningState.Processing, C(2, Op(1, "CreateUser", "Processing", 1), Op(2, "UpdateUser", "Pending", 2)).OverallStatus);
    }

    [Fact]
    public void A_ordem_de_entrada_nao_importa_e_a_ultima_operacao_e_a_de_maior_sequencia()
    {
        var a = Op(1, "CreateUser", "Succeeded", 1, 1);
        var b = Op(2, "UpdateUser", "Succeeded", 2, 2);
        var c = Op(3, "SetAccessState", "Pending", 3, 3);
        Assert.Equal(C(3, a, b, c), C(3, c, a, b));
        Assert.Equal(("SetAccessState", "Pending", T0.AddMinutes(3)), (C(3, c, a, b).LastOperationType, C(3, c, a, b).LastOperationStatus, C(3, c, a, b).LastOperationAt));
        Assert.DoesNotContain("Silva", C(1, a).ToString());
    }

    // ---------- visão ----------

    private static async Task<List<string>> Names(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        await using var r = await cmd.ExecuteReaderAsync();
        var list = new List<string>();
        while (await r.ReadAsync()) list.Add(r.GetString(0));
        return list;
    }

    [PgFact]
    public async Task A_visao_expoe_so_metadados_sem_posse_erro_ou_identificador_de_operacao()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Equal(["person_id", "sequence", "kind", "state", "identity_version", "attempts", "created_at", "updated_at"],
            await Names(db, "SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='provisioning_status_for_admin_read' ORDER BY ordinal_position"));
        var def = await db.ScalarAsync<string>("SELECT pg_get_viewdef('identity.provisioning_status_for_admin_read'::regclass)");
        foreach (var w in new[] { "lease", "last_error", "operation_id", "next_attempt", "cpf", "hmac" }) Assert.DoesNotContain(w, def, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("VIEW", await db.ScalarAsync<string>("SELECT table_type FROM information_schema.tables WHERE table_schema='identity' AND table_name='provisioning_status_for_admin_read'"));
    }

    [PgFact]
    public async Task Migration_aplica_reverte_e_reaplica_so_a_visao_preservando_identidades_e_outbox()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "permanece.prov");
        await db.Store.AddAsync(identity, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser));
        var ops = await db.ScalarAsync<string>("SELECT string_agg(operation_id::text || state, ',' ORDER BY sequence) FROM identity.provisioning_operations");
        var ids = await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities");
        var objects = "SELECT c.relname || ':' || c.relkind::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='identity' AND c.relname <> 'provisioning_status_for_admin_read' AND c.relname NOT LIKE '%admin_audit%' AND c.relname NOT LIKE '%admin_idem%' AND c.relname NOT LIKE '%invitation%' AND c.relname NOT LIKE '%password_setup%' AND c.relname NOT LIKE '%application%' AND c.relname NOT LIKE '%oidc%' AND c.relname NOT LIKE '%user_profiles%' AND c.relname NOT LIKE '%authorization_decision%' ORDER BY 1";
        var before = await Names(db, objects);
        var previous = IdentityDatabase.MigrationNames().ToList().BeforeMigration("AdminProvisioningStatusView");

        await IdentityDatabase.RevertAsync(db.DataSource, previous);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema='identity' AND table_name='provisioning_status_for_admin_read'"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema='identity' AND table_name='identities_for_admin_read'")); // a visão anterior permanece
        Assert.Equal(ops, await db.ScalarAsync<string>("SELECT string_agg(operation_id::text || state, ',' ORDER BY sequence) FROM identity.provisioning_operations"));
        Assert.Equal(ids, await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities"));
        Assert.Equal(before, await Names(db, objects));

        await IdentityDatabase.MigrateAsync(db.DataSource);
        var r = await new AdminIdentityReader(db.DataSource).GetProvisioningAsync(identity.PersonId);
        Assert.Equal((AdminReadOutcome.Found, AdminProvisioningState.Pending), (r.Outcome, r.Summary!.OverallStatus));
        Assert.Equal(before, await Names(db, objects));
        Assert.Equal(ops, await db.ScalarAsync<string>("SELECT string_agg(operation_id::text || state, ',' ORDER BY sequence) FROM identity.provisioning_operations"));
    }

    // ---------- leitor ----------

    [PgFact]
    public async Task Leitor_classifica_o_ciclo_completo_isola_identidades_e_distingue_inexistente_de_indisponivel()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminIdentityReader(db.DataSource);
        var queue = new ProvisioningStore(db.DataSource);
        var a = Fake.Identity(username: "prov.a");
        var b = Fake.Identity(username: "prov.b");
        await db.Store.AddAsync(a, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser));
        var notQueued = Fake.Identity(username: "prov.sem");
        await db.Store.AddAsync(notQueued, Fake.Protected()); // identidade sem operação

        async Task<AdminProvisioningSummary> Get(Guid id) => (await reader.GetProvisioningAsync(id)).Summary!;
        Assert.Equal(AdminProvisioningState.NotProvisioned, (await Get(notQueued.PersonId)).OverallStatus);
        Assert.Equal(AdminProvisioningState.Pending, (await Get(a.PersonId)).OverallStatus);

        var lease = (await queue.AcquireNextAsync(TimeSpan.FromMinutes(5)))!;
        var processing = await Get(a.PersonId);
        Assert.Equal((AdminProvisioningState.Processing, 1), (processing.OverallStatus, processing.ProcessingCount));
        Assert.True((await queue.CompleteAsync(lease)).Succeeded);
        var done = await Get(a.PersonId);
        Assert.Equal((AdminProvisioningState.Synchronized, "CreateUser", "Succeeded", 1L), (done.OverallStatus, done.LastOperationType, done.LastOperationStatus, done.LastSucceededIdentityVersion));

        // edição na v2: a CreateUser Succeeded antiga NÃO prova a v2
        var v2 = (await db.Store.UpdateProfileAsync(a.PersonId, 1, new ProfileChanges(FullName: PersonName.Create("Nome Novo Silva").Value), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.UpdateUser))).Value;
        var afterEdit = await Get(a.PersonId);
        Assert.Equal((AdminProvisioningState.Pending, v2.Version, 1, "UpdateUser"), (afterEdit.OverallStatus, afterEdit.IdentityVersion, afterEdit.PendingCount, afterEdit.LastOperationType));

        // falha confirmada bloqueia: b entra na fila e não é afetada pelo estado de a
        await db.Store.AddAsync(b, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser));
        var l2 = (await queue.AcquireNextAsync(TimeSpan.FromMinutes(5)))!;
        Assert.Equal(a.PersonId, l2.Operation.PersonId);
        Assert.True((await queue.FailAsync(l2, "Ldap.Timeout", TimeSpan.FromMinutes(5))).Succeeded);
        Assert.Equal(AdminProvisioningState.Failed, (await Get(a.PersonId)).OverallStatus);
        Assert.Equal(AdminProvisioningState.Pending, (await Get(b.PersonId)).OverallStatus); // isolamento entre identidades

        var l3 = (await queue.AcquireNextAsync(TimeSpan.FromMinutes(5)))!;
        Assert.Equal(b.PersonId, l3.Operation.PersonId);
        Assert.True((await queue.MarkUnknownAsync(l3, "Ldap.Unknown")).Succeeded);
        var rr = await Get(b.PersonId);
        Assert.Equal((AdminProvisioningState.ReconciliationRequired, 1), (rr.OverallStatus, rr.ReconciliationRequiredCount));
        Assert.Equal(AdminProvisioningState.Failed, (await Get(a.PersonId)).OverallStatus);

        Assert.Equal(AdminReadOutcome.NotFound, (await reader.GetProvisioningAsync(Guid.NewGuid())).Outcome);
        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("AdminProvisioningStatusView"));
        Assert.Equal(AdminReadOutcome.Unavailable, (await reader.GetProvisioningAsync(a.PersonId)).Outcome); // falha de armazenamento nunca vira NotProvisioned
    }

    [PgFact]
    public async Task Leitura_concorrente_com_alteracoes_nunca_produz_resumo_contraditorio()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminIdentityReader(db.DataSource);
        var queue = new ProvisioningStore(db.DataSource);
        var identity = Fake.Identity(username: "concorrente.prov");
        await db.Store.AddAsync(identity, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser));

        using var stop = new CancellationTokenSource();
        var writer = Task.Run(async () =>
        {
            // cada alteração de versão registra a operação NA MESMA transação; o "worker" conclui em seguida
            try
            {
            for (long v = 1; v <= 40; v++)
            {
                var edit = await db.Store.UpdateProfileAsync(identity.PersonId, v, new ProfileChanges(FullName: PersonName.Create($"Nome Versao {(char)('A' + (int)(v % 26))} Silva").Value), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.UpdateUser));
                Assert.True(edit.Succeeded);
                while (await queue.AcquireNextAsync(TimeSpan.FromMinutes(5)) is { } lease) Assert.True((await queue.CompleteAsync(lease)).Succeeded);
            }

            }
            finally
            {
                stop.Cancel();
            }
        });

        var reads = 0;
        var contradictions = new List<string>();
        while (!stop.IsCancellationRequested)
        {
            var s = (await reader.GetProvisioningAsync(identity.PersonId)).Summary!;
            reads++;
            // todo incremento de versão cria a operação correspondente na mesma transação: um snapshot coerente nunca mostra versão sem operação…
            if (s.OverallStatus == AdminProvisioningState.OutOfSync || s.OverallStatus == AdminProvisioningState.NotProvisioned) contradictions.Add($"{s.OverallStatus} v{s.IdentityVersion}");
            // …nem "sincronizado" com trabalho aberto, nem "pendente" sem nada aberto
            var open = s.PendingCount + s.ProcessingCount + s.FailedCount + s.ReconciliationRequiredCount;
            if (s.OverallStatus == AdminProvisioningState.Synchronized && (open != 0 || s.LastSucceededIdentityVersion != s.IdentityVersion)) contradictions.Add($"Synchronized incoerente v{s.IdentityVersion}");
            if (s.OverallStatus == AdminProvisioningState.Pending && s.PendingCount == 0) contradictions.Add("Pending sem pendência");
        }

        await writer;
        Assert.True(reads > 5);
        Assert.Empty(contradictions);
        var final = (await reader.GetProvisioningAsync(identity.PersonId)).Summary!;
        Assert.Equal((AdminProvisioningState.Synchronized, 41L), (final.OverallStatus, final.IdentityVersion));
    }

    [Fact]
    public void O_registro_nao_carrega_posse_erro_cpf_nem_dados_pessoais()
    {
        var names = typeof(AdminProvisioningSummary).GetProperties().Select(p => p.Name).Concat(typeof(AdminProvisioningOperation).GetProperties().Select(p => p.Name)).ToArray();
        foreach (var w in new[] { "Lease", "Token", "Error", "Cpf", "Hmac", "Cipher", "Email", "Name", "OperationId", "Password" })
            Assert.DoesNotContain(names, n => n.Contains(w, StringComparison.OrdinalIgnoreCase));
    }
}
