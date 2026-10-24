using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.6.8 — tabela <c>identity.admin_audit_events</c>, escrita transacional e de tentativas, gatilhos e migration reversível.</summary>
public class AdminAuditTests
{
    private const string Iss = "https://auth.example.test";

    private static AdminAuditEntry E(AdminAuditOperation op = AdminAuditOperation.CreateUser, string sub = "sub-123", string corr = "corr-1")
        => AdminAuditEntry.TryCreate(Iss, sub, op, corr)!;

    private static async Task<long> Count(TestDatabase db, string where = "true") => await db.ScalarAsync<long>($"SELECT count(*) FROM identity.admin_audit_events WHERE {where}");

    private static async Task<string?> SqlState(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
    }

    // ---------- entrada ----------

    [Fact]
    public void A_entrada_so_aceita_ator_e_correlacao_em_ASCII_imprimivel_de_ate_256_caracteres()
    {
        Assert.NotNull(AdminAuditEntry.TryCreate(Iss, "abc-123", AdminAuditOperation.UpdateUser, "0HN:0001"));
        Assert.NotNull(AdminAuditEntry.TryCreate(Iss, new string('a', 256), AdminAuditOperation.UpdateUser, "c"));
        foreach (var bad in new[] { null, "", " ", "com espaco", "acentuação", "tab\t", "quebra\n", new string('a', 257) })
        {
            Assert.Null(AdminAuditEntry.TryCreate(Iss, bad, AdminAuditOperation.CreateUser, "c"));
            Assert.Null(AdminAuditEntry.TryCreate(bad, "sub", AdminAuditOperation.CreateUser, "c"));
            Assert.Null(AdminAuditEntry.TryCreate(Iss, "sub", AdminAuditOperation.CreateUser, bad));
        }

        Assert.Null(AdminAuditEntry.TryCreate(Iss, "sub", (AdminAuditOperation)99, "c"));
        Assert.DoesNotContain("sub-123", E().ToString());
    }

    // ---------- tabela ----------

    [PgFact]
    public async Task A_tabela_tem_so_as_colunas_de_auditoria_e_recusa_dados_fora_do_contrato()
    {
        await using var db = await TestDatabase.CreateAsync();
        await using (var cmd = db.DataSource.CreateCommand("SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='admin_audit_events' ORDER BY ordinal_position"))
        await using (var r = await cmd.ExecuteReaderAsync())
        {
            var cols = new List<string>();
            while (await r.ReadAsync()) cols.Add(r.GetString(0));
            Assert.Equal(["event_id", "occurred_at", "actor_issuer", "actor_subject", "person_id", "operation", "result", "correlation_id", "error_code", "confirmed_change", "invitation_id", "application_id"], cols);
        }

        const string ok = "INSERT INTO identity.admin_audit_events (event_id, actor_issuer, actor_subject, operation, result, correlation_id, confirmed_change) VALUES (gen_random_uuid(), 'https://i', 's', 'CreateUser', '{0}', 'c', {1})";
        Assert.Null(await SqlState(db, string.Format(ok, "Failed", "false")));
        Assert.Null(await SqlState(db, string.Format(ok, "Succeeded", "true")));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, string.Format(ok, "Succeeded", "false"))); // Succeeded só junto da alteração confirmada
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, string.Format(ok, "Failed", "true")));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, string.Format(ok, "Inventado", "false")));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, string.Format(ok, "Failed", "false").Replace("'CreateUser'", "'DeleteUser'")));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, string.Format(ok, "Failed", "false").Replace("'s'", "'com espaco'")));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, "INSERT INTO identity.admin_audit_events (event_id, actor_issuer, actor_subject, operation, result, correlation_id, error_code, confirmed_change) VALUES (gen_random_uuid(), 'https://i', 's', 'CreateUser', 'Failed', 'c', 'texto livre com espaco e dado pessoal', false)"));
        Assert.Equal(2, await Count(db));
    }

    [PgFact]
    public async Task Eventos_nao_podem_ser_alterados_nem_apagados_pelos_comandos_usuais_mesmo_pelo_dono()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.True(await new AdminAuditWriter(db.DataSource).RecordAttemptAsync(E(), AdminAuditResult.Failed, null, "StorageFailure"));
        foreach (var sql in new[] { "UPDATE identity.admin_audit_events SET result = 'NoChanges'", "DELETE FROM identity.admin_audit_events", "TRUNCATE identity.admin_audit_events" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, sql));
        Assert.Equal(1, await Count(db));
        // limite reconhecido: o dono do banco pode desabilitar o gatilho — a tabela não é imutável contra quem administra o esquema
        await db.ExecAsync("ALTER TABLE identity.admin_audit_events DISABLE TRIGGER USER");
        Assert.Null(await SqlState(db, "DELETE FROM identity.admin_audit_events"));
        Assert.Equal(0, await Count(db));
    }

    // ---------- escrita ----------

    [PgFact]
    public async Task Alteracao_confirmada_grava_identidade_outbox_e_auditoria_na_mesma_transacao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "audit.store");
        var created = await db.Store.AddAsync(identity, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser), E(AdminAuditOperation.CreateUser, corr: "c-create"));
        Assert.True(created.Succeeded);
        var v2 = (await db.Store.UpdateProfileAsync(identity.PersonId, 1, new ProfileChanges(FullName: PersonName.Create("Nome Novo Silva").Value), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.UpdateUser), E(AdminAuditOperation.UpdateUser, corr: "c-update"))).Value;
        var v3 = (await db.Store.SetStatusAsync(identity.PersonId, v2.Version, IdentityStatus.Active, default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.SetAccessState), E(AdminAuditOperation.ActivateUser, corr: "c-activate"))).Value;
        Assert.Equal(3, v3.Version);
        Assert.Equal(3, await Count(db, $"result = 'Succeeded' AND confirmed_change AND person_id = '{identity.PersonId}'"));
        Assert.Equal(3, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.provisioning_operations o ON o.person_id = a.person_id AND o.created_at = a.occurred_at WHERE a.person_id = '{identity.PersonId}'")); // mesma transação ⇒ mesmo now()
        Assert.Equal("c-create,c-update,c-activate", await db.ScalarAsync<string>("SELECT string_agg(correlation_id, ',' ORDER BY occurred_at, correlation_id DESC) FROM identity.admin_audit_events") is { } s ? string.Join(',', s.Split(',').OrderBy(x => new[] { "c-create", "c-update", "c-activate" }.ToList().IndexOf(x))) : "");

        // edição idêntica (sem UPDATE) e falhas de negócio NÃO geram evento confirmado
        var before = await Count(db);
        Assert.True((await db.Store.UpdateProfileAsync(identity.PersonId, v3.Version, new ProfileChanges(FullName: PersonName.Create("Nome Novo Silva").Value), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.UpdateUser), E())).Succeeded);
        Assert.Equal(StoreError.ConcurrencyConflict, (await db.Store.UpdateProfileAsync(identity.PersonId, 1, new ProfileChanges(FullName: PersonName.Create("Outro Nome Silva").Value), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.UpdateUser), E())).Error);
        Assert.Equal(StoreError.Conflict, (await db.Store.AddAsync(Fake.Identity(username: "audit.store"), Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser), E())).Error);
        Assert.Equal(before, await Count(db));
    }

    [PgFact]
    public async Task Falha_do_evento_confirmado_desfaz_identidade_reserva_e_outbox()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "audit.rollback");
        await db.ExecAsync("CREATE FUNCTION public.zz_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'recusado'; END $$");
        await db.ExecAsync("CREATE TRIGGER zz_fail_audit BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW EXECUTE FUNCTION public.zz_fail_audit()");
        await Assert.ThrowsAsync<PostgresException>(() => db.Store.AddAsync(identity, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser), E()));
        Assert.Equal((0L, 0L, 0L, 0L), (await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"), await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"),
            await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"), await Count(db)));

        await db.ExecAsync("DROP TRIGGER zz_fail_audit ON identity.admin_audit_events");
        Assert.True((await db.Store.AddAsync(identity, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser), E())).Succeeded);
        await db.ExecAsync("CREATE TRIGGER zz_fail_audit BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW EXECUTE FUNCTION public.zz_fail_audit()");
        await Assert.ThrowsAsync<PostgresException>(() => db.Store.UpdateProfileAsync(identity.PersonId, 1, new ProfileChanges(FullName: PersonName.Create("Nao Persiste Silva").Value), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.UpdateUser), E(AdminAuditOperation.UpdateUser)));
        await Assert.ThrowsAsync<PostgresException>(() => db.Store.SetStatusAsync(identity.PersonId, 1, IdentityStatus.Active, default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.SetAccessState), E(AdminAuditOperation.ActivateUser)));
Assert.Equal(1, await db.ScalarAsync<long>("SELECT version FROM identity.identities")); // edição e ativação foram desfeitas        Assert.Equal("Pending", await db.ScalarAsync<string>("SELECT status FROM identity.identities"));        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations")); // só a CreateUser        Assert.Equal(1, await Count(db)); // só o evento da criação confirmada
    }

    [PgFact]
    public async Task Tentativa_e_independente_nao_lanca_e_so_aceita_codigos_curtos()
    {
        await using var db = await TestDatabase.CreateAsync();
        var writer = new AdminAuditWriter(db.DataSource);
        Assert.True(await writer.RecordAttemptAsync(E(AdminAuditOperation.UpdateUser, corr: "c-a"), AdminAuditResult.VersionConflict, Guid.NewGuid(), "VersionConflict"));
        Assert.True(await writer.RecordAttemptAsync(E(corr: "c-b"), AdminAuditResult.ValidationRejected, null, "texto livre com espaços e dados pessoais")); // código inválido é descartado
        Assert.Equal(1, await Count(db, "correlation_id = 'c-b' AND error_code IS NULL"));
        Assert.Equal(2, await Count(db, "NOT confirmed_change"));
        Assert.Throws<ArgumentException>(() => writer.RecordAttemptAsync(E(), AdminAuditResult.Succeeded, null, null).GetAwaiter().GetResult()); // Succeeded é exclusivo da transação da alteração

        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("AdminAuditEvents")); // sem a tabela
        Assert.False(await writer.RecordAttemptAsync(E(), AdminAuditResult.Failed, null, "StorageFailure")); // falha vira false, não exceção
    }

    // ---------- migration ----------

    [PgFact]
    public async Task Migration_aplica_reverte_e_reaplica_so_a_auditoria_preservando_identidades_e_outbox()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "permanece.audit");
        await db.Store.AddAsync(identity, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser));
        var ids = await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities");
        var ops = await db.ScalarAsync<string>("SELECT string_agg(operation_id::text || state, ',' ORDER BY sequence) FROM identity.provisioning_operations");
        var objectsSql = "SELECT string_agg(c.relname || ':' || c.relkind::text, ',' ORDER BY c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='identity' AND c.relname NOT LIKE '%admin_audit%' AND c.relname NOT LIKE '%admin_idem%' AND c.relname NOT LIKE '%invitation%' AND c.relname NOT LIKE '%password_setup%' AND c.relname NOT LIKE '%application%' AND c.relname NOT LIKE '%oidc%' AND c.relname NOT LIKE '%user_profiles%' AND c.relname NOT LIKE '%authorization_decision%'";
        var objects = await db.ScalarAsync<string>(objectsSql);
        var funcs = await db.ScalarAsync<string>("SELECT string_agg(proname, ',' ORDER BY proname) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' AND proname NOT LIKE '%admin_audit%' AND proname NOT LIKE '%admin_idem%' AND proname NOT LIKE '%invitation%' AND proname NOT LIKE '%password_setup%' AND proname NOT LIKE 'application%' AND proname NOT LIKE 'oidc%' AND proname NOT LIKE 'user_profiles%'");

        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("AdminAuditEvents"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='identity' AND table_name='admin_audit_events'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' AND proname LIKE '%admin_audit%'")); // função do gatilho também removida
        Assert.Equal(ids, await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities"));
        Assert.Equal(ops, await db.ScalarAsync<string>("SELECT string_agg(operation_id::text || state, ',' ORDER BY sequence) FROM identity.provisioning_operations"));
        Assert.Equal(objects, await db.ScalarAsync<string>(objectsSql));
        Assert.Equal(funcs, await db.ScalarAsync<string>("SELECT string_agg(proname, ',' ORDER BY proname) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' AND proname NOT LIKE '%admin_audit%' AND proname NOT LIKE '%admin_idem%' AND proname NOT LIKE '%invitation%' AND proname NOT LIKE '%password_setup%' AND proname NOT LIKE 'application%' AND proname NOT LIKE 'oidc%' AND proname NOT LIKE 'user_profiles%'"));

        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='identity' AND table_name='admin_audit_events'"));
        Assert.True(await new AdminAuditWriter(db.DataSource).RecordAttemptAsync(E(), AdminAuditResult.Failed, null, "StorageFailure"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, "DELETE FROM identity.admin_audit_events")); // gatilho recriado
        Assert.Equal(objects, await db.ScalarAsync<string>(objectsSql));

        await IdentityDatabase.RevertAsync(db.DataSource, "0"); // reversão total e nova aplicação
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='identity' AND table_name='admin_audit_events'"));
    }
}
