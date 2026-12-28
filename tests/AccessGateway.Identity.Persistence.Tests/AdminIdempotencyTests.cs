using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.6.11 — tabela <c>admin_idempotency_keys</c>, reivindicação transacional da chave, concorrência e migration reversível.</summary>
public class AdminIdempotencyTests
{
    private const string Iss = "https://auth.example.test";

    private static AdminIdempotency Idem(byte k = 1, byte f = 2, byte a = 3) => new(Enumerable.Repeat(k, 32).ToArray(), Enumerable.Repeat(f, 32).ToArray(), Enumerable.Repeat(a, 32).ToArray());

    private static AdminAuditEntry Audit(string corr = "c-1") => AdminAuditEntry.TryCreate(Iss, "sub-1", AdminAuditOperation.CreateUser, corr)!;

    private static ProvisioningIntent Intent() => new(Guid.NewGuid(), ProvisioningKind.CreateUser);

    private static async Task<(long Identities, long Reservations, long Ops, long Audit, long Keys)> Counts(TestDatabase db)
        => (await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"), await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"),
            await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"), await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events"),
            await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_idempotency_keys"));

    private static async Task<string?> SqlState(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
    }

    [Fact]
    public void Os_identificadores_tem_32_bytes_e_o_ToString_nao_expoe_nada()
    {
        Assert.Throws<ArgumentException>(() => new AdminIdempotency(new byte[31], new byte[32], new byte[32]));
        Assert.Throws<ArgumentException>(() => new AdminIdempotency(new byte[32], new byte[33], new byte[32]));
        Assert.Throws<ArgumentException>(() => new AdminIdempotency(new byte[32], new byte[32], []));
        Assert.Equal("AdminIdempotency(***)", Idem().ToString());
    }

    [PgFact]
    public async Task A_tabela_tem_so_valores_nao_reversiveis_fk_adiada_e_gatilhos_contra_alteracao()
    {
        await using var db = await TestDatabase.CreateAsync();
        await using (var cmd = db.DataSource.CreateCommand("SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='admin_idempotency_keys' ORDER BY ordinal_position"))
        await using (var r = await cmd.ExecuteReaderAsync())
        {
            var cols = new List<string>();
            while (await r.ReadAsync()) cols.Add(r.GetString(0));
            Assert.Equal(["key_id", "request_fingerprint", "actor_id", "person_id", "operation", "state", "created_at", "completed_at"], cols);
        }

        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM pg_constraint WHERE conname = 'fk_admin_idem_identity' AND condeferrable AND condeferred")); // FK adiada até o COMMIT
        var identity = Fake.Identity(username: "idem.tabela");
        Assert.True((await db.Store.AddAsync(identity, Fake.Protected(), default, Intent(), Audit(), Idem())).Succeeded);
        foreach (var sql in new[] { "UPDATE identity.admin_idempotency_keys SET state = 'Completed'", "DELETE FROM identity.admin_idempotency_keys", "TRUNCATE identity.admin_idempotency_keys" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, sql));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, "INSERT INTO identity.admin_idempotency_keys (key_id, request_fingerprint, actor_id, person_id, operation, state) VALUES (decode('00', 'hex'), decode(repeat('cd', 32), 'hex'), decode(repeat('ef', 32), 'hex'), gen_random_uuid(), 'CreateUser', 'Completed')")); // 1 byte ≠ 32
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, $"INSERT INTO identity.admin_idempotency_keys (key_id, request_fingerprint, actor_id, person_id, operation, state) VALUES (decode(repeat('01', 32), 'hex'), decode(repeat('cd', 32), 'hex'), decode(repeat('ef', 32), 'hex'), '{identity.PersonId}', 'Qualquer', 'Completed')"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_idempotency_keys"));
        // identidade sem resultado e resultado sem identidade: a FK adiada recusa o commit de um resultado órfão
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, await SqlState(db, "INSERT INTO identity.admin_idempotency_keys (key_id, request_fingerprint, actor_id, person_id, operation, state) VALUES (decode(repeat('09', 32), 'hex'), decode(repeat('cd', 32), 'hex'), decode(repeat('ef', 32), 'hex'), gen_random_uuid(), 'CreateUser', 'Completed')"));
    }

    [PgFact]
    public async Task Cadastro_confirmado_grava_identidade_reserva_outbox_auditoria_e_chave_na_mesma_transacao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "idem.atomico");
        var added = await db.Store.AddAsync(identity, Fake.Protected(), default, Intent(), Audit(), Idem());
        Assert.True(added.Succeeded);
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(db));
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.admin_idempotency_keys k JOIN identity.identities i ON i.id = k.person_id JOIN identity.provisioning_operations o ON o.person_id = i.id JOIN identity.admin_audit_events a ON a.person_id = i.id WHERE k.created_at = i.created_at AND k.created_at = o.created_at AND k.created_at = a.occurred_at AND k.completed_at = k.created_at AND i.id = '{identity.PersonId}'")); // um único now()
        var lookup = await new AdminIdempotencyStore(db.DataSource).LookupAsync(Idem());
        Assert.Equal((IdempotencyStatus.SameRequest, identity.PersonId), (lookup.Status, lookup.PersonId));
        Assert.Equal(IdempotencyStatus.DifferentRequest, (await new AdminIdempotencyStore(db.DataSource).LookupAsync(Idem(f: 9))).Status);
        Assert.Equal(IdempotencyStatus.NotFound, (await new AdminIdempotencyStore(db.DataSource).LookupAsync(Idem(k: 7))).Status);
    }

    [PgFact]
    public async Task Reenvio_e_reutilizacao_indevida_nao_gravam_nada()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.True((await db.Store.AddAsync(Fake.Identity(username: "idem.primeira"), Fake.Protected(), default, Intent(), Audit("c-a"), Idem())).Succeeded);
        var before = await Counts(db);

        var replay = await db.Store.AddAsync(Fake.Identity(username: "idem.segunda"), Fake.Protected(), default, Intent(), Audit("c-b"), Idem()); // mesma chave e impressão
        Assert.Equal(StoreError.IdempotencyReplay, replay.Error);
        var conflict = await db.Store.AddAsync(Fake.Identity(username: "idem.terceira"), Fake.Protected(), default, Intent(), Audit("c-c"), Idem(f: 8)); // mesma chave, impressão diferente
        Assert.Equal(StoreError.IdempotencyKeyConflict, conflict.Error);
        Assert.Equal(before, await Counts(db)); // nem identidade, nem reserva, nem outbox, nem auditoria, nem chave
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations WHERE username IN ('idem.segunda', 'idem.terceira')"));

        // sem idempotência o comportamento anterior é o mesmo (a API é que sempre a envia)
        Assert.True((await db.Store.AddAsync(Fake.Identity(username: "idem.livre"), Fake.Protected(), default, Intent(), Audit("c-d"))).Succeeded);
        Assert.Equal(before.Keys, (await Counts(db)).Keys);
    }

    [PgFact]
    public async Task Falhas_depois_da_reivindicacao_desfazem_a_chave_e_tudo_o_mais()
    {
        await using var db = await TestDatabase.CreateAsync();
        await db.ExecAsync("CREATE FUNCTION public.zz_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'recusado'; END $$");
        foreach (var table in new[] { "identity.provisioning_operations", "identity.admin_audit_events", "identity.admin_idempotency_keys", "identity.username_reservations" })
        {
            await db.ExecAsync($"CREATE TRIGGER zz_fail BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION public.zz_fail()");
            await Assert.ThrowsAnyAsync<Exception>(() => db.Store.AddAsync(Fake.Identity(username: "idem.falha"), Fake.Protected(), default, Intent(), Audit(), Idem()));
            Assert.Equal((0L, 0L, 0L, 0L, 0L), await Counts(db)); // nenhuma gravação sobrou, inclusive a chave
            await db.ExecAsync($"DROP TRIGGER zz_fail ON {table}");
        }

        Assert.True((await db.Store.AddAsync(Fake.Identity(username: "idem.falha"), Fake.Protected(), default, Intent(), Audit(), Idem())).Succeeded); // a mesma chave segue utilizável
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(db));
    }

    [PgFact]
    public async Task Dez_cadastros_simultaneos_com_a_mesma_chave_geram_uma_unica_identidade()
    {
        await using var db = await TestDatabase.CreateAsync();
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => db.Store.AddAsync(Fake.Identity(username: $"idem.par{i}"), Fake.Protected(), default, Intent(), Audit($"c-{i}"), Idem())));
        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.Equal(9, results.Count(r => r.Error == StoreError.IdempotencyReplay));
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(db));
    }

    [PgFact]
    public async Task A_concorrente_espera_o_desfecho_da_primeira_confirmada_vira_reenvio_desfeita_executa()
    {
        await using var db = await TestDatabase.CreateAsync();
        // A segura a transação aberta por ~0,7 s (gatilho de laboratório); B chega no meio e precisa ESPERAR o desfecho de A
        await db.ExecAsync("CREATE FUNCTION public.zz_slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.username = 'idem.lenta' THEN PERFORM pg_sleep(0.7); END IF; RETURN NEW; END $$");
        await db.ExecAsync("CREATE TRIGGER zz_slow BEFORE INSERT ON identity.identities FOR EACH ROW EXECUTE FUNCTION public.zz_slow()");
        var a = Task.Run(() => db.Store.AddAsync(Fake.Identity(username: "idem.lenta"), Fake.Protected(), default, Intent(), Audit("c-a"), Idem()));
        await Task.Delay(250);
        var started = DateTimeOffset.UtcNow;
        var b = await db.Store.AddAsync(Fake.Identity(username: "idem.rapida"), Fake.Protected(), default, Intent(), Audit("c-b"), Idem());
        Assert.True(DateTimeOffset.UtcNow - started >= TimeSpan.FromMilliseconds(250)); // B esperou por A (índice único), não executou em paralelo
        Assert.True((await a).Succeeded);
        Assert.Equal(StoreError.IdempotencyReplay, b.Error);
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(db));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities WHERE username = 'idem.lenta'"));
        // A desfeita: B (mesma chave, outro usuário) espera, vê a chave livre e executa
        await db.ExecAsync("CREATE FUNCTION public.zz_slow_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.username = 'idem.falha.a' THEN PERFORM pg_sleep(0.7); RAISE EXCEPTION 'recusado'; END IF; RETURN NEW; END $$");
        await db.ExecAsync("CREATE TRIGGER zz_slow_fail BEFORE INSERT ON identity.identities FOR EACH ROW EXECUTE FUNCTION public.zz_slow_fail()");
        var failing = Task.Run(async () =>
        {
            try { await db.Store.AddAsync(Fake.Identity(username: "idem.falha.a"), Fake.Protected(), default, Intent(), Audit("c-x"), Idem(k: 5, f: 5)); return false; } catch (Exception) { return true; }
        });
        await Task.Delay(250);
        var second = await db.Store.AddAsync(Fake.Identity(username: "idem.falha.b"), Fake.Protected(), default, Intent(), Audit("c-y"), Idem(k: 5, f: 5));
        Assert.True(await failing); // a primeira falhou e foi desfeita
        Assert.True(second.Succeeded); // a segunda esperou, viu a chave livre e executou
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities WHERE username LIKE 'idem.falha.%'"));

    }

    [PgFact]
    public async Task Consulta_com_a_tabela_ausente_falha_em_vez_de_dizer_nao_encontrado()
    {
        await using var db = await TestDatabase.CreateAsync();
        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("AdminIdempotencyKeys"));
        await Assert.ThrowsAsync<PostgresException>(() => new AdminIdempotencyStore(db.DataSource).LookupAsync(Idem()));
    }

    [PgFact]
    public async Task Migration_aplica_reverte_e_reaplica_so_a_idempotencia_preservando_identidades_outbox_e_auditoria()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.True((await db.Store.AddAsync(Fake.Identity(username: "idem.migra"), Fake.Protected(), default, Intent(), Audit(), Idem())).Succeeded);
        var snapshot = "SELECT concat((SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities), '|', (SELECT string_agg(operation_id::text, ',' ORDER BY sequence) FROM identity.provisioning_operations), '|', (SELECT string_agg(event_id::text, ',' ORDER BY event_id) FROM identity.admin_audit_events))";
        var before = await db.ScalarAsync<string>(snapshot);
        var objectsSql = "SELECT string_agg(c.relname || ':' || c.relkind::text, ',' ORDER BY c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='identity' AND c.relname NOT LIKE '%admin_idem%' AND c.relname NOT LIKE '%invitation%' AND c.relname NOT LIKE '%password_setup%' AND c.relname NOT LIKE '%application%' AND c.relname NOT LIKE '%oidc%' AND c.relname NOT LIKE '%user_profiles%' AND c.relname NOT LIKE '%authorization_decision%'";
        var objects = await db.ScalarAsync<string>(objectsSql);

        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("AdminIdempotencyKeys"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='identity' AND table_name='admin_idempotency_keys'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' AND proname LIKE '%admin_idem%'"));
        Assert.Equal(before, await db.ScalarAsync<string>(snapshot));
        Assert.Equal(objects, await db.ScalarAsync<string>(objectsSql));

        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='identity' AND table_name='admin_idempotency_keys'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_idempotency_keys")); // a reversão descarta os resultados (documentado)
        Assert.True((await db.Store.AddAsync(Fake.Identity(username: "idem.migra.2"), Fake.Protected(), default, Intent(), Audit("c-2"), Idem(k: 6, f: 6))).Succeeded);
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, "DELETE FROM identity.admin_idempotency_keys")); // gatilho recriado
        Assert.Equal(objects, await db.ScalarAsync<string>(objectsSql));

        await IdentityDatabase.RevertAsync(db.DataSource, "0");
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='identity' AND table_name='admin_idempotency_keys'"));
    }
}
