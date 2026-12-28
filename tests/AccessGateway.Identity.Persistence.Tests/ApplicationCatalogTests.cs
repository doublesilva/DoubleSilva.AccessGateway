using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.9.1 — domínio do catálogo, regras de acesso efetivo, restrições do banco, concorrência e migration reversível.</summary>
public class ApplicationCatalogTests
{
    private static AdminAuditEntry Audit(AdminAuditOperation op, string corr = "c-1") => AdminAuditEntry.TryCreate("https://auth.example.test", "sub-1", op, corr)!;

    private static async Task<Guid> Person(TestDatabase db, string status = "Pending")
    {
        var identity = Fake.Identity();
        Assert.True((await db.Store.AddAsync(identity, Fake.Protected())).Succeeded);
        if (status != "Pending") await db.ExecAsync($"UPDATE identity.identities SET status = '{status}' WHERE id = '{identity.PersonId}'");
        return identity.PersonId;
    }

    private static async Task<ApplicationItem> NewApp(ApplicationStore store, string key = "saldo360", bool enabled = true)
    {
        var r = await store.CreateAsync(key, "Nome " + key, null, enabled, Audit(AdminAuditOperation.CreateApplication));
        Assert.Equal(ApplicationWriteOutcome.Done, r.Outcome);
        return r.Application!;
    }

    private static Task<AccessWriteResult> Set(ApplicationStore s, Guid person, Guid app, AccessLevel level, long version)
        => s.SetAccessAsync(person, app, level, version, Audit(AdminAuditOperation.GrantApplicationAccess), Audit(AdminAuditOperation.ChangeApplicationAccess));

    // ---------- domínio ----------

    [Fact]
    public void Chaves_validas_invalidas_e_reservadas()
    {
        foreach (var ok in new[] { "homeautomation", "saldo360", "jarvis", "ab", "app-1", "a" + new string('b', 30) }) Assert.Null(ApplicationRules.ValidateKey(ok));
        foreach (var bad in new[] { null, "", "a", "1app", "App", "app_x", "app--x", "app-", "-app", "app x", "aplicação", new string('a', 33), "app.x" })
            Assert.Equal("key", ApplicationRules.ValidateKey(bad)?.Field);
        foreach (var reserved in new[] { "gateway", "gateway-admin", "gateway-disabled", "gateway-qualquer", "authelia", "lldap", "admin", "home-admin", "home-user", "roles-saldo360", "service-accounts", "accessgateway" })
            Assert.Equal("Reserved", ApplicationRules.ValidateKey(reserved)?.Code);
        Assert.Equal("Invalid", ApplicationRules.ValidateKey("gateway_x")?.Code);
        Assert.Null(ApplicationRules.ValidateName("  Saldo 360 "));
        Assert.Equal("Required", ApplicationRules.ValidateName("   ")?.Code);
        Assert.Equal("TooLong", ApplicationRules.ValidateName(new string('x', 101))?.Code);
        Assert.Equal("Invalid", ApplicationRules.ValidateName("a\u0007b")?.Code);
        Assert.Null(ApplicationRules.ValidateDescription(null));
        Assert.Equal("TooLong", ApplicationRules.ValidateDescription(new string('x', 501))?.Code);
        Assert.Null(ApplicationRules.NormalizeDescription("   "));
    }

    [Fact]
    public void Acesso_efetivo_exige_vinculo_identidade_ativa_e_aplicacao_habilitada_e_nunca_vem_do_nivel()
    {
        foreach (var status in Enum.GetValues<IdentityStatus>())
            foreach (var enabled in new[] { true, false })
                foreach (AccessLevel? level in new AccessLevel?[] { null, AccessLevel.User, AccessLevel.Admin })
                {
                    var d = ApplicationAccessPolicy.Decide(status, enabled, level);
                    var expected = level is not null && status == IdentityStatus.Active && enabled;
                    Assert.Equal(expected, d.IsEffective);
                    Assert.Equal(level is null ? AccessReason.NoBinding : status != IdentityStatus.Active ? AccessReason.IdentityNotActive : !enabled ? AccessReason.ApplicationDisabled : AccessReason.Granted, d.Reason);
                }
    }

    // ---------- catálogo ----------

    [PgFact]
    public async Task Cadastro_edicao_chave_unica_e_imutavel_sem_exclusao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ApplicationStore(db.DataSource);
        Assert.Empty(await store.ListAsync());
        var app = await NewApp(store, "jarvis");
        Assert.Equal((1L, true), (app.Version, app.IsEnabled));
        Assert.Equal(ApplicationWriteOutcome.KeyInUse, (await store.CreateAsync("jarvis", "Outro", null, true, Audit(AdminAuditOperation.CreateApplication))).Outcome);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'CreateApplication' AND confirmed_change")); // a recusa não deixou evento confirmado
        var upd = await store.UpdateAsync(app.ApplicationId, 1, new ApplicationPatch("Novo nome", true, "descrição", true, false), Audit(AdminAuditOperation.UpdateApplication));
        Assert.Equal((ApplicationWriteOutcome.Done, 2L, false, "Novo nome", "descrição"), (upd.Outcome, upd.Application!.Version, upd.Application.IsEnabled, upd.Application.Name, upd.Application.Description));
        Assert.Equal(ApplicationWriteOutcome.NoChanges, (await store.UpdateAsync(app.ApplicationId, 2, new ApplicationPatch("Novo nome", true, null, false, null), Audit(AdminAuditOperation.UpdateApplication))).Outcome);
        Assert.Equal(ApplicationWriteOutcome.VersionConflict, (await store.UpdateAsync(app.ApplicationId, 1, new ApplicationPatch("Outro", true, null, false, null), Audit(AdminAuditOperation.UpdateApplication))).Outcome);
        Assert.Equal(ApplicationWriteOutcome.NotFound, (await store.UpdateAsync(Guid.NewGuid(), 1, new ApplicationPatch("X", true, null, false, null), Audit(AdminAuditOperation.UpdateApplication))).Outcome);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'UpdateApplication' AND confirmed_change")); // só a alteração real
        var cleared = await store.UpdateAsync(app.ApplicationId, 2, new ApplicationPatch(null, false, null, true, null), Audit(AdminAuditOperation.UpdateApplication));
        Assert.Null(cleared.Application!.Description);
        // banco: chave/ids/criação imutáveis, sem DELETE/TRUNCATE, restrições de formato
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("UPDATE identity.applications SET \"key\" = 'outra'"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("UPDATE identity.applications SET application_id = gen_random_uuid()"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("UPDATE identity.applications SET created_at = now() + interval '1 day'"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("DELETE FROM identity.applications"));
        Assert.Contains(await db.ErrorOfAsync("TRUNCATE identity.applications"), new[] { PostgresErrorCodes.InsufficientPrivilege, PostgresErrorCodes.FeatureNotSupported }); // o PostgreSQL já recusa (referenciada por FK); o gatilho cobre o resto
        foreach (var bad in new[] { "'Maiuscula'", "'a'", "'app--x'", "'app-'", "'1app'" })
            Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync($"INSERT INTO identity.applications (application_id, \"key\", name, is_enabled) VALUES (gen_random_uuid(), {bad}, 'N', true)"));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("INSERT INTO identity.applications (application_id, \"key\", name, is_enabled) VALUES (gen_random_uuid(), 'okkey', ' N ', true)"));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.applications SET version = 0"));
    }

    // ---------- vínculos ----------

    [PgFact]
    public async Task Conceder_alterar_manter_e_revogar_com_versao_esperada_e_um_evento_por_alteracao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ApplicationStore(db.DataSource);
        var person = await Person(db);
        var app = await NewApp(store);
        var other = await NewApp(store, "jarvis");
        Assert.Equal(ApplicationWriteOutcome.VersionConflict, (await Set(store, person, app.ApplicationId, AccessLevel.User, 3)).Outcome); // esperava vínculo que não existe
        var grant = await Set(store, person, app.ApplicationId, AccessLevel.User, 0);
        Assert.Equal((ApplicationWriteOutcome.Done, true, 1L, AccessLevel.User), (grant.Outcome, grant.Created, grant.Version, grant.Level));
        var same = await Set(store, person, app.ApplicationId, AccessLevel.User, 1); // repetida
        Assert.Equal((ApplicationWriteOutcome.NoChanges, 1L), (same.Outcome, same.Version));
        Assert.Equal(ApplicationWriteOutcome.VersionConflict, (await Set(store, person, app.ApplicationId, AccessLevel.Admin, 0)).Outcome); // já existe
        Assert.Equal(ApplicationWriteOutcome.VersionConflict, (await Set(store, person, app.ApplicationId, AccessLevel.Admin, 9)).Outcome);
        var change = await Set(store, person, app.ApplicationId, AccessLevel.Admin, 1);
        Assert.Equal((ApplicationWriteOutcome.Done, false, 2L, AccessLevel.Admin), (change.Outcome, change.Created, change.Version, change.Level));
        var second = await Set(store, person, other.ApplicationId, AccessLevel.User, 0); // níveis diferentes em aplicações diferentes
        Assert.Equal(ApplicationWriteOutcome.Done, second.Outcome);
        Assert.Equal(["Admin", "User"], await Levels(db, person));
        Assert.Equal((1L, 1L), (await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'ChangeApplicationAccess' AND confirmed_change"), await db.ScalarAsync<long>($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'GrantApplicationAccess' AND confirmed_change AND application_id = '{app.ApplicationId}' AND person_id = '{person}'")));
        Assert.Equal(ApplicationWriteOutcome.VersionConflict, (await store.RevokeAsync(person, app.ApplicationId, 1, Audit(AdminAuditOperation.RevokeApplicationAccess))).Outcome); // versão antiga
        var revoke = await store.RevokeAsync(person, app.ApplicationId, 2, Audit(AdminAuditOperation.RevokeApplicationAccess));
        Assert.Equal(ApplicationWriteOutcome.Done, revoke.Outcome);
        Assert.Equal(ApplicationWriteOutcome.NoChanges, (await store.RevokeAsync(person, app.ApplicationId, 0, Audit(AdminAuditOperation.RevokeApplicationAccess))).Outcome); // já sem vínculo
        Assert.Equal(ApplicationWriteOutcome.VersionConflict, (await store.RevokeAsync(person, app.ApplicationId, 2, Audit(AdminAuditOperation.RevokeApplicationAccess))).Outcome);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'RevokeApplicationAccess' AND confirmed_change"));
        Assert.Equal(["User"], await Levels(db, person)); // o histórico não fica em tabela de vínculos: fica na auditoria
        Assert.Equal(ApplicationWriteOutcome.PersonNotFound, (await Set(store, Guid.NewGuid(), app.ApplicationId, AccessLevel.User, 0)).Outcome);
        Assert.Equal(ApplicationWriteOutcome.NotFound, (await Set(store, person, Guid.NewGuid(), AccessLevel.User, 0)).Outcome);
        Assert.Equal(ApplicationWriteOutcome.PersonNotFound, (await store.RevokeAsync(Guid.NewGuid(), app.ApplicationId, 0, Audit(AdminAuditOperation.RevokeApplicationAccess))).Outcome);
        Assert.Equal(ApplicationWriteOutcome.NotFound, (await store.RevokeAsync(person, Guid.NewGuid(), 0, Audit(AdminAuditOperation.RevokeApplicationAccess))).Outcome);
    }

    private static async Task<string[]> Levels(TestDatabase db, Guid person)
    {
        await using var cmd = db.DataSource.CreateCommand($"SELECT access_level FROM identity.application_accesses WHERE person_id = '{person}' ORDER BY 1");
        await using var r = await cmd.ExecuteReaderAsync();
        var l = new List<string>();
        while (await r.ReadAsync()) l.Add(r.GetString(0));
        return l.ToArray();
    }

    [PgFact]
    public async Task Leitura_por_identidade_lista_todo_o_catalogo_com_a_decisao_local_para_cada_estado()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ApplicationStore(db.DataSource);
        var missing = await store.ListForPersonAsync(Guid.NewGuid());
        Assert.False(missing.IdentityFound);
        var person = await Person(db);
        Assert.Empty((await store.ListForPersonAsync(person)).Items); // catálogo vazio, identidade existe
        var on = await NewApp(store, "ligada");
        var off = await NewApp(store, "desligada", enabled: false);
        await NewApp(store, "semvinculo");
        await Set(store, person, on.ApplicationId, AccessLevel.Admin, 0);
        await Set(store, person, off.ApplicationId, AccessLevel.User, 0);
        foreach (var (status, expectedOn) in new[] { ("Pending", false), ("Active", true), ("Disabled", false) })
        {
            await db.ExecAsync($"UPDATE identity.identities SET status = '{status}' WHERE id = '{person}'");
            var result = await store.ListForPersonAsync(person);
            Assert.Equal(["desligada", "ligada", "semvinculo"], result.Items.Select(i => i.Application.Key).ToArray());
            var byKey = result.Items.ToDictionary(i => i.Application.Key);
            Assert.Equal(expectedOn, byKey["ligada"].Decision.IsEffective);
            Assert.Equal(status == "Active" ? AccessReason.Granted : AccessReason.IdentityNotActive, byKey["ligada"].Decision.Reason);
            Assert.False(byKey["desligada"].Decision.IsEffective); // aplicação desabilitada nunca concede
            Assert.Equal(status == "Active" ? AccessReason.ApplicationDisabled : AccessReason.IdentityNotActive, byKey["desligada"].Decision.Reason);
            Assert.Equal((null, 0L, AccessReason.NoBinding), (byKey["semvinculo"].Level, byKey["semvinculo"].AccessVersion, byKey["semvinculo"].Decision.Reason)); // ausência de vínculo = sem permissão
            Assert.Equal((AccessLevel.Admin, 1L), (byKey["ligada"].Level, byKey["ligada"].AccessVersion));
        }
    }

    [PgFact]
    public async Task Concessoes_simultaneas_esperando_a_ausencia_criam_um_unico_vinculo_e_um_unico_evento()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ApplicationStore(db.DataSource);
        var person = await Person(db);
        var app = await NewApp(store);
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => Task.Run(() => Set(store, person, app.ApplicationId, i % 2 == 0 ? AccessLevel.User : AccessLevel.Admin, 0))));
        Assert.Equal(1, results.Count(r => r.Outcome == ApplicationWriteOutcome.Done));
        Assert.Equal(9, results.Count(r => r.Outcome == ApplicationWriteOutcome.VersionConflict));
        Assert.Equal((1L, 1L), (await db.ScalarAsync<long>("SELECT count(*) FROM identity.application_accesses"), await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'GrantApplicationAccess' AND confirmed_change")));
        // alterações e revogações simultâneas da mesma versão: só uma vence
        var changes = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Task.Run(async () =>
        {
            var current = (await store.ListForPersonAsync(person)).Items.Single();
            return await Set(store, person, app.ApplicationId, current.Level == AccessLevel.User ? AccessLevel.Admin : AccessLevel.User, 1);
        })));
        Assert.Equal(1, changes.Count(r => r.Outcome == ApplicationWriteOutcome.Done));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'ChangeApplicationAccess' AND confirmed_change"));
    }

    [PgFact]
    public async Task Auditoria_na_mesma_transacao_falha_na_auditoria_desfaz_tudo()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ApplicationStore(db.DataSource);
        var person = await Person(db);
        var app = await NewApp(store);
        await Set(store, person, app.ApplicationId, AccessLevel.User, 0);
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.application_accesses x ON x.created_at = a.occurred_at WHERE a.operation = 'GrantApplicationAccess' AND a.person_id = '{person}'")); // mesmo now()
        await db.ExecAsync("CREATE FUNCTION public.lab_fail_audit_app() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio'; END $$; CREATE TRIGGER lab_fail_audit_app BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW WHEN (NEW.confirmed_change) EXECUTE FUNCTION public.lab_fail_audit_app()");
        await Assert.ThrowsAsync<PostgresException>(() => store.CreateAsync("falhando", "N", null, true, Audit(AdminAuditOperation.CreateApplication)));
        await Assert.ThrowsAsync<PostgresException>(() => store.UpdateAsync(app.ApplicationId, 1, new ApplicationPatch("Outro", true, null, false, null), Audit(AdminAuditOperation.UpdateApplication)));
        await Assert.ThrowsAsync<PostgresException>(() => Set(store, person, app.ApplicationId, AccessLevel.Admin, 1));
        await Assert.ThrowsAsync<PostgresException>(() => store.RevokeAsync(person, app.ApplicationId, 1, Audit(AdminAuditOperation.RevokeApplicationAccess)));
        var another = await Person(db);
        await Assert.ThrowsAsync<PostgresException>(() => Set(store, another, app.ApplicationId, AccessLevel.User, 0));
        Assert.Equal((1L, 1L, "Nome saldo360", "User"), (await db.ScalarAsync<long>("SELECT count(*) FROM identity.applications"), await db.ScalarAsync<long>("SELECT count(*) FROM identity.application_accesses"),
            await db.ScalarAsync<string>("SELECT name FROM identity.applications"), await db.ScalarAsync<string>($"SELECT access_level FROM identity.application_accesses WHERE person_id = '{person}'"))); // nada mudou
        await db.ExecAsync("DROP TRIGGER lab_fail_audit_app ON identity.admin_audit_events; DROP FUNCTION public.lab_fail_audit_app()");
        Assert.Equal(ApplicationWriteOutcome.Done, (await Set(store, person, app.ApplicationId, AccessLevel.Admin, 1)).Outcome); // a versão não foi consumida
    }

    [PgFact]
    public async Task Restricoes_do_banco_unicidade_chaves_estrangeiras_nivel_imutabilidade_e_sem_truncate()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ApplicationStore(db.DataSource);
        var person = await Person(db);
        var app = await NewApp(store);
        await Set(store, person, app.ApplicationId, AccessLevel.User, 0);
        Assert.Equal(PostgresErrorCodes.UniqueViolation, await db.ErrorOfAsync($"INSERT INTO identity.application_accesses (access_id, person_id, application_id, access_level) VALUES (gen_random_uuid(), '{person}', '{app.ApplicationId}', 'Admin')")); // PersonId + ApplicationId únicos
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, await db.ErrorOfAsync($"INSERT INTO identity.application_accesses (access_id, person_id, application_id, access_level) VALUES (gen_random_uuid(), gen_random_uuid(), '{app.ApplicationId}', 'User')"));
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, await db.ErrorOfAsync($"INSERT INTO identity.application_accesses (access_id, person_id, application_id, access_level) VALUES (gen_random_uuid(), '{person}', gen_random_uuid(), 'User')"));
        foreach (var level in new[] { "'Owner'", "'user'", "''", "'Reader'" })
            Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync($"UPDATE identity.application_accesses SET access_level = {level}"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("UPDATE identity.application_accesses SET person_id = gen_random_uuid()"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("UPDATE identity.application_accesses SET application_id = gen_random_uuid()"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("TRUNCATE identity.application_accesses"));
        Assert.Contains(await db.ErrorOfAsync($"DELETE FROM identity.identities WHERE id = '{person}'"), new[] { PostgresErrorCodes.InsufficientPrivilege, PostgresErrorCodes.RestrictViolation }); // identidades nunca são apagadas (gatilho existente)
    }

    [PgFact]
    public async Task A_migration_e_aditiva_reversivel_e_reaplicavel_e_so_remove_o_que_e_dela()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new ApplicationStore(db.DataSource);
        var person = await Person(db);
        var app = await NewApp(store);
        await Set(store, person, app.ApplicationId, AccessLevel.User, 0);
        var identities = await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities");
        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("ApplicationCatalog"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'identity' AND table_name IN ('applications', 'application_accesses')"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'identity' AND proname LIKE 'application%'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'admin_audit_events' AND column_name = 'application_id'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation IN ('CreateApplication', 'GrantApplicationAccess')")); // só os eventos novos saem
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema = 'identity' AND table_name = 'admin_audit_events_for_read'")); // a visão volta
        Assert.Equal(16, await db.ScalarAsync<int>("SELECT character_maximum_length FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'admin_audit_events' AND column_name = 'operation'"));
        Assert.Equal(identities, await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities"));
        Assert.Equal(PostgresErrorCodes.StringDataRightTruncation, await db.ErrorOfAsync("INSERT INTO identity.admin_audit_events (event_id, actor_issuer, actor_subject, operation, result, correlation_id, confirmed_change) VALUES (gen_random_uuid(), 'i', 's', 'GrantApplicationAccess', 'Failed', 'c', false)")); // a coluna voltou a 16 caracteres
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(2, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'identity' AND table_name IN ('applications', 'application_accesses')"));
        Assert.Equal(32, await db.ScalarAsync<int>("SELECT character_maximum_length FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'admin_audit_events' AND column_name = 'operation'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.applications"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.application_accesses")); // nenhuma permissão nasce sozinha
    }
}
