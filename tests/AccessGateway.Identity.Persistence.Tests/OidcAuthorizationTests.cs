using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.9.2 — vínculos OIDC ↔ PersonId, leitura de autorização por visão específica e migration reversível.</summary>
public class OidcAuthorizationTests
{
    private const string Iss = "https://auth.example.test";

    private static AdminAuditEntry Audit(AdminAuditOperation op) => AdminAuditEntry.TryCreate("https://auth.example.test", "sub-admin", op, "c-1")!;

    private static async Task<Guid> Person(TestDatabase db, string status = "Active")
    {
        var identity = Fake.Identity();
        Assert.True((await db.Store.AddAsync(identity, Fake.Protected())).Succeeded);
        if (status != "Pending") await db.ExecAsync($"UPDATE identity.identities SET status = '{status}' WHERE id = '{identity.PersonId}'");
        return identity.PersonId;
    }

    private static async Task<ApplicationItem> App(ApplicationStore s, string key, bool enabled = true)
        => (await s.CreateAsync(key, "N " + key, null, enabled, Audit(AdminAuditOperation.CreateApplication))).Application!;

    private static Task<AccessWriteResult> Grant(ApplicationStore s, Guid person, Guid app, AccessLevel level, long version = 0)
        => s.SetAccessAsync(person, app, level, version, Audit(AdminAuditOperation.GrantApplicationAccess), Audit(AdminAuditOperation.ChangeApplicationAccess));

    [Fact]
    public void Regras_de_emissor_e_subject()
    {
        Assert.Null(OidcRules.ValidateIssuer("https://auth.example.com"));
        Assert.Null(OidcRules.ValidateIssuer("https://auth.example.com/realm/x"));
        foreach (var bad in new[] { null, "", "auth.example.com", "ftp://x", "https://u:p@x", "https://x?y=1", "https://x#f", "https://x y", new string('a', 300) })
            Assert.NotNull(OidcRules.ValidateIssuer(bad));
        Assert.Null(OidcRules.ValidateSubject("8f6e1d0e-2f4a-4c1b-9a77-1d3f7a0c9b11"));
        foreach (var bad in new[] { null, "", "com espaço", "acentuação", new string('a', 257), "tab\t" }) Assert.NotNull(OidcRules.ValidateSubject(bad));
    }

    [PgFact]
    public async Task Decisao_exige_vinculo_explicito_identidade_Active_aplicacao_habilitada_e_nivel()
    {
        await using var db = await TestDatabase.CreateAsync();
        var apps = new ApplicationStore(db.DataSource);
        var links = new OidcLinkStore(db.DataSource);
        var reader = new AuthorizationReader(db.DataSource);
        var on = await App(apps, "ligada");
        var off = await App(apps, "desligada", enabled: false);
        await App(apps, "semvinculo");
        var person = await Person(db);
        Assert.Equal(OidcLinkOutcome.Created, await links.LinkAsync(person, Iss, "sub-1", Audit(AdminAuditOperation.LinkOidcIdentity)));
        await Grant(apps, person, on.ApplicationId, AccessLevel.Admin);
        await Grant(apps, person, off.ApplicationId, AccessLevel.User);

        var ok = await reader.DecideAsync(Iss, "sub-1", "ligada");
        Assert.Equal((true, AccessLevel.Admin, AccessReason.Granted), (ok.Allowed, ok.Level, ok.Reason));
        Assert.Equal(AccessReason.ApplicationDisabled, (await reader.DecideAsync(Iss, "sub-1", "desligada")).Reason);
        Assert.Equal(AccessReason.NoBinding, (await reader.DecideAsync(Iss, "sub-1", "semvinculo")).Reason);
        Assert.Equal(AccessReason.NoBinding, (await reader.DecideAsync(Iss, "sub-1", "inexistente")).Reason); // aplicação inexistente
        Assert.Equal(AccessReason.NoBinding, (await reader.DecideAsync(Iss, "sub-desconhecido", "ligada")).Reason); // identidade OIDC desconhecida
        Assert.Equal(AccessReason.NoBinding, (await reader.DecideAsync("https://outro.example.test", "sub-1", "ligada")).Reason); // mesmo subject, outro emissor
        foreach (var status in new[] { "Pending", "Disabled" })
        {
            await db.ExecAsync($"UPDATE identity.identities SET status = '{status}' WHERE id = '{person}'");
            var d = await reader.DecideAsync(Iss, "sub-1", "ligada");
            Assert.Equal((false, null, AccessReason.IdentityNotActive), (d.Allowed, d.Level, d.Reason));
        }

        await db.ExecAsync($"UPDATE identity.identities SET status = 'Active' WHERE id = '{person}'");
        Assert.True((await reader.DecideAsync(Iss, "sub-1", "ligada")).Allowed);
        await new ApplicationStore(db.DataSource).RevokeAsync(person, on.ApplicationId, 1, Audit(AdminAuditOperation.RevokeApplicationAccess));
        Assert.False((await reader.DecideAsync(Iss, "sub-1", "ligada")).Allowed); // revogação refletida na consulta seguinte
        // entradas malformadas nunca viram permissão
        foreach (var (i, s, k) in new[] { ("", "sub-1", "ligada"), (Iss, "", "ligada"), (Iss, "sub-1", ""), (Iss, "sub-1", "Ligada"), ("lixo", "sub-1", "ligada") })
            Assert.False((await reader.DecideAsync(i, s, k)).Allowed);
    }

    [PgFact]
    public async Task Dois_emissores_com_o_mesmo_subject_resolvem_pessoas_diferentes()
    {
        await using var db = await TestDatabase.CreateAsync();
        var apps = new ApplicationStore(db.DataSource);
        var links = new OidcLinkStore(db.DataSource);
        var reader = new AuthorizationReader(db.DataSource);
        var app = await App(apps, "compartilhada");
        var a = await Person(db);
        var b = await Person(db);
        await links.LinkAsync(a, "https://emissor-a.example.test", "mesmo-sub", Audit(AdminAuditOperation.LinkOidcIdentity));
        await links.LinkAsync(b, "https://emissor-b.example.test", "mesmo-sub", Audit(AdminAuditOperation.LinkOidcIdentity));
        await Grant(apps, a, app.ApplicationId, AccessLevel.Admin);
        Assert.Equal(AccessLevel.Admin, (await reader.DecideAsync("https://emissor-a.example.test", "mesmo-sub", "compartilhada")).Level);
        Assert.False((await reader.DecideAsync("https://emissor-b.example.test", "mesmo-sub", "compartilhada")).Allowed); // b não tem vínculo de acesso
        Assert.False((await reader.DecideAsync("https://emissor-c.example.test", "mesmo-sub", "compartilhada")).Allowed);
    }

    [PgFact]
    public async Task Vinculos_criar_manter_conflitar_e_remover_com_auditoria_sem_o_subject()
    {
        await using var db = await TestDatabase.CreateAsync();
        var links = new OidcLinkStore(db.DataSource);
        var a = await Person(db);
        var b = await Person(db);
        Assert.Equal(OidcLinkOutcome.Created, await links.LinkAsync(a, Iss, "pessoa-a-subject", Audit(AdminAuditOperation.LinkOidcIdentity)));
        Assert.Equal(OidcLinkOutcome.Unchanged, await links.LinkAsync(a, Iss, "pessoa-a-subject", Audit(AdminAuditOperation.LinkOidcIdentity))); // repetido
        Assert.Equal(OidcLinkOutcome.IdentityInUse, await links.LinkAsync(b, Iss, "pessoa-a-subject", Audit(AdminAuditOperation.LinkOidcIdentity))); // o par pertence a outra pessoa
        Assert.Equal(OidcLinkOutcome.PersonAlreadyLinked, await links.LinkAsync(a, Iss, "pessoa-a-outro", Audit(AdminAuditOperation.LinkOidcIdentity))); // um subject por emissor e pessoa
        Assert.Equal(OidcLinkOutcome.Created, await links.LinkAsync(a, "https://outro.example.test", "pessoa-a-subject", Audit(AdminAuditOperation.LinkOidcIdentity))); // outro emissor é outro vínculo
        Assert.Equal(OidcLinkOutcome.PersonNotFound, await links.LinkAsync(Guid.NewGuid(), Iss, "sub-x", Audit(AdminAuditOperation.LinkOidcIdentity)));
        Assert.Equal(2, (await links.ListAsync(a))!.Count);
        Assert.Null(await links.ListAsync(Guid.NewGuid()));
        Assert.Empty((await links.ListAsync(b))!);
        Assert.Equal(2, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'LinkOidcIdentity' AND confirmed_change AND person_id IS NOT NULL")); // só as criações
        Assert.DoesNotContain("pessoa-a-subject", await db.ScalarAsync<string>("SELECT string_agg(row_to_json(e)::text, ' ') FROM identity.admin_audit_events e"));
        Assert.Equal(OidcLinkOutcome.Removed, await links.UnlinkAsync(a, Iss, Audit(AdminAuditOperation.UnlinkOidcIdentity)));
        Assert.Equal(OidcLinkOutcome.NotLinked, await links.UnlinkAsync(a, Iss, Audit(AdminAuditOperation.UnlinkOidcIdentity)));
        Assert.Equal(OidcLinkOutcome.PersonNotFound, await links.UnlinkAsync(Guid.NewGuid(), Iss, Audit(AdminAuditOperation.UnlinkOidcIdentity)));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'UnlinkOidcIdentity' AND confirmed_change"));
        Assert.Equal(OidcLinkOutcome.Created, await links.LinkAsync(b, Iss, "pessoa-a-subject", Audit(AdminAuditOperation.LinkOidcIdentity))); // depois de removido, o par pode ser de outra pessoa
    }

    [PgFact]
    public async Task Vinculos_simultaneos_do_mesmo_par_criam_um_so_e_o_banco_protege_o_resto()
    {
        await using var db = await TestDatabase.CreateAsync();
        var links = new OidcLinkStore(db.DataSource);
        var people = new List<Guid>();
        for (var i = 0; i < 8; i++) people.Add(await Person(db));
        var results = await Task.WhenAll(people.Select(p => Task.Run(() => links.LinkAsync(p, Iss, "disputado", Audit(AdminAuditOperation.LinkOidcIdentity)))));
        Assert.Equal(1, results.Count(r => r == OidcLinkOutcome.Created));
        Assert.Equal(7, results.Count(r => r == OidcLinkOutcome.IdentityInUse));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.oidc_identity_links"));
        var linked = people[Array.IndexOf(results, OidcLinkOutcome.Created)];
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("UPDATE identity.oidc_identity_links SET subject = 'outro'"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync($"UPDATE identity.oidc_identity_links SET person_id = '{people.First(p => p != linked)}'"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("TRUNCATE identity.oidc_identity_links"));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, await db.ErrorOfAsync($"INSERT INTO identity.oidc_identity_links (link_id, issuer, subject, person_id) VALUES (gen_random_uuid(), '{Iss}', 'disputado', '{people.First(p => p != linked)}')"));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, await db.ErrorOfAsync($"INSERT INTO identity.oidc_identity_links (link_id, issuer, subject, person_id) VALUES (gen_random_uuid(), '{Iss}', 'segundo', '{linked}')")); // uma pessoa, um subject por emissor
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, await db.ErrorOfAsync($"INSERT INTO identity.oidc_identity_links (link_id, issuer, subject, person_id) VALUES (gen_random_uuid(), '{Iss}', 'x', gen_random_uuid())"));
        foreach (var bad in new[] { "'sem esquema'", "'ftp://x'", "''" })
            Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync($"INSERT INTO identity.oidc_identity_links (link_id, issuer, subject, person_id) VALUES (gen_random_uuid(), {bad}, 'x', '{linked}')"));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync($"INSERT INTO identity.oidc_identity_links (link_id, issuer, subject, person_id) VALUES (gen_random_uuid(), 'https://x.example.test', 'com espaço', '{linked}')"));
    }

    [PgFact]
    public async Task A_visao_de_decisao_expoe_so_o_necessario_e_a_migration_e_reversivel()
    {
        await using var db = await TestDatabase.CreateAsync();
        var cols = new List<string>();
        await using (var cmd = db.DataSource.CreateCommand("SELECT column_name FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'authorization_decision_source' ORDER BY ordinal_position"))
        await using (var r = await cmd.ExecuteReaderAsync())
            while (await r.ReadAsync()) cols.Add(r.GetString(0));
        Assert.Equal(["issuer", "subject", "person_id", "identity_status", "application_key", "application_enabled", "access_level"], cols); // sem nome, e-mail, CPF, telefone
        var apps = new ApplicationStore(db.DataSource);
        var links = new OidcLinkStore(db.DataSource);
        var app = await App(apps, "reversivel");
        var person = await Person(db);
        await links.LinkAsync(person, Iss, "sub-r", Audit(AdminAuditOperation.LinkOidcIdentity));
        var identities = await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities");
        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("OidcAuthorization"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'identity' AND table_name IN ('oidc_identity_links', 'authorization_decision_source')"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'identity' AND proname LIKE 'oidc%'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation IN ('LinkOidcIdentity', 'UnlinkOidcIdentity')"));
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.applications WHERE application_id = '{app.ApplicationId}'")); // o catálogo (migration anterior) permanece
        Assert.Equal(identities, await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities"));
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.oidc_identity_links")); // nenhum vínculo nasce sozinho
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema = 'identity' AND table_name = 'authorization_decision_source'"));
    }
}
