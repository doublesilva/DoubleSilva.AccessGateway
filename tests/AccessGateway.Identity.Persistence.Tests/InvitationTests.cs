using System.Security.Cryptography;
using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.7.1 — tabela <c>invitations</c>, visão de leitura, criação transacional, leitor e migration reversível.</summary>
public class InvitationTests
{
    private const string Iss = "https://auth.example.test";

    private static byte[] Hash() => SHA256.HashData(RandomNumberGenerator.GetBytes(32));

    private static AdminAuditEntry Audit(string corr = "c-1") => AdminAuditEntry.TryCreate(Iss, "sub-1", AdminAuditOperation.CreateInvitation, corr)!;

    private static Task<InvitationCreateResult> Create(TestDatabase db, string email, int hours = 24, int max = 5, string corr = "c-1")
        => new InvitationStore(db.DataSource).CreateAsync(new NewInvitation(email, Hash(), hours), Audit(corr), Iss, "sub-1", max);

    private static async Task Raw(TestDatabase db, string email, string createdAt, string expiresAt, string? consumed = null, string? revoked = null)
        => await db.ExecAsync($"INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at, consumed_at, revoked_at) VALUES (gen_random_uuid(), '{email}', decode('{Convert.ToHexString(Hash())}', 'hex'), '{Iss}', 's', {createdAt}, {expiresAt}, {consumed ?? "NULL"}, {revoked ?? "NULL"})");

    private static async Task<string?> SqlState(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
    }

    private static async Task<List<string>> Names(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        await using var r = await cmd.ExecuteReaderAsync();
        var l = new List<string>();
        while (await r.ReadAsync()) l.Add(r.GetString(0));
        return l;
    }

    // ---------- tabela, gatilhos e visão ----------

    [PgFact]
    public async Task A_tabela_guarda_so_o_hash_e_recusa_dados_fora_do_contrato()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Equal(["invitation_id", "email", "token_hash", "inviter_issuer", "inviter_subject", "created_at", "expires_at", "consumed_at", "revoked_at", "consumed_person_id"],
            await Names(db, "SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='invitations' ORDER BY ordinal_position"));
        const string ok = "INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at) VALUES (gen_random_uuid(), '{0}', decode('{1}', 'hex'), 'https://i', 's', now(), now() + interval '1 hour')";
        var h = Convert.ToHexString(Hash());
        Assert.Null(await SqlState(db, string.Format(ok, "a@example.test", h)));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, await SqlState(db, string.Format(ok, "b@example.test", h))); // token único
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, string.Format(ok, "c@example.test", "00"))); // hash ≠ 32 bytes
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, string.Format(ok, "D@Example.test", Convert.ToHexString(Hash())))); // e-mail normalizado (minúsculo)
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, string.Format(ok, "e@example.test", Convert.ToHexString(Hash())).Replace("now() + interval '1 hour'", "now() - interval '1 hour'"))); // expira depois de criar
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, string.Format(ok, "f@example.test", Convert.ToHexString(Hash())).Replace("'s'", "'com espaco'")));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, $"INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at, consumed_at, revoked_at) VALUES (gen_random_uuid(), 'g@example.test', decode('{Convert.ToHexString(Hash())}', 'hex'), 'https://i', 's', now(), now() + interval '1 hour', now(), now())")); // consumido E revogado
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.invitations"));
    }

    [PgFact]
    public async Task Gatilhos_so_deixam_consumir_ou_revogar_uma_vez_e_nunca_apagar()
    {
        await using var db = await TestDatabase.CreateAsync();
        await Raw(db, "u1@example.test", "now()", "now() + interval '1 day'");
        await Raw(db, "u2@example.test", "now()", "now() + interval '1 day'");
        foreach (var set in new[] { "email = 'outro@example.test'", "token_hash = decode(repeat('ab', 32), 'hex')", "expires_at = expires_at + interval '1 day'", "created_at = created_at - interval '1 day'", "inviter_subject = 'x'", "invitation_id = gen_random_uuid()" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, $"UPDATE identity.invitations SET {set} WHERE email = 'u1@example.test'"));
        Assert.Null(await SqlState(db, "UPDATE identity.invitations SET consumed_at = now() WHERE email = 'u1@example.test'")); // nulo → valor, uma vez
        foreach (var sql in new[] { "UPDATE identity.invitations SET consumed_at = now() + interval '1 hour' WHERE email = 'u1@example.test'", "UPDATE identity.invitations SET consumed_at = NULL WHERE email = 'u1@example.test'",
                                    "UPDATE identity.invitations SET revoked_at = now() WHERE email = 'u1@example.test'", "DELETE FROM identity.invitations", "TRUNCATE identity.invitations" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, sql));
        Assert.Null(await SqlState(db, "UPDATE identity.invitations SET revoked_at = now() WHERE email = 'u2@example.test'"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, "UPDATE identity.invitations SET consumed_at = now() WHERE email = 'u2@example.test'")); // revogado não é consumido
        Assert.Equal(2, await db.ScalarAsync<long>("SELECT count(*) FROM identity.invitations"));
    }

    [PgFact]
    public async Task A_visao_nao_tem_o_hash_e_calcula_o_status_pelo_relogio_do_banco_com_precedencia()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Equal(["invitation_id", "email", "inviter_issuer", "inviter_subject", "created_at", "expires_at", "consumed_at", "revoked_at", "status"],
            await Names(db, "SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='invitations_for_admin_read' ORDER BY ordinal_position"));
        Assert.DoesNotContain("token", (await db.ScalarAsync<string>("SELECT pg_get_viewdef('identity.invitations_for_admin_read'::regclass)")).Replace("invitations", ""), StringComparison.OrdinalIgnoreCase);
        await Raw(db, "pending@example.test", "now()", "now() + interval '1 day'");
        await Raw(db, "expired@example.test", "now() - interval '3 days'", "now() - interval '1 day'");
        await Raw(db, "revoked@example.test", "now()", "now() + interval '1 day'", revoked: "now()");
        await Raw(db, "consumed@example.test", "now()", "now() + interval '1 day'", consumed: "now()");
        await Raw(db, "consumed.expired@example.test", "now() - interval '3 days'", "now() - interval '1 day'", consumed: "now() - interval '2 days'"); // consumido vence expirado
        await Raw(db, "revoked.expired@example.test", "now() - interval '3 days'", "now() - interval '1 day'", revoked: "now() - interval '2 days'");
        Assert.Equal(["consumed.expired@example.test=Consumed", "consumed@example.test=Consumed", "expired@example.test=Expired", "pending@example.test=Pending", "revoked.expired@example.test=Revoked", "revoked@example.test=Revoked"],
            await Names(db, "SELECT email || '=' || status FROM identity.invitations_for_admin_read ORDER BY email"));
        // a expiração é do relógio: um convite que vence "agora" muda de status sem nenhuma rotina
        await Raw(db, "vence@example.test", "now() - interval '2 seconds'", "now() + interval '1 second'");
        Assert.Equal("Pending", await db.ScalarAsync<string>("SELECT status FROM identity.invitations_for_admin_read WHERE email = 'vence@example.test'"));
        await Task.Delay(1300);
        Assert.Equal("Expired", await db.ScalarAsync<string>("SELECT status FROM identity.invitations_for_admin_read WHERE email = 'vence@example.test'"));
    }

    // ---------- criação ----------

    [PgFact]
    public async Task Criacao_grava_so_o_hash_e_o_evento_de_auditoria_na_mesma_transacao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var hash = Hash();
        var created = await new InvitationStore(db.DataSource).CreateAsync(new NewInvitation("novo@example.test", hash, 48), Audit("c-9"), Iss, "sub-1", 5);
        Assert.Equal(InvitationCreateOutcome.Created, created.Outcome);
        Assert.Equal(TimeSpan.FromHours(48), created.ExpiresAt - created.CreatedAt);
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{created.InvitationId}' AND token_hash = decode('{Convert.ToHexString(hash)}', 'hex') AND inviter_issuer = '{Iss}' AND inviter_subject = 'sub-1' AND consumed_at IS NULL AND revoked_at IS NULL"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events a JOIN identity.invitations i ON i.created_at = a.occurred_at WHERE a.operation = 'CreateInvitation' AND a.result = 'Succeeded' AND a.confirmed_change AND a.person_id IS NULL AND a.correlation_id = 'c-9'")); // um único now()
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities")); // não cria identidade
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations")); // nem outbox
        Assert.Throws<ArgumentException>(() => new InvitationStore(db.DataSource).CreateAsync(new NewInvitation("x@example.test", new byte[5], 1), Audit(), Iss, "s", 5).GetAwaiter().GetResult());
    }

    [PgFact]
    public async Task Email_de_identidade_existente_convite_ativo_e_limite_diario()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "ja.existe", email: "ja.existe@example.test");
        await db.Store.AddAsync(identity, Fake.Protected());
        Assert.Equal(InvitationCreateOutcome.IdentityExists, (await Create(db, "ja.existe@example.test")).Outcome);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.invitations"));

        Assert.Equal(InvitationCreateOutcome.Created, (await Create(db, "alvo@example.test", max: 3)).Outcome);
        Assert.Equal(InvitationCreateOutcome.PendingExists, (await Create(db, "alvo@example.test", max: 3)).Outcome);
        await db.ExecAsync("UPDATE identity.invitations SET revoked_at = now() WHERE email = 'alvo@example.test'"); // revogado libera um novo
        Assert.Equal(InvitationCreateOutcome.Created, (await Create(db, "alvo@example.test", max: 3)).Outcome);
        await db.ExecAsync("UPDATE identity.invitations SET consumed_at = now() WHERE email = 'alvo@example.test' AND revoked_at IS NULL"); // consumido também
        Assert.Equal(InvitationCreateOutcome.Created, (await Create(db, "alvo@example.test", max: 3)).Outcome);
        await db.ExecAsync("UPDATE identity.invitations SET revoked_at = now() WHERE email = 'alvo@example.test' AND revoked_at IS NULL AND consumed_at IS NULL");
        Assert.Equal(InvitationCreateOutcome.LimitReached, (await Create(db, "alvo@example.test", max: 3)).Outcome); // 3 criados em 24 h
        Assert.Equal(3, await db.ScalarAsync<long>("SELECT count(*) FROM identity.invitations WHERE email = 'alvo@example.test'"));

        // convite expirado libera; o limite só conta as últimas 24 horas
        await Raw(db, "velho@example.test", "now() - interval '5 days'", "now() - interval '4 days'");
        await Raw(db, "velho@example.test", "now() - interval '3 days'", "now() - interval '2 days'");
        Assert.Equal(InvitationCreateOutcome.Created, (await Create(db, "velho@example.test", max: 1)).Outcome);
    }

    [PgFact]
    public async Task Dez_criacoes_simultaneas_para_o_mesmo_email_geram_um_unico_convite()
    {
        await using var db = await TestDatabase.CreateAsync();
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => Create(db, "corrida@example.test", corr: $"c-{i}")));
        Assert.Equal(1, results.Count(r => r.Outcome == InvitationCreateOutcome.Created));
        Assert.Equal(9, results.Count(r => r.Outcome == InvitationCreateOutcome.PendingExists));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.invitations"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'CreateInvitation' AND confirmed_change"));

        var others = await Task.WhenAll(Enumerable.Range(0, 8).Select(i => Create(db, $"distinto{i}@example.test", corr: $"d-{i}")));
        Assert.All(others, r => Assert.Equal(InvitationCreateOutcome.Created, r.Outcome)); // e-mails diferentes não se bloqueiam
    }

    [PgFact]
    public async Task Falha_na_auditoria_desfaz_o_convite()
    {
        await using var db = await TestDatabase.CreateAsync();
        await db.ExecAsync("CREATE FUNCTION public.zz_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'recusado'; END $$");
        await db.ExecAsync("CREATE TRIGGER zz_fail BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW EXECUTE FUNCTION public.zz_fail()");
        await Assert.ThrowsAsync<PostgresException>(() => Create(db, "rollback@example.test"));
        Assert.Equal((0L, 0L), (await db.ScalarAsync<long>("SELECT count(*) FROM identity.invitations"), await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events")));
        await db.ExecAsync("DROP TRIGGER zz_fail ON identity.admin_audit_events");
        Assert.Equal(InvitationCreateOutcome.Created, (await Create(db, "rollback@example.test")).Outcome); // nada ficou preso
    }

    // ---------- leitor ----------

    [PgFact]
    public async Task Leitor_pagina_filtra_por_status_e_email_e_nunca_expoe_token_ou_hash()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new InvitationReader(db.DataSource);
        var empty = await reader.ListAsync(new InvitationQuery(null, null, 1, 20));
        Assert.Equal((AdminReadOutcome.Found, 0L, 0), (empty.Outcome, empty.TotalCount, empty.Items.Count));
        for (var i = 0; i < 7; i++) await Raw(db, $"p{i}@example.test", $"now() - interval '{i} minutes'", "now() + interval '1 day'");
        await Raw(db, "e1@example.test", "now() - interval '3 days'", "now() - interval '1 day'");
        await Raw(db, "e2@example.test", "now() - interval '3 days'", "now() - interval '1 day'");
        await Raw(db, "r1@example.test", "now()", "now() + interval '1 day'", revoked: "now()");
        await Raw(db, "c1@example.test", "now()", "now() + interval '1 day'", consumed: "now()");

        var all = await reader.ListAsync(new InvitationQuery(null, null, 1, 100));
        Assert.Equal(11, all.TotalCount);
        Assert.Equal(all.Items.OrderByDescending(x => x.CreatedAt).Select(x => x.InvitationId), all.Items.Select(x => x.InvitationId)); // mais recentes primeiro
        var pages = new List<Guid>();
        foreach (var p in new[] { 1, 2, 3, 4 }) pages.AddRange((await reader.ListAsync(new InvitationQuery(null, null, p, 4))).Items.Select(x => x.InvitationId));
        Assert.Equal(all.Items.Select(x => x.InvitationId), pages);
        var beyond = await reader.ListAsync(new InvitationQuery(null, null, 9, 4));
        Assert.Equal((11L, 0), (beyond.TotalCount, beyond.Items.Count));
        Assert.Equal((7L, 2L, 1L, 1L), (await Count(reader, InvitationStatus.Pending), await Count(reader, InvitationStatus.Expired), await Count(reader, InvitationStatus.Revoked), await Count(reader, InvitationStatus.Consumed)));
        Assert.Equal(["e1@example.test"], (await reader.ListAsync(new InvitationQuery(null, "e1@example.test", 1, 5))).Items.Select(x => x.Email));
        Assert.Equal(["r1@example.test"], (await reader.ListAsync(new InvitationQuery(InvitationStatus.Revoked, "r1@example.test", 1, 5))).Items.Select(x => x.Email));
        Assert.Empty((await reader.ListAsync(new InvitationQuery(InvitationStatus.Pending, "r1@example.test", 1, 5))).Items);
        Assert.Empty((await reader.ListAsync(new InvitationQuery(null, "e%@example.test", 1, 5))).Items); // igualdade exata, sem curinga
        foreach (var q in new[] { new InvitationQuery(null, null, 0, 20), new InvitationQuery(null, null, 1, 101), new InvitationQuery((InvitationStatus)9, null, 1, 20), new InvitationQuery(null, "x", 1, 20) })
            Assert.Equal(AdminReadOutcome.Invalid, (await reader.ListAsync(q)).Outcome);
        var props = string.Join(',', typeof(InvitationItem).GetProperties().Select(p => p.Name));
        Assert.DoesNotContain("Token", props);
        Assert.DoesNotContain("Hash", props);

        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("Invitations"));
        Assert.Equal(AdminReadOutcome.Unavailable, (await reader.ListAsync(new InvitationQuery(null, null, 1, 20))).Outcome);
    }

    private static async Task<long> Count(InvitationReader reader, InvitationStatus s) => (await reader.ListAsync(new InvitationQuery(s, null, 1, 5))).TotalCount;

    // ---------- migration ----------

    [PgFact]
    public async Task Migration_aplica_reverte_e_reaplica_so_os_convites_e_remove_apenas_a_auditoria_de_convites()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "migra.convite");
        await db.Store.AddAsync(identity, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser), AdminAuditEntry.TryCreate(Iss, "s", AdminAuditOperation.CreateUser, "c-user")!);
        Assert.Equal(InvitationCreateOutcome.Created, (await Create(db, "migra@example.test")).Outcome);
        var snapshot = "SELECT concat((SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities), '|', (SELECT string_agg(operation_id::text, ',' ORDER BY sequence) FROM identity.provisioning_operations), '|', (SELECT string_agg(event_id::text, ',' ORDER BY event_id) FROM identity.admin_audit_events WHERE operation <> 'CreateInvitation'))";
        var before = await db.ScalarAsync<string>(snapshot);
        var objectsSql = "SELECT string_agg(c.relname || ':' || c.relkind::text, ',' ORDER BY c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='identity' AND c.relname NOT LIKE '%invitation%' AND c.relname NOT LIKE '%password_setup%' AND c.relname NOT LIKE '%application%' AND c.relname NOT LIKE '%oidc%' AND c.relname NOT LIKE '%user_profiles%' AND c.relname NOT LIKE '%authorization_decision%'";
        var objects = await db.ScalarAsync<string>(objectsSql);

        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("Invitations"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='identity' AND table_name LIKE 'invitations%'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' AND proname LIKE '%invitation%'"));
        Assert.Equal(before, await db.ScalarAsync<string>(snapshot)); // identidades, outbox e as DEMAIS auditorias intactas
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'CreateInvitation'"));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, "INSERT INTO identity.admin_audit_events (event_id, actor_issuer, actor_subject, operation, result, correlation_id, confirmed_change) VALUES (gen_random_uuid(), 'https://i', 's', 'CreateInvitation', 'Failed', 'c', false)"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, "DELETE FROM identity.admin_audit_events")); // gatilho de proteção da auditoria religado
        Assert.Equal(objects, await db.ScalarAsync<string>(objectsSql));

        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(InvitationCreateOutcome.Created, (await Create(db, "migra@example.test")).Outcome);
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, "DELETE FROM identity.invitations"));
        Assert.Equal(objects, await db.ScalarAsync<string>(objectsSql));
        await IdentityDatabase.RevertAsync(db.DataSource, "0");
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(2, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='identity' AND table_name LIKE 'invitations%'"));
    }
}
