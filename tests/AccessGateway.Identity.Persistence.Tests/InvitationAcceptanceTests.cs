using System.Security.Cryptography;
using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.7.2 — consumo atômico do convite junto da criação da identidade, exclusão mútua, vínculo com a identidade e migration reversível.</summary>
public class InvitationAcceptanceTests
{
    private const string SystemIssuer = "system:invitation-acceptance";

    private static byte[] Hash() => SHA256.HashData(RandomNumberGenerator.GetBytes(32));

    private static async Task<Guid> Seed(TestDatabase db, string email, byte[] hash, string createdAt = "now()", string expiresAt = "now() + interval '1 day'", string? consumed = null, string? revoked = null)
    {
        var id = Guid.NewGuid();
        await db.ExecAsync($"INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at, consumed_at, revoked_at) VALUES ('{id}', '{email}', decode('{Convert.ToHexString(hash)}', 'hex'), 'https://i', 's', {createdAt}, {expiresAt}, {consumed ?? "NULL"}, {revoked ?? "NULL"})");
        return id;
    }

    private static AdminAuditEntry Audit(Guid invitation, string corr = "c-1") => AdminAuditEntry.TryCreate(SystemIssuer, invitation.ToString("D"), AdminAuditOperation.AcceptInvitation, corr)!;

    private static ProvisioningIntent Intent() => new(Guid.NewGuid(), ProvisioningKind.CreateUser);

    private static Task<StoreResult<StoredIdentity>> Accept(TestDatabase db, HumanIdentity identity, byte[] hash, Guid invitation)
        => db.Store.AddAsync(identity, Fake.Protected(), default, Intent(), Audit(invitation), null, new InvitationConsumption(hash));

    private static async Task<(long Identities, long Reservations, long Ops, long Audit, long Consumed)> Counts(TestDatabase db)
        => (await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"), await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"),
            await db.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"), await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events"),
            await db.ScalarAsync<long>("SELECT count(*) FROM identity.invitations WHERE consumed_at IS NOT NULL"));

    private static async Task<string?> SqlState(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
    }

    [Fact]
    public void O_consumo_exige_hash_de_32_bytes_e_nao_expoe_nada_no_ToString()
    {
        Assert.Throws<ArgumentException>(() => new InvitationConsumption(new byte[31]));
        Assert.Equal("InvitationConsumption(***)", new InvitationConsumption(Hash()).ToString());
        Assert.DoesNotContain("@", new ActiveInvitation(Guid.NewGuid(), "pessoa@example.test").ToString());
    }

    [PgFact]
    public async Task Aceitar_cria_identidade_reserva_outbox_auditoria_e_consome_o_convite_na_mesma_transacao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var hash = Hash();
        var identity = Fake.Identity(username: "aceita.um", email: "aceita.um@example.test");
        var invitation = await Seed(db, "aceita.um@example.test", hash);
        var result = await Accept(db, identity, hash, invitation);
        Assert.True(result.Succeeded);
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(db));
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.invitations v JOIN identity.identities i ON i.id = v.consumed_person_id JOIN identity.provisioning_operations o ON o.person_id = i.id JOIN identity.admin_audit_events a ON a.person_id = i.id WHERE v.invitation_id = '{invitation}' AND v.consumed_at = i.created_at AND v.consumed_at = o.created_at AND v.consumed_at = a.occurred_at AND a.operation = 'AcceptInvitation' AND a.actor_issuer = '{SystemIssuer}' AND a.actor_subject = '{invitation}' AND a.confirmed_change AND i.status = 'Pending' AND i.email = 'aceita.um@example.test'")); // um único now()
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, "UPDATE identity.invitations SET consumed_person_id = gen_random_uuid()")); // vínculo é definitivo
    }

    [PgFact]
    public async Task Convite_inativo_ou_com_email_diferente_nao_cria_nada_e_nao_consome()
    {
        await using var db = await TestDatabase.CreateAsync();
        var cases = new (string Name, string Email, byte[] Hash, string Created, string Expires, string? Consumed, string? Revoked)[]
        {
            ("expirado", "exp@example.test", Hash(), "now() - interval '3 days'", "now() - interval '1 day'", null, null),
            ("revogado", "rev@example.test", Hash(), "now()", "now() + interval '1 day'", null, "now()"),
            ("consumido", "con@example.test", Hash(), "now()", "now() + interval '1 day'", "now()", null),
        };
        foreach (var c in cases)
        {
            var inv = await Seed(db, c.Email, c.Hash, c.Created, c.Expires, c.Consumed, c.Revoked);
            var before = await Counts(db);
            var r = await Accept(db, Fake.Identity(username: $"u.{c.Name}", email: c.Email), c.Hash, inv);
            Assert.Equal(StoreError.InvitationUnavailable, r.Error);
            Assert.Equal(before, await Counts(db));
        }

        var hash = Hash();
        var active = await Seed(db, "certo@example.test", hash);
        var before2 = await Counts(db);
        Assert.Equal(StoreError.InvitationUnavailable, (await Accept(db, Fake.Identity(username: "outro.email", email: "errado@example.test"), hash, active)).Error); // e-mail ≠ o do convite
        Assert.Equal(StoreError.InvitationUnavailable, (await Accept(db, Fake.Identity(username: "sem.convite", email: "sem@example.test"), Hash(), Guid.NewGuid())).Error); // hash inexistente
        Assert.Equal(before2, await Counts(db));
        Assert.True((await Accept(db, Fake.Identity(username: "certo.agora", email: "certo@example.test"), hash, active)).Succeeded); // o convite continuava utilizável
    }

    [PgFact]
    public async Task Dez_aceitacoes_simultaneas_do_mesmo_convite_criam_uma_unica_identidade()
    {
        await using var db = await TestDatabase.CreateAsync();
        var hash = Hash();
        var invitation = await Seed(db, "corrida@example.test", hash);
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(i => Accept(db, Fake.Identity(username: $"corrida.{i}", email: "corrida@example.test"), hash, invitation)));
        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.Equal(9, results.Count(r => r.Error == StoreError.InvitationUnavailable));
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(db));
    }

    [PgFact]
    public async Task Falhas_depois_do_consumo_desfazem_o_consumo_e_tudo_o_mais()
    {
        await using var db = await TestDatabase.CreateAsync();
        await db.ExecAsync("CREATE FUNCTION public.zz_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'recusado'; END $$");
        var hash = Hash();
        var invitation = await Seed(db, "rollback@example.test", hash);
        foreach (var table in new[] { "identity.identities", "identity.username_reservations", "identity.provisioning_operations", "identity.admin_audit_events" })
        {
            await db.ExecAsync($"CREATE TRIGGER zz_fail BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION public.zz_fail()");
            await Assert.ThrowsAnyAsync<Exception>(() => Accept(db, Fake.Identity(username: "rollback.um", email: "rollback@example.test"), hash, invitation));
            Assert.Equal((0L, 0L, 0L, 0L, 0L), await Counts(db)); // o convite continua sem consumo
            Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{invitation}' AND consumed_at IS NULL AND consumed_person_id IS NULL"));
            await db.ExecAsync($"DROP TRIGGER zz_fail ON {table}");
        }

        Assert.True((await Accept(db, Fake.Identity(username: "rollback.um", email: "rollback@example.test"), hash, invitation)).Succeeded);
        Assert.Equal((1L, 1L, 1L, 1L, 1L), await Counts(db));
    }

    [PgFact]
    public async Task Conflito_de_unicidade_na_gravacao_nao_consome_o_convite()
    {
        await using var db = await TestDatabase.CreateAsync();
        await db.Store.AddAsync(Fake.Identity(username: "ocupado", email: "ocupado@example.test"), Fake.Protected());
        var hash = Hash();
        var invitation = await Seed(db, "livre@example.test", hash);
        var r = await Accept(db, Fake.Identity(username: "ocupado", email: "livre@example.test"), hash, invitation); // username já reservado: violação de unicidade no INSERT
        Assert.Equal(StoreError.Conflict, r.Error);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.invitations WHERE consumed_at IS NULL"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
    }

    [PgFact]
    public async Task Gatilho_so_aceita_o_vinculo_junto_do_consumo_e_a_FK_adiada_recusa_vinculo_orfao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "vinculo", email: "vinculo@example.test");
        await db.Store.AddAsync(identity, Fake.Protected());
        await Seed(db, "v1@example.test", Hash());
        await Seed(db, "v2@example.test", Hash());
        await Seed(db, "v3@example.test", Hash());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, $"UPDATE identity.invitations SET consumed_person_id = '{identity.PersonId}' WHERE email = 'v1@example.test'")); // vínculo sem consumo
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, await SqlState(db, "UPDATE identity.invitations SET consumed_at = now(), consumed_person_id = gen_random_uuid() WHERE email = 'v1@example.test'")); // identidade inexistente (FK cobrada no commit)
        Assert.Null(await SqlState(db, $"UPDATE identity.invitations SET consumed_at = now(), consumed_person_id = '{identity.PersonId}' WHERE email = 'v2@example.test'"));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, await SqlState(db, $"UPDATE identity.invitations SET consumed_at = now(), consumed_person_id = '{identity.PersonId}' WHERE email = 'v3@example.test'")); // uma identidade vem de um só convite
        Assert.Null(await SqlState(db, "UPDATE identity.invitations SET consumed_at = now() WHERE email = 'v3@example.test'")); // consumo manual sem vínculo continua possível
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, $"UPDATE identity.invitations SET consumed_person_id = '{identity.PersonId}' WHERE email = 'v3@example.test'")); // e o vínculo não pode ser acrescentado depois
    }

    [PgFact]
    public async Task Leitura_pelo_hash_e_uniforme_para_inexistente_expirado_revogado_e_consumido()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new InvitationAcceptanceReader(db.DataSource);
        var ok = Hash();
        var id = await Seed(db, "ativo@example.test", ok);
        var active = await reader.FindActiveAsync(ok);
        Assert.Equal((id, "ativo@example.test"), (active!.InvitationId, active.Email));
        foreach (var (created, expires, consumed, revoked) in new (string, string, string?, string?)[]
                 {
                     ("now() - interval '3 days'", "now() - interval '1 day'", null, null), ("now()", "now() + interval '1 day'", null, "now()"), ("now()", "now() + interval '1 day'", "now()", null),
                 })
        {
            var h = Hash();
            await Seed(db, $"x{Guid.NewGuid():N}@example.test", h, created, expires, consumed, revoked);
            Assert.Null(await reader.FindActiveAsync(h));
        }

        Assert.Null(await reader.FindActiveAsync(Hash()));
        await Assert.ThrowsAsync<ArgumentException>(() => reader.FindActiveAsync(new byte[5]));
        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("Invitations"));
        await Assert.ThrowsAsync<PostgresException>(() => reader.FindActiveAsync(ok)); // falha de armazenamento nunca vira "inexistente"
    }

    [PgFact]
    public async Task Migration_aplica_reverte_e_reaplica_a_aceitacao_preservando_convites_identidades_e_outras_auditorias()
    {
        await using var db = await TestDatabase.CreateAsync();
        var hash = Hash();
        var invitation = await Seed(db, "migra@example.test", hash);
        Assert.True((await Accept(db, Fake.Identity(username: "migra.aceita", email: "migra@example.test"), hash, invitation)).Succeeded);
        await db.Store.AddAsync(Fake.Identity(username: "migra.admin", email: "migra.admin@example.test"), Fake.Protected(), default, Intent(), AdminAuditEntry.TryCreate("https://i", "s", AdminAuditOperation.CreateUser, "c-admin")!);
        var keep = "SELECT concat((SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities), '|', (SELECT string_agg(invitation_id::text || coalesce(consumed_at::text, '-'), ',' ORDER BY invitation_id) FROM identity.invitations), '|', (SELECT string_agg(event_id::text, ',' ORDER BY event_id) FROM identity.admin_audit_events WHERE operation <> 'AcceptInvitation'))";
        var before = await db.ScalarAsync<string>(keep);

        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("InvitationAcceptance"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.columns WHERE table_schema='identity' AND table_name='invitations' AND column_name='consumed_person_id'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'AcceptInvitation'")); // só os eventos da aceitação saem
        Assert.Equal(before, await db.ScalarAsync<string>(keep));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, "INSERT INTO identity.admin_audit_events (event_id, actor_issuer, actor_subject, operation, result, correlation_id, confirmed_change) VALUES (gen_random_uuid(), 'https://i', 's', 'AcceptInvitation', 'Failed', 'c', false)"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, "DELETE FROM identity.admin_audit_events")); // proteção da auditoria religada
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, "UPDATE identity.invitations SET consumed_at = now() WHERE consumed_at IS NOT NULL")); // gatilho anterior ainda protege

        await IdentityDatabase.MigrateAsync(db.DataSource);
        var hash2 = Hash();
        var inv2 = await Seed(db, "migra2@example.test", hash2);
        Assert.True((await Accept(db, Fake.Identity(username: "migra.dois", email: "migra2@example.test"), hash2, inv2)).Succeeded);
        await IdentityDatabase.RevertAsync(db.DataSource, "0");
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.columns WHERE table_schema='identity' AND table_name='invitations' AND column_name='consumed_person_id'"));
    }
}
