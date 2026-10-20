using System.Security.Cryptography;
using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.7.3 — autorização de senha inicial: gravação na aceitação, reserva atômica, estados, reconciliação, imutabilidade e migration reversível.</summary>
public class PasswordSetupTests
{
    private const string SystemIssuer = "system:invitation-acceptance";

    private static byte[] Hash() => SHA256.HashData(RandomNumberGenerator.GetBytes(32));

    private static async Task<Guid> SeedInvitation(TestDatabase db, string email, byte[] hash)
    {
        var id = Guid.NewGuid();
        await db.ExecAsync($"INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at) VALUES ('{id}', '{email}', decode('{Convert.ToHexString(hash)}', 'hex'), 'https://i', 's', now(), now() + interval '1 day')");
        return id;
    }

    /// <summary>Aceita um convite pelo caminho real (identidade + reserva + outbox + auditoria + credencial de senha, na mesma transação).</summary>
    private static async Task<(Guid PersonId, byte[] SetupHash)> Accept(TestDatabase db, string username, int hours = 24)
    {
        var inviteHash = Hash();
        var setupHash = Hash();
        var email = $"{username}@example.test";
        var invitation = await SeedInvitation(db, email, inviteHash);
        var entry = AdminAuditEntry.TryCreate(SystemIssuer, invitation.ToString("D"), AdminAuditOperation.AcceptInvitation, "c-1")!;
        var identity = Fake.Identity(username: username, email: email);
        var result = await db.Store.AddAsync(identity, Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser), entry, null, new InvitationConsumption(inviteHash, new PasswordSetupGrant(setupHash, hours)));
        Assert.True(result.Succeeded);
        return (identity.PersonId, setupHash);
    }

    private static async Task SetOp(TestDatabase db, Guid person, string state)
    {
        await db.ExecAsync($"UPDATE identity.provisioning_operations SET state = 'Processing', lease_token = gen_random_uuid(), lease_expires_at = now() + interval '1 hour' WHERE person_id = '{person}' AND kind = 'CreateUser'");
        await db.ExecAsync($"UPDATE identity.provisioning_operations SET state = '{state}', lease_token = NULL, lease_expires_at = NULL WHERE person_id = '{person}' AND kind = 'CreateUser'");
    }

    private static Task MarkCreated(TestDatabase db, Guid person) => SetOp(db, person, "Succeeded");

    private static PasswordSetupStore Store(TestDatabase db) => new(db.DataSource);

    private static Task<string> StateOf(TestDatabase db, Guid person) => db.ScalarAsync<string>($"SELECT state FROM identity.password_setups WHERE person_id = '{person}'");

    private static async Task<string?> SqlState(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
    }

    [Fact]
    public void A_credencial_exige_hash_de_32_bytes_e_validade_positiva_e_nao_expoe_nada()
    {
        Assert.Throws<ArgumentException>(() => new PasswordSetupGrant(new byte[31], 24));
        Assert.Throws<ArgumentOutOfRangeException>(() => new PasswordSetupGrant(Hash(), 0));
        Assert.Equal("PasswordSetupGrant(***)", new PasswordSetupGrant(Hash(), 24).ToString());
        Assert.Equal("PasswordSetupClaim(Claimed)", new PasswordSetupClaim(PasswordSetupClaimKind.Claimed, Guid.NewGuid(), Guid.NewGuid(), "alguem").ToString());
    }

    [PgFact]
    public async Task A_aceitacao_grava_so_o_hash_vinculado_a_identidade_com_validade_e_estado_Pending()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, setupHash) = await Accept(db, "senha.um");
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.password_setups WHERE person_id = '{person}' AND state = 'Pending' AND token_hash = decode('{Convert.ToHexString(setupHash)}', 'hex') AND attempts = 0 AND claimed_at IS NULL AND configured_at IS NULL AND reconciliation_at IS NULL AND last_code IS NULL"));
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.password_setups WHERE person_id = '{person}' AND expires_at - created_at = interval '24 hours'"));
        Assert.Equal("Pending", await db.ScalarAsync<string>($"SELECT status FROM identity.identities WHERE id = '{person}'")); // nada de ativação
        Assert.Equal(["attempts", "claimed_at", "configured_at", "created_at", "expires_at", "last_code", "person_id", "reconciliation_at", "setup_id", "state", "token_hash"],
            (await ColumnNames(db)).Order(StringComparer.Ordinal).ToArray()); // nenhuma coluna para senha, hash de senha ou material do LLDAP
    }

    private static async Task<List<string>> ColumnNames(TestDatabase db)
    {
        await using var cmd = db.DataSource.CreateCommand("SELECT column_name FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'password_setups'");
        await using var r = await cmd.ExecuteReaderAsync();
        var l = new List<string>();
        while (await r.ReadAsync()) l.Add(r.GetString(0));
        return l;
    }

    [PgFact]
    public async Task Convite_sem_credencial_nao_cria_autorizacao_e_aceitacao_que_falha_desfaz_a_credencial()
    {
        await using var db = await TestDatabase.CreateAsync();
        var inviteHash = Hash();
        var invitation = await SeedInvitation(db, "sem.credencial@example.test", inviteHash);
        var entry = AdminAuditEntry.TryCreate(SystemIssuer, invitation.ToString("D"), AdminAuditOperation.AcceptInvitation, "c")!;
        var ok = await db.Store.AddAsync(Fake.Identity(username: "sem.credencial", email: "sem.credencial@example.test"), Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser), entry, null, new InvitationConsumption(inviteHash));
        Assert.True(ok.Succeeded);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.password_setups"));

        // e-mail diferente do convite: nada é gravado, nem a credencial
        var other = Hash();
        var inv2 = await SeedInvitation(db, "outro@example.test", other);
        var bad = await db.Store.AddAsync(Fake.Identity(username: "outro.nome", email: "diferente@example.test"), Fake.Protected(), default, new ProvisioningIntent(Guid.NewGuid(), ProvisioningKind.CreateUser),
            AdminAuditEntry.TryCreate(SystemIssuer, inv2.ToString("D"), AdminAuditOperation.AcceptInvitation, "c")!, null, new InvitationConsumption(other, new PasswordSetupGrant(Hash(), 24)));
        Assert.Equal(StoreError.InvitationUnavailable, bad.Error);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.password_setups"));
    }

    [PgFact]
    public async Task Token_inexistente_ou_malformado_e_invalido_uniformemente()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = Store(db);
        Assert.Equal(PasswordSetupClaimKind.Invalid, (await store.ClaimAsync(Hash())).Kind);
        await Assert.ThrowsAsync<ArgumentException>(() => store.ClaimAsync(new byte[5]));
    }

    [PgFact]
    public async Task Conta_ainda_nao_criada_no_diretorio_nao_e_reservada_nem_consumida()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "pendente.um");
        var store = Store(db);
        var claim = await store.ClaimAsync(hash); // CreateUser ainda Pending
        Assert.Equal(PasswordSetupClaimKind.ProvisioningPending, claim.Kind);
        Assert.Equal(("Pending", 0), (await StateOf(db, person), await db.ScalarAsync<int>($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'")));
        var (failedPerson, failedHash) = await Accept(db, "pendente.tres");
        await SetOp(db, failedPerson, "Failed");
        Assert.Equal(PasswordSetupClaimKind.ProvisioningPending, (await store.ClaimAsync(failedHash)).Kind);

        // o status Active do PostgreSQL NÃO prova que a conta existe no diretório
        await db.ExecAsync($"UPDATE identity.identities SET status = 'Active' WHERE id = '{person}'");
        Assert.Equal(PasswordSetupClaimKind.ProvisioningPending, (await store.ClaimAsync(hash)).Kind);
        // só um CreateUser Succeeded DA PRÓPRIA identidade libera (a de outra pessoa não vale)
        var (other, _) = await Accept(db, "pendente.dois");
        await MarkCreated(db, other);
        Assert.Equal(PasswordSetupClaimKind.ProvisioningPending, (await store.ClaimAsync(hash)).Kind);
    }

    [PgFact]
    public async Task Conta_criada_reserva_uma_unica_vez_e_a_segunda_requisicao_e_invalida()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "pronta.um");
        await MarkCreated(db, person);
        var store = Store(db);
        var first = await store.ClaimAsync(hash);
        Assert.Equal((PasswordSetupClaimKind.Claimed, person, "pronta.um"), (first.Kind, first.PersonId, first.Username));
        Assert.Equal("Applying", await StateOf(db, person));
        Assert.Equal(PasswordSetupClaimKind.Invalid, (await store.ClaimAsync(hash)).Kind);
        Assert.Equal(1, await db.ScalarAsync<int>($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'"));
    }

    [PgFact]
    public async Task Dez_requisicoes_simultaneas_reservam_exatamente_uma_vez()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "corrida.um");
        await MarkCreated(db, person);
        var store = Store(db);
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => Task.Run(() => store.ClaimAsync(hash))));
        Assert.Equal(1, results.Count(r => r.Kind == PasswordSetupClaimKind.Claimed));
        Assert.Equal(9, results.Count(r => r.Kind == PasswordSetupClaimKind.Invalid));
        Assert.Equal(1, await db.ScalarAsync<int>($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'"));
    }

    [PgFact]
    public async Task Confirmacao_consome_definitivamente_audita_na_mesma_transacao_e_nao_ativa_a_identidade()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "confirma.um");
        await MarkCreated(db, person);
        var store = Store(db);
        var claim = await store.ClaimAsync(hash);
        var entry = AdminAuditEntry.TryCreate("system:password-setup", person.ToString("D"), AdminAuditOperation.SetPassword, "corr-1")!;
        Assert.True(await store.CompleteAsync(claim.SetupId, entry));
        Assert.Equal("PasswordConfigured", await StateOf(db, person));
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.password_setups WHERE person_id = '{person}' AND configured_at IS NOT NULL AND claimed_at IS NULL AND last_code IS NULL"));
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword' AND person_id = '{person}' AND confirmed_change AND result = 'Succeeded' AND actor_issuer = 'system:password-setup'"));
        Assert.Equal("Pending:1", await db.ScalarAsync<string>($"SELECT status || ':' || version FROM identity.identities WHERE id = '{person}'")); // continua bloqueada, sem nova versão
        Assert.Equal(PasswordSetupClaimKind.Invalid, (await store.ClaimAsync(hash)).Kind); // reuso
        Assert.False(await store.CompleteAsync(claim.SetupId, entry)); // não confirma duas vezes
        Assert.False(await store.ReleaseAsync(claim.SetupId, "LdapUnavailable")); // nem volta atrás
        Assert.False(await store.MarkReconciliationAsync(claim.SetupId, "OutcomeUnknown"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword'"));
    }

    [PgFact]
    public async Task Recusa_comprovada_libera_a_reserva_e_a_autorizacao_continua_utilizavel()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "libera.um");
        await MarkCreated(db, person);
        var store = Store(db);
        var claim = await store.ClaimAsync(hash);
        Assert.True(await store.ReleaseAsync(claim.SetupId, "LdapUnavailable"));
        Assert.Equal(("Pending", "LdapUnavailable"), (await StateOf(db, person), await db.ScalarAsync<string>($"SELECT last_code FROM identity.password_setups WHERE person_id = '{person}'")));
        Assert.Equal(PasswordSetupClaimKind.Claimed, (await store.ClaimAsync(hash)).Kind);
        Assert.Equal(2, await db.ScalarAsync<int>($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'"));
    }

    [PgFact]
    public async Task Resultado_desconhecido_vai_para_reconciliacao_sem_repeticao_automatica()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "incerto.um");
        await MarkCreated(db, person);
        var store = Store(db);
        var claim = await store.ClaimAsync(hash);
        Assert.True(await store.MarkReconciliationAsync(claim.SetupId, "OutcomeUnknown"));
        Assert.Equal(("ReconciliationRequired", "OutcomeUnknown"), (await StateOf(db, person), await db.ScalarAsync<string>($"SELECT last_code FROM identity.password_setups WHERE person_id = '{person}'")));
        Assert.Equal(1, await db.ScalarAsync<long>($"SELECT count(*) FROM identity.password_setups WHERE person_id = '{person}' AND reconciliation_at IS NOT NULL AND claimed_at IS NULL"));
        Assert.Equal(PasswordSetupClaimKind.Invalid, (await store.ClaimAsync(hash)).Kind); // nunca mais reservada pela API
        Assert.False(await store.ReleaseAsync(claim.SetupId, "LdapUnavailable"));
        Assert.False(await store.CompleteAsync(claim.SetupId, AdminAuditEntry.TryCreate("system:password-setup", person.ToString("D"), AdminAuditOperation.SetPassword, "c")!));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword'")); // sucesso nunca foi afirmado
        Assert.Equal(1, await db.ScalarAsync<int>($"SELECT attempts FROM identity.password_setups WHERE person_id = '{person}'"));
    }

    [PgFact]
    public async Task Reserva_vencida_sem_desfecho_vira_reconciliacao_e_nao_e_repetida()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "vencida.um");
        await MarkCreated(db, person);
        var store = Store(db);
        Assert.Equal(PasswordSetupClaimKind.Claimed, (await store.ClaimAsync(hash)).Kind);
        await db.ExecAsync($"UPDATE identity.password_setups SET claimed_at = now() - interval '10 minutes' WHERE person_id = '{person}'");
        Assert.Equal(PasswordSetupClaimKind.Invalid, (await store.ClaimAsync(hash)).Kind);
        Assert.Equal(("ReconciliationRequired", "ApplyingLeaseExpired"), (await StateOf(db, person), await db.ScalarAsync<string>($"SELECT last_code FROM identity.password_setups WHERE person_id = '{person}'")));
        Assert.Equal(PasswordSetupClaimKind.Invalid, (await store.ClaimAsync(hash)).Kind);
    }

    [PgFact]
    public async Task Autorizacao_expirada_e_invalida_mesmo_com_a_conta_criada()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "expirada.um");
        await MarkCreated(db, person);
        await db.ExecAsync("ALTER TABLE identity.password_setups DISABLE TRIGGER trg_password_setups_guard");
        await db.ExecAsync($"UPDATE identity.password_setups SET created_at = now() - interval '2 days', expires_at = now() - interval '1 day' WHERE person_id = '{person}'"); // lab: só o dono do esquema consegue
        await db.ExecAsync("ALTER TABLE identity.password_setups ENABLE TRIGGER trg_password_setups_guard");
        Assert.Equal(PasswordSetupClaimKind.Invalid, (await Store(db).ClaimAsync(hash)).Kind);
        Assert.Equal("Pending", await StateOf(db, person));
    }

    [PgFact]
    public async Task Campos_imutaveis_estados_terminais_e_exclusao_sao_recusados_pelo_banco()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "guarda.um");
        await MarkCreated(db, person);
        foreach (var sql in new[]
                 {
                     "UPDATE identity.password_setups SET token_hash = decode(repeat('ab', 32), 'hex')", "UPDATE identity.password_setups SET person_id = gen_random_uuid()",
                     "UPDATE identity.password_setups SET expires_at = expires_at + interval '1 day'", "UPDATE identity.password_setups SET created_at = created_at - interval '1 day'",
                     "UPDATE identity.password_setups SET setup_id = gen_random_uuid()", "DELETE FROM identity.password_setups", "TRUNCATE identity.password_setups",
                 })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, sql));
        // combinações incoerentes de estado violam as restrições
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, "UPDATE identity.password_setups SET state = 'Applying'")); // sem claimed_at
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, "UPDATE identity.password_setups SET state = 'PasswordConfigured'")); // sem configured_at
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, "UPDATE identity.password_setups SET state = 'Qualquer'"));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, "UPDATE identity.password_setups SET last_code = 'senha com espaço e dado livre'"));
        var claim = await Store(db).ClaimAsync(hash);
        Assert.True(await Store(db).CompleteAsync(claim.SetupId, AdminAuditEntry.TryCreate("system:password-setup", person.ToString("D"), AdminAuditOperation.SetPassword, "c")!));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await SqlState(db, "UPDATE identity.password_setups SET state = 'Pending', configured_at = NULL")); // PasswordConfigured é definitivo
        // uma credencial por identidade e hash único
        Assert.Equal(PostgresErrorCodes.UniqueViolation, await SqlState(db, $"INSERT INTO identity.password_setups (setup_id, person_id, token_hash, expires_at) VALUES (gen_random_uuid(), '{person}', decode(repeat('cd', 32), 'hex'), now() + interval '1 hour')"));
    }

    [PgFact]
    public async Task A_migration_e_reversivel_e_remove_so_os_eventos_de_senha()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "reverte.um");
        await MarkCreated(db, person);
        var claim = await Store(db).ClaimAsync(hash);
        Assert.True(await Store(db).CompleteAsync(claim.SetupId, AdminAuditEntry.TryCreate("system:password-setup", person.ToString("D"), AdminAuditOperation.SetPassword, "c")!));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'AcceptInvitation'"));
        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("PasswordSetup"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'identity' AND table_name = 'password_setups'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'SetPassword'"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'AcceptInvitation'")); // o resto da auditoria fica
        Assert.Equal(PostgresErrorCodes.CheckViolation, await SqlState(db, "INSERT INTO identity.admin_audit_events (event_id, actor_issuer, actor_subject, operation, result, correlation_id, confirmed_change) VALUES (gen_random_uuid(), 'i', 's', 'SetPassword', 'Failed', 'c', false)"));
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'identity' AND table_name = 'password_setups'"));
    }

    [PgFact]
    public async Task Ativacao_de_identidade_por_convite_confere_as_etapas_na_mesma_transacao_e_nao_deixa_rastro_quando_recusa()
    {
        await using var db = await TestDatabase.CreateAsync();
        var (person, hash) = await Accept(db, "ativa.um");
        ProvisioningIntent Intent(long v) => new(Guid.NewGuid(), ProvisioningKind.SetAccessState);
        var notReady = await db.Store.SetStatusAsync(person, 1, IdentityStatus.Active, default, Intent(2));
        Assert.Equal(StoreError.ActivationNotReady, notReady.Error);
        Assert.Equal(["directoryAccount", "initialPassword"], notReady.PendingSteps);
        await MarkCreated(db, person);
        Assert.Equal(["initialPassword"], (await db.Store.SetStatusAsync(person, 1, IdentityStatus.Active, default, Intent(2))).PendingSteps);
        var store = Store(db);
        var claim = await store.ClaimAsync(hash);
        Assert.True(await store.MarkReconciliationAsync(claim.SetupId, "OutcomeUnknown"));
        Assert.Equal(["initialPasswordReconciliation"], (await db.Store.SetStatusAsync(person, 1, IdentityStatus.Active, default, Intent(2))).PendingSteps);
        Assert.Equal(("Pending:1", 0L), (await db.ScalarAsync<string>($"SELECT status || ':' || version FROM identity.identities WHERE id = '{person}'"), await db.ScalarAsync<long>($"SELECT count(*) FROM identity.provisioning_operations WHERE person_id = '{person}' AND kind = 'SetAccessState'")));

        var (ok, okHash) = await Accept(db, "ativa.dois");
        await MarkCreated(db, ok);
        var c2 = await store.ClaimAsync(okHash);
        Assert.True(await store.CompleteAsync(c2.SetupId, AdminAuditEntry.TryCreate("system:password-setup", ok.ToString("D"), AdminAuditOperation.SetPassword, "c")!));
        var done = await db.Store.SetStatusAsync(ok, 1, IdentityStatus.Active, default, Intent(2));
        Assert.True(done.Succeeded);

        var plain = Fake.Identity(username: "sem.convite", email: "sem.convite@example.test"); // sem convite nem credencial: regras anteriores
        Assert.True((await db.Store.AddAsync(plain, Fake.Protected(), default)).Succeeded);
        Assert.True((await db.Store.SetStatusAsync(plain.PersonId, 1, IdentityStatus.Active, default, Intent(2))).Succeeded);
    }
}
