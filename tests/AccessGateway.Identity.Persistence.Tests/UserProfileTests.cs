using System.Security.Cryptography;
using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.10.8 — perfil por emissor+subject: CPF protegido, unicidade, imutabilidade pela aplicação e migration reversível.</summary>
public class UserProfileTests
{
    private const string Iss = "https://auth.example.test";

    private static AdminAuditEntry Audit(AdminAuditOperation op) => AdminAuditEntry.TryCreate(Iss, "sub-admin", op, "c-1")!;

    private static StoredProfileCpf Cpf(byte[]? hmac = null, string keyId = "k-test-1") => new(RandomNumberGenerator.GetBytes(40), keyId, hmac ?? RandomNumberGenerator.GetBytes(32));

    private static async Task<List<string>> Names(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        await using var r = await cmd.ExecuteReaderAsync();
        var list = new List<string>();
        while (await r.ReadAsync()) list.Add(r.GetString(0));
        return list;
    }

    [PgFact]
    public async Task Registra_le_e_e_idempotente_para_o_mesmo_cpf()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new UserProfileStore(db.DataSource);
        Assert.Null(await store.GetCpfAsync(Iss, "sub-1"));
        var cpf = Cpf();
        Assert.Equal(ProfileCpfOutcome.Registered, await store.RegisterCpfAsync(Iss, "sub-1", cpf));
        var stored = await store.GetCpfAsync(Iss, "sub-1");
        Assert.NotNull(stored);
        Assert.Equal((cpf.KeyId, true, true), (stored.KeyId, stored.Ciphertext.SequenceEqual(cpf.Ciphertext), stored.UniquenessHmac.SequenceEqual(cpf.UniquenessHmac)));
        Assert.Equal(ProfileCpfOutcome.Unchanged, await store.RegisterCpfAsync(Iss, "sub-1", cpf with { Ciphertext = new byte[] { 9, 9, 9 } })); // mesmo CPF (HMAC): nada muda
        Assert.True((await store.GetCpfAsync(Iss, "sub-1"))!.Ciphertext.SequenceEqual(cpf.Ciphertext));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.user_profiles"));
    }

    [PgFact]
    public async Task Perfil_ja_registrado_nao_troca_de_cpf_e_cpf_de_outro_perfil_e_recusado()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new UserProfileStore(db.DataSource);
        var mine = Cpf();
        Assert.Equal(ProfileCpfOutcome.Registered, await store.RegisterCpfAsync(Iss, "sub-1", mine));
        Assert.Equal(ProfileCpfOutcome.AlreadyRegistered, await store.RegisterCpfAsync(Iss, "sub-1", Cpf())); // outro CPF no mesmo perfil
        Assert.Equal(ProfileCpfOutcome.InUse, await store.RegisterCpfAsync(Iss, "sub-2", mine)); // o mesmo CPF em outro subject
        Assert.Equal(ProfileCpfOutcome.InUse, await store.RegisterCpfAsync("https://outro.example.test", "sub-1", mine)); // nem em outro emissor
        Assert.Null(await store.GetCpfAsync(Iss, "sub-2"));
        Assert.True((await store.GetCpfAsync(Iss, "sub-1"))!.UniquenessHmac.SequenceEqual(mine.UniquenessHmac)); // o original permanece
        Assert.Equal(ProfileCpfOutcome.Registered, await store.RegisterCpfAsync(Iss, "sub-2", Cpf())); // outro CPF, outro subject: livre
    }

    [PgFact]
    public async Task Mesmo_subject_em_emissores_diferentes_sao_perfis_diferentes()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new UserProfileStore(db.DataSource);
        var a = Cpf();
        var b = Cpf();
        Assert.Equal(ProfileCpfOutcome.Registered, await store.RegisterCpfAsync(Iss, "mesmo-sub", a));
        Assert.Equal(ProfileCpfOutcome.Registered, await store.RegisterCpfAsync("https://outro.example.test", "mesmo-sub", b));
        Assert.True((await store.GetCpfAsync(Iss, "mesmo-sub"))!.UniquenessHmac.SequenceEqual(a.UniquenessHmac));
        Assert.True((await store.GetCpfAsync("https://outro.example.test", "mesmo-sub"))!.UniquenessHmac.SequenceEqual(b.UniquenessHmac));
    }

    [PgFact]
    public async Task Cpf_de_identidade_cadastrada_so_e_aceito_para_o_proprio_vinculo_oidc()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new UserProfileStore(db.DataSource);
        var hmac = RandomNumberGenerator.GetBytes(32);
        var identity = Fake.Identity();
        Assert.True((await db.Store.AddAsync(identity, Fake.Protected(hmac))).Succeeded);

        Assert.Equal(ProfileCpfOutcome.InUse, await store.RegisterCpfAsync(Iss, "sub-intruso", Cpf(hmac))); // CPF de uma identidade existente, sem vínculo com este subject
        Assert.Equal(OidcLinkOutcome.Created, await new OidcLinkStore(db.DataSource).LinkAsync(identity.PersonId, Iss, "sub-dono", Audit(AdminAuditOperation.LinkOidcIdentity)));
        Assert.Equal(ProfileCpfOutcome.InUse, await store.RegisterCpfAsync(Iss, "sub-intruso", Cpf(hmac))); // continua recusado para quem não é o vinculado
        Assert.Equal(ProfileCpfOutcome.Registered, await store.RegisterCpfAsync(Iss, "sub-dono", Cpf(hmac))); // o titular vinculado pode registrar o próprio CPF
    }

    [PgFact]
    public async Task Entradas_malformadas_nunca_viram_perfil_e_o_banco_recusa_o_que_o_codigo_nao_pegar()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new UserProfileStore(db.DataSource);
        Assert.Null(await store.GetCpfAsync("", "sub"));
        Assert.Null(await store.GetCpfAsync("não-é-url", "sub"));
        await Assert.ThrowsAsync<ArgumentException>(() => store.RegisterCpfAsync("ftp://x", "sub", Cpf()));
        await Assert.ThrowsAsync<ArgumentException>(() => store.RegisterCpfAsync(Iss, "com espaço", Cpf()));
        const string Hmac32 = "decode(repeat('ab', 32), 'hex')";
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync($"INSERT INTO identity.user_profiles (issuer, subject, cpf_ciphertext, cpf_key_id, cpf_hmac) VALUES ('{Iss}', 'x', '\\x00'::bytea, 'k1', '\\x00'::bytea)")); // HMAC com tamanho errado
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync($"INSERT INTO identity.user_profiles (issuer, subject, cpf_ciphertext, cpf_key_id, cpf_hmac) VALUES ('{Iss}', 'x', '\\x00'::bytea, '!!', {Hmac32})")); // keyId inválido
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync($"INSERT INTO identity.user_profiles (issuer, subject, cpf_ciphertext, cpf_key_id, cpf_hmac) VALUES ('https://x.example.test', 'com espaço', '\\x00'::bytea, 'k1', {Hmac32})"));
    }

    [PgFact]
    public async Task Aplicacao_nao_altera_nem_trunca_o_cpf_registrado_e_nada_e_guardado_em_claro()
    {
        await using var db = await TestDatabase.CreateAsync();
        var store = new UserProfileStore(db.DataSource);
        Assert.Equal(ProfileCpfOutcome.Registered, await store.RegisterCpfAsync(Iss, "sub-1", Cpf()));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("UPDATE identity.user_profiles SET cpf_key_id = 'outra'"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await db.ErrorOfAsync("TRUNCATE identity.user_profiles"));
        Assert.Equal(["issuer", "subject", "cpf_ciphertext", "cpf_key_id", "cpf_hmac", "created_at"],
            await Names(db, "SELECT column_name FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'user_profiles' ORDER BY ordinal_position"));
        Assert.Equal("bytea", await db.ScalarAsync<string>("SELECT data_type FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'user_profiles' AND column_name = 'cpf_ciphertext'")); // binário, não texto
    }

    [PgFact]
    public async Task Migration_e_reversivel_e_a_reaplicacao_funciona()
    {
        await using var db = await TestDatabase.CreateAsync();
        await new UserProfileStore(db.DataSource).RegisterCpfAsync(Iss, "sub-1", Cpf());
        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("UserProfiles"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'identity' AND table_name = 'user_profiles'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'identity' AND p.proname = 'user_profiles_guard'"));
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.user_profiles")); // nenhum perfil nasce sozinho
    }
}
