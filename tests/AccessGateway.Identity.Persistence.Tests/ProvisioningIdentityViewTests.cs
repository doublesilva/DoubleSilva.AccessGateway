using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.5.16 — visão <c>identity.identities_for_directory</c>, leitor do provisionamento e migration reversível.</summary>
public class ProvisioningIdentityViewTests
{
    private const string ViewMigration = "ProvisioningIdentityView";

    private static async Task<List<string>> Names(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        await using var r = await cmd.ExecuteReaderAsync();
        var list = new List<string>();
        while (await r.ReadAsync()) list.Add(r.GetString(0));
        return list;
    }

    private static string PreviousMigration() { var all = IdentityDatabase.MigrationNames().ToList(); return all[all.FindIndex(n => n.EndsWith("_" + ViewMigration, StringComparison.Ordinal)) - 1]; }

    private static string ThisMigration() => IdentityDatabase.MigrationNames().Single(n => n.EndsWith("_" + ViewMigration, StringComparison.Ordinal));

    [PgFact]
    public async Task A_visao_tem_somente_o_perfil_e_a_versao_e_nenhuma_coluna_de_cpf()
    {
        await using var db = await TestDatabase.CreateAsync();

        Assert.Equal(["id", "username", "full_name", "email", "phone", "status", "version"],
            await Names(db, "SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='identities_for_directory' ORDER BY ordinal_position"));
        Assert.DoesNotContain(await Names(db, "SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='identities_for_directory'"),
            c => c.Contains("cpf", StringComparison.OrdinalIgnoreCase) || c.Contains("key", StringComparison.OrdinalIgnoreCase) || c.Contains("hmac", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("VIEW", await db.ScalarAsync<string>("SELECT table_type FROM information_schema.tables WHERE table_schema='identity' AND table_name='identities_for_directory'"));
        Assert.DoesNotContain("cpf", await db.ScalarAsync<string>("SELECT pg_get_viewdef('identity.identities_for_directory'::regclass)"), StringComparison.OrdinalIgnoreCase);
    }

    [PgFact]
    public async Task O_leitor_devolve_perfil_telefone_opcional_status_e_versao_atual_e_null_para_inexistente()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new ProvisioningIdentityStore(db.DataSource);
        var withPhone = Fake.Identity(username: "com.fone", phone: "(51) 99999-0001");
        var noPhone = Fake.Identity(username: "sem.fone", phone: null);
        await db.Store.AddAsync(withPhone, Fake.Protected());
        await db.Store.AddAsync(noPhone, Fake.Protected());

        var a = (await reader.GetAsync(withPhone.PersonId))!;
        Assert.Equal((withPhone.PersonId, "com.fone", IdentityStatus.Pending, 1L), (a.PersonId, a.Username, a.Status, a.Version));
        Assert.Equal(withPhone.FullName.Value, a.FullName);
        Assert.Equal(withPhone.Email.Value, a.Email);
        Assert.Equal(withPhone.Phone!.E164, a.Phone);
        Assert.Null((await reader.GetAsync(noPhone.PersonId))!.Phone);
        Assert.Null(await reader.GetAsync(Guid.NewGuid()));

        // versão ATUAL acompanha as mudanças; desativada continua legível (o worker precisa dela para projetar o bloqueio)
        var v2 = (await db.Store.UpdateProfileAsync(withPhone.PersonId, 1, new ProfileChanges(FullName: PersonName.Create("Nome Novo").Value))).Value;
        Assert.True((await db.Store.SetStatusAsync(withPhone.PersonId, v2.Version, IdentityStatus.Active)).Succeeded);
        var v4 = (await db.Store.SetStatusAsync(withPhone.PersonId, 3, IdentityStatus.Disabled)).Value;
        var now = (await reader.GetAsync(withPhone.PersonId))!;
        Assert.Equal(("Nome Novo", IdentityStatus.Disabled, v4.Version, 4L), (now.FullName, now.Status, now.Version, v4.Version));
        Assert.DoesNotContain(withPhone.Username.Value, now.ToString());
    }

    [PgFact]
    public async Task A_migration_cria_somente_a_visao()
    {
        await using var db = await TestDatabase.CreateAsync(migrate: false);
        await IdentityDatabase.MigrateToAsync(db.DataSource, PreviousMigration());
        var before = await Names(db, "SELECT c.relname || ':' || c.relkind::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='identity' ORDER BY 1");
        var funcsBefore = await Names(db, "SELECT proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' ORDER BY 1");
        var triggersBefore = await db.ScalarAsync<long>("SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal");

        await IdentityDatabase.MigrateToAsync(db.DataSource, ThisMigration());

        var after = await Names(db, "SELECT c.relname || ':' || c.relkind::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='identity' ORDER BY 1");
        Assert.Equal(["identities_for_directory:v"], after.Except(before)); // um objeto novo: a visão (e seu tipo, não listado em pg_class)
        Assert.Empty(before.Except(after));
        Assert.Equal(funcsBefore, await Names(db, "SELECT proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity' ORDER BY 1"));
        Assert.Equal(triggersBefore, await db.ScalarAsync<long>("SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal"));
        Assert.Equal(ViewMigration, (await Names(db, "SELECT \"MigrationId\" FROM identity.__ef_migrations_history ORDER BY 1")).Select(x => x.Split('_')[1]).Last());
    }

    [PgFact]
    public async Task A_reversao_remove_so_a_visao_sem_apagar_identidades_nem_operacoes_e_a_reaplicacao_restaura()
    {
        await using var db = await TestDatabase.CreateAsync();
        await db.ExecAsync("CREATE TABLE public.outro_modulo (id int primary key, valor text); INSERT INTO public.outro_modulo VALUES (1, 'intacto')");
        var identity = Fake.Identity(username: "permanece");
        await db.Store.AddAsync(identity, Fake.Protected());
        var queue = new ProvisioningStore(db.DataSource);
        var opId = Guid.NewGuid();
        Assert.True((await queue.EnqueueAsync(opId, identity.PersonId, ProvisioningKind.CreateUser)).Succeeded);
        var identitiesBefore = await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities");
        var opsBefore = await queue.ListForPersonAsync(identity.PersonId);

        await IdentityDatabase.RevertAsync(db.DataSource, PreviousMigration());

        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema='identity' AND table_name='identities_for_directory'"));
        Assert.Equal(identitiesBefore, await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities")); // identidades intactas
        Assert.Equal(opsBefore, await queue.ListForPersonAsync(identity.PersonId)); // outbox intacta
        Assert.Equal("intacto", await db.ScalarAsync<string>("SELECT valor FROM public.outro_modulo WHERE id=1")); // outros esquemas intactos
        Assert.Equal(PreviousMigration().Split('_')[1], (await Names(db, "SELECT \"MigrationId\" FROM identity.__ef_migrations_history ORDER BY 1")).Select(x => x.Split('_')[1]).Last());
        await Assert.ThrowsAsync<PostgresException>(() => new ProvisioningIdentityStore(db.DataSource).GetAsync(identity.PersonId)); // sem a visão, o leitor falha alto (não devolve "inexistente")

        await IdentityDatabase.MigrateAsync(db.DataSource);

        var restored = (await new ProvisioningIdentityStore(db.DataSource).GetAsync(identity.PersonId))!;
        Assert.Equal(("permanece", 1L), (restored.Username, restored.Version));
        Assert.Equal(opsBefore, await queue.ListForPersonAsync(identity.PersonId));
    }

    [PgFact]
    public async Task Reversao_total_e_reaplicacao_funcionam_com_a_visao()
    {
        await using var db = await TestDatabase.CreateAsync();
        await IdentityDatabase.RevertAsync(db.DataSource, "0");
        Assert.Empty(await Names(db, "SELECT table_name FROM information_schema.tables WHERE table_schema='identity' AND table_name NOT LIKE '\\_\\_%'"));
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema='identity' AND table_name='identities_for_directory'"));
    }

    [Fact]
    public void O_leitor_so_expoe_leitura_e_o_registro_nao_carrega_cpf()
    {
        Assert.Equal(["GetAsync"], typeof(ProvisioningIdentityStore).GetMethods(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.DeclaredOnly).Select(m => m.Name));
        Assert.DoesNotContain(typeof(ProvisioningIdentity).GetProperties(), p => p.Name.Contains("Cpf", StringComparison.OrdinalIgnoreCase) || p.Name.Contains("Hmac", StringComparison.OrdinalIgnoreCase)
            || p.Name.Contains("Cipher", StringComparison.OrdinalIgnoreCase) || p.Name.Contains("Key", StringComparison.OrdinalIgnoreCase));
    }
}
