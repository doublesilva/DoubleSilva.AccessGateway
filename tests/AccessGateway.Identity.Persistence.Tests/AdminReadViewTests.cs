using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.6.2 — visão <c>identity.identities_for_admin_read</c>, leitor administrativo e migration reversível.</summary>
public class AdminReadViewTests
{
    private const string Migration = "AdminReadView";

    private static async Task<List<string>> Names(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        await using var r = await cmd.ExecuteReaderAsync();
        var list = new List<string>();
        while (await r.ReadAsync()) list.Add(r.GetString(0));
        return list;
    }

    private static string Previous() { var all = IdentityDatabase.MigrationNames().ToList(); return all[all.FindIndex(n => n.EndsWith("_" + Migration, StringComparison.Ordinal)) - 1]; }

    [PgFact]
    public async Task A_visao_tem_somente_o_perfil_e_a_versao_e_nenhuma_coluna_de_cpf()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Equal(["id", "username", "full_name", "email", "phone", "status", "version"],
            await Names(db, "SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='identities_for_admin_read' ORDER BY ordinal_position"));
        Assert.Equal("VIEW", await db.ScalarAsync<string>("SELECT table_type FROM information_schema.tables WHERE table_schema='identity' AND table_name='identities_for_admin_read'"));
        var def = await db.ScalarAsync<string>("SELECT pg_get_viewdef('identity.identities_for_admin_read'::regclass)");
        foreach (var w in new[] { "cpf", "hmac", "cipher", "key" }) Assert.DoesNotContain(w, def, StringComparison.OrdinalIgnoreCase);
    }

    [PgFact]
    public async Task O_leitor_consulta_por_id_e_username_com_telefone_opcional_e_distingue_inexistente_de_invalido()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminIdentityReader(db.DataSource);
        var withPhone = Fake.Identity(username: "com.fone", phone: "(51) 99999-0001");
        var noPhone = Fake.Identity(username: "sem.fone", phone: null);
        await db.Store.AddAsync(withPhone, Fake.Protected());
        await db.Store.AddAsync(noPhone, Fake.Protected());

        var a = await reader.GetByIdAsync(withPhone.PersonId);
        Assert.Equal(AdminReadOutcome.Found, a.Outcome);
        Assert.Equal((withPhone.PersonId, "com.fone", IdentityStatus.Pending, 1L), (a.Identity!.PersonId, a.Identity.Username, a.Identity.Status, a.Identity.Version));
        Assert.Equal(withPhone.Phone!.E164, a.Identity.Phone);
        Assert.Equal(withPhone.Email.Value, a.Identity.Email);
        Assert.Null((await reader.GetByUsernameAsync("sem.fone")).Identity!.Phone);
        Assert.Equal(noPhone.PersonId, (await reader.GetByUsernameAsync("SEM.FONE")).Identity!.PersonId); // mesma normalização do domínio
        Assert.Equal(AdminReadOutcome.NotFound, (await reader.GetByIdAsync(Guid.NewGuid())).Outcome);
        Assert.Equal(AdminReadOutcome.NotFound, (await reader.GetByUsernameAsync("ninguem.aqui")).Outcome);
        Assert.Equal(AdminReadOutcome.Invalid, (await reader.GetByUsernameAsync("A B!")).Outcome);
        Assert.Equal(AdminReadOutcome.Invalid, (await reader.GetByUsernameAsync(null)).Outcome);
        Assert.DoesNotContain("com.fone", a.Identity.ToString());
    }

    [PgFact]
    public async Task Falha_de_armazenamento_nao_vira_inexistente()
    {
        await using var db = await TestDatabase.CreateAsync();
        await IdentityDatabase.RevertAsync(db.DataSource, Previous()); // sem a visão
        var reader = new AdminIdentityReader(db.DataSource);
        Assert.Equal(AdminReadOutcome.Unavailable, (await reader.GetByIdAsync(Guid.NewGuid())).Outcome);
        Assert.Equal(AdminReadOutcome.Unavailable, (await reader.GetByUsernameAsync("alguem")).Outcome);
    }

    [PgFact]
    public async Task Aplicar_reverter_e_reaplicar_mexe_so_na_visao_e_preserva_dados()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "permanece");
        await db.Store.AddAsync(identity, Fake.Protected());
        var queue = new ProvisioningStore(db.DataSource);
        Assert.True((await queue.EnqueueAsync(Guid.NewGuid(), identity.PersonId, ProvisioningKind.CreateUser)).Succeeded);
        var identities = await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities");
        var ops = await queue.ListForPersonAsync(identity.PersonId);
        var objects = "SELECT c.relname || ':' || c.relkind::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='identity' AND c.relname NOT IN ('identities_for_admin_read', 'provisioning_status_for_admin_read') AND c.relname NOT LIKE '%admin_audit%' AND c.relname NOT LIKE '%admin_idem%' AND c.relname NOT LIKE '%invitation%' AND c.relname NOT LIKE '%password_setup%' AND c.relname NOT LIKE '%application%' AND c.relname NOT LIKE '%oidc%' AND c.relname NOT LIKE '%user_profiles%' AND c.relname NOT LIKE '%authorization_decision%' AND c.relname <> 'pk_admin_audit_events' ORDER BY 1";
        var before = await Names(db, objects);

        await IdentityDatabase.RevertAsync(db.DataSource, Previous());
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema='identity' AND table_name='identities_for_admin_read'"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema='identity' AND table_name='identities_for_directory'")); // a visão do worker permanece
        Assert.Equal(identities, await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities"));
        Assert.Equal(ops, await queue.ListForPersonAsync(identity.PersonId));
        Assert.Equal(before, await Names(db, objects));

        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(("permanece", AdminReadOutcome.Found), ((await new AdminIdentityReader(db.DataSource).GetByIdAsync(identity.PersonId)).Identity!.Username, AdminReadOutcome.Found));
        Assert.Equal(before, await Names(db, objects));
        Assert.Equal(identities, await db.ScalarAsync<string>("SELECT string_agg(id::text || version::text, ',' ORDER BY id) FROM identity.identities"));

        await IdentityDatabase.RevertAsync(db.DataSource, "0"); // reversão total e nova aplicação
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema='identity' AND table_name='identities_for_admin_read'"));
    }

    [Fact]
    public void O_contrato_so_expoe_leitura_e_o_registro_nao_carrega_cpf()
    {
        Assert.Equal(["GetByIdAsync", "GetByUsernameAsync", "GetProvisioningAsync", "ListAsync"], typeof(IAdminIdentityReader).GetMethods().Select(m => m.Name).Order());
        Assert.DoesNotContain(typeof(AdminIdentity).GetProperties(), p => new[] { "Cpf", "Hmac", "Cipher", "Key" }.Any(w => p.Name.Contains(w, StringComparison.OrdinalIgnoreCase)));
    }
}
