namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.6.6 — listagem paginada/filtrada/ordenada pela visão administrativa (sem CPF).</summary>
public class AdminListTests
{
    private static AdminListQuery Q(string? search = null, IdentityStatus? status = null, int page = 1, int size = 20, AdminSortField sort = AdminSortField.Username, bool desc = false)
        => new(search, status, page, size, sort, desc);

    private static async Task<HumanIdentity> Seed(TestDatabase db, string username, string fullName, string email)
    {
        var identity = Fake.Identity(username: username, email: email);
        await db.Store.AddAsync(identity, Fake.Protected());
        await db.ExecAsync($"UPDATE identity.identities SET full_name = '{fullName.Replace("'", "''")}' WHERE username = '{username}'");
        return identity;
    }

    [PgFact]
    public async Task Lista_vazia_devolve_zero_itens_e_total_zero()
    {
        await using var db = await TestDatabase.CreateAsync();
        var r = await new AdminIdentityReader(db.DataSource).ListAsync(Q());
        Assert.Equal(AdminReadOutcome.Found, r.Outcome);
        Assert.Empty(r.Items);
        Assert.Equal(0, r.TotalCount);
    }

    [PgFact]
    public async Task Paginacao_total_e_ordenacao_asc_desc_por_cada_campo()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminIdentityReader(db.DataSource);
        for (var i = 0; i < 7; i++) await Seed(db, $"user.{(char)('a' + i)}", $"Nome {(char)('G' - i)} Silva", $"mail.{(char)('c' + (i * 3) % 7)}@example.test");

        var p1 = await reader.ListAsync(Q(size: 3));
        var p2 = await reader.ListAsync(Q(page: 2, size: 3));
        var p3 = await reader.ListAsync(Q(page: 3, size: 3));
        var p4 = await reader.ListAsync(Q(page: 4, size: 3));
        Assert.All(new[] { p1, p2, p3, p4 }, p => Assert.Equal(7, p.TotalCount));
        Assert.Equal(["user.a", "user.b", "user.c", "user.d", "user.e", "user.f", "user.g"], p1.Items.Concat(p2.Items).Concat(p3.Items).Select(x => x.Username).ToArray());
        Assert.Equal([3, 3, 1, 0], new[] { p1, p2, p3, p4 }.Select(p => p.Items.Count));

        Assert.Equal(["user.g", "user.f", "user.e"], (await reader.ListAsync(Q(size: 3, desc: true))).Items.Select(x => x.Username));
        Assert.Equal(["user.g", "user.f"], (await reader.ListAsync(Q(size: 2, sort: AdminSortField.FullName))).Items.Select(x => x.Username)); // "Nome A…" é de user.g
        Assert.Equal(["user.a", "user.b"], (await reader.ListAsync(Q(size: 2, sort: AdminSortField.FullName, desc: true))).Items.Select(x => x.Username));
        var byMail = (await reader.ListAsync(Q(sort: AdminSortField.Email))).Items.Select(x => x.Email).ToArray();
        Assert.Equal(byMail.Order(StringComparer.OrdinalIgnoreCase), byMail);
        var byMailDesc = (await reader.ListAsync(Q(sort: AdminSortField.Email, desc: true))).Items.Select(x => x.Email).ToArray();
        Assert.Equal(byMail.Reverse(), byMailDesc);
    }

    [PgFact]
    public async Task Desempate_e_deterministico_por_id_mesmo_com_valores_iguais_e_pagina_sem_repeticao_nem_perda()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminIdentityReader(db.DataSource);
        for (var i = 0; i < 9; i++) await Seed(db, $"igual{i}", "Mesmo Nome Silva", $"igual{i}@example.test");

        var all = (await reader.ListAsync(Q(size: 100, sort: AdminSortField.FullName))).Items.Select(x => x.PersonId).ToArray();
        Assert.Equal(all.Order(), all); // empate de nome resolvido por id crescente
        Assert.Equal(all, (await reader.ListAsync(Q(size: 100, sort: AdminSortField.FullName))).Items.Select(x => x.PersonId)); // repetível
        var paged = new List<Guid>();
        for (var p = 1; p <= 3; p++) paged.AddRange((await reader.ListAsync(Q(page: p, size: 4, sort: AdminSortField.FullName))).Items.Select(x => x.PersonId));
        Assert.Equal(all, paged);
        var desc = (await reader.ListAsync(Q(size: 100, sort: AdminSortField.FullName, desc: true))).Items.Select(x => x.PersonId).ToArray();
        Assert.Equal(all, desc); // o desempate é sempre por id crescente
    }

    [PgFact]
    public async Task Pesquisa_por_username_nome_e_email_sem_diferenciar_caixa_e_sem_considerar_curingas()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminIdentityReader(db.DataSource);
        await Seed(db, "maria.souza", "Maria de Souza", "maria@example.test");
        await Seed(db, "joao.lima", "João Carlos Lima", "jc.lima@example.test");
        await Seed(db, "ana_pontos", "Ana 100% Pontos", "ana.pontos@example.test");
        await Seed(db, "anaXpontos", "Ana Outra", "outra@example.test");

        Assert.Equal(["maria.souza"], (await reader.ListAsync(Q("SOUZA"))).Items.Select(x => x.Username));
        Assert.Equal(["joao.lima"], (await reader.ListAsync(Q("carlos lima"))).Items.Select(x => x.Username));
        Assert.Equal(["joao.lima"], (await reader.ListAsync(Q("JC.LIMA@EXAMPLE"))).Items.Select(x => x.Username));
        Assert.Equal(["maria.souza"], (await reader.ListAsync(Q("  maria  "))).Items.Select(x => x.Username)); // espaços nas pontas são ignorados

        // curingas SQL são literais: "_" só casa underscore, "%" só casa "%", "\" só casa barra
        Assert.Equal(["ana_pontos"], (await reader.ListAsync(Q("ana_pontos"))).Items.Select(x => x.Username));
        Assert.Equal(["ana_pontos"], (await reader.ListAsync(Q("100%"))).Items.Select(x => x.Username));
        Assert.Equal(1, (await reader.ListAsync(Q("%"))).TotalCount);
        Assert.Equal(1, (await reader.ListAsync(Q("_"))).TotalCount);
        Assert.Equal(0, (await reader.ListAsync(Q("\\"))).TotalCount);
        Assert.Equal(0, (await reader.ListAsync(Q("%%%%"))).TotalCount);
        Assert.Equal(0, (await reader.ListAsync(Q("a_a"))).TotalCount); // "_" não é "qualquer caractere"
        Assert.Equal(0, (await reader.ListAsync(Q("' OR 1=1 --"))).TotalCount); // texto, nunca SQL
        Assert.Equal(4, (await reader.ListAsync(Q("   "))).TotalCount); // só espaços = sem pesquisa
        Assert.Equal(4, (await reader.ListAsync(Q(null))).TotalCount);
    }

    [PgFact]
    public async Task Pesquisa_nao_alcanca_cpf_nem_dados_criptograficos()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminIdentityReader(db.DataSource);
        var cpf = Fake.Cpf(1234);
        await db.Store.AddAsync(Fake.Identity(username: "com.cpf", cpf: cpf), Fake.Protected());
        Assert.Equal(0, (await reader.ListAsync(Q(cpf))).TotalCount);
        Assert.Equal(0, (await reader.ListAsync(Q("k-test-1"))).TotalCount); // identificador de chave
        Assert.Equal(1, (await reader.ListAsync(Q("com.cpf"))).TotalCount);
    }

    [PgFact]
    public async Task Filtro_por_status_e_total_dos_filtrados()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminIdentityReader(db.DataSource);
        var a = await Seed(db, "pend1", "Pendente Um", "p1@example.test");
        await Seed(db, "pend2", "Pendente Dois", "p2@example.test");
        var c = await Seed(db, "ativo1", "Ativo Um", "a1@example.test");
        var d = await Seed(db, "ativo2", "Ativo Dois", "a2@example.test");
        var e = await Seed(db, "desat1", "Desativado Um", "d1@example.test");
        Assert.True((await db.Store.SetStatusAsync(c.PersonId, (await db.Store.GetAsync(c.PersonId))!.Version, IdentityStatus.Active)).Succeeded); // a semeadura (UPDATE do nome) já subiu a versão
        Assert.True((await db.Store.SetStatusAsync(d.PersonId, (await db.Store.GetAsync(d.PersonId))!.Version, IdentityStatus.Active)).Succeeded); // a semeadura (UPDATE do nome) já subiu a versão
        Assert.True((await db.Store.SetStatusAsync(e.PersonId, (await db.Store.GetAsync(e.PersonId))!.Version, IdentityStatus.Disabled)).Succeeded); // a semeadura (UPDATE do nome) já subiu a versão
        _ = a;

        Assert.Equal(["pend1", "pend2"], (await reader.ListAsync(Q(status: IdentityStatus.Pending))).Items.Select(x => x.Username));
        var active = await reader.ListAsync(Q(status: IdentityStatus.Active, size: 1));
        Assert.Equal((2L, 1), (active.TotalCount, active.Items.Count)); // total dos filtrados, não da página
        Assert.Equal(["desat1"], (await reader.ListAsync(Q(status: IdentityStatus.Disabled))).Items.Select(x => x.Username));
        Assert.Equal(5, (await reader.ListAsync(Q())).TotalCount);
        var both = await reader.ListAsync(Q("um", IdentityStatus.Active)); // pesquisa + status
        Assert.Equal(["ativo1"], both.Items.Select(x => x.Username));
        Assert.Equal(1, both.TotalCount);
    }

    [PgFact]
    public async Task Consulta_fora_dos_limites_e_Invalid_e_visao_ausente_e_Unavailable()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminIdentityReader(db.DataSource);
        foreach (var q in new[] { Q(page: 0), Q(page: AdminListQuery.MaxPage + 1), Q(size: 0), Q(size: AdminListQuery.MaxPageSize + 1), Q(sort: (AdminSortField)99), Q(status: (IdentityStatus)99), Q(new string('x', AdminListQuery.MaxSearchLength + 1)) })
            Assert.Equal(AdminReadOutcome.Invalid, (await reader.ListAsync(q)).Outcome);
        Assert.Equal(AdminReadOutcome.Found, (await reader.ListAsync(Q(size: AdminListQuery.MaxPageSize))).Outcome);

        await IdentityDatabase.RevertAsync(db.DataSource, IdentityDatabase.MigrationNames().ToList().BeforeMigration("AdminReadView"));
        Assert.Equal(AdminReadOutcome.Unavailable, (await reader.ListAsync(Q())).Outcome); // falha de armazenamento nunca vira lista vazia
    }

    [Fact]
    public void EscapeLike_torna_literais_barra_percentual_e_sublinhado()
    {
        Assert.Equal("a\\%b\\_c\\\\d", AdminIdentityReader.EscapeLike("a%b_c\\d"));
        Assert.Equal("plano", AdminIdentityReader.EscapeLike("plano"));
        Assert.DoesNotContain("cpf", string.Join(',', typeof(AdminListQuery).GetProperties().Select(p => p.Name)), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("123", new AdminListQuery("123.456.789-00", null, 1, 20, AdminSortField.Username, false).ToString()); // o termo não vai para o ToString
    }
}
