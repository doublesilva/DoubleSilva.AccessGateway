using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.6.9 — visão <c>admin_audit_events_for_read</c> e leitor do histórico de auditoria.</summary>
public class AdminAuditReaderTests
{
    private const string Iss = "https://auth.example.test";
    private static readonly DateTimeOffset T = new(2026, 3, 10, 12, 0, 0, TimeSpan.Zero);

    private static AdminAuditQuery Q(Guid? person = null, string? iss = null, string? sub = null, AdminAuditOperation? op = null, AdminAuditResult? res = null, DateTimeOffset? from = null, DateTimeOffset? through = null, int page = 1, int size = 20)
        => new(person, iss, sub, op, res, from, through, page, size);

    private static async Task<Guid> Insert(TestDatabase db, string sub, string op, string result, DateTimeOffset at, Guid? person = null, string issuer = Iss, Guid? id = null)
    {
        id ??= Guid.NewGuid();
        await db.ExecAsync($"INSERT INTO identity.admin_audit_events (event_id, occurred_at, actor_issuer, actor_subject, person_id, operation, result, correlation_id, confirmed_change) VALUES ('{id}', '{at:O}', '{issuer}', '{sub}', {(person is null ? "NULL" : $"'{person}'")}, '{op}', '{result}', 'c-{Guid.NewGuid():N}', {(result == "Succeeded" ? "true" : "false")})");
        return id.Value;
    }

    private static async Task<List<string>> Names(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        await using var r = await cmd.ExecuteReaderAsync();
        var list = new List<string>();
        while (await r.ReadAsync()) list.Add(r.GetString(0));
        return list;
    }

    // ---------- visão ----------

    [PgFact]
    public async Task A_visao_expoe_so_as_colunas_autorizadas_e_pertence_ao_dono_da_tabela_sem_security_invoker()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Equal(["event_id", "occurred_at", "actor_issuer", "actor_subject", "person_id", "operation", "result", "correlation_id", "error_code", "confirmed_change"],
            await Names(db, "SELECT column_name FROM information_schema.columns WHERE table_schema='identity' AND table_name='admin_audit_events_for_read' ORDER BY ordinal_position"));
        Assert.Equal("VIEW", await db.ScalarAsync<string>("SELECT table_type FROM information_schema.tables WHERE table_schema='identity' AND table_name='admin_audit_events_for_read'"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM pg_class v JOIN pg_class t ON t.oid = 'identity.admin_audit_events'::regclass WHERE v.oid = 'identity.admin_audit_events_for_read'::regclass AND v.relowner = t.relowner AND (v.reloptions IS NULL OR NOT 'security_invoker=true' = ANY (v.reloptions))"));
    }

    [PgFact]
    public async Task Migration_aplica_reverte_e_reaplica_so_a_visao_preservando_os_eventos()
    {
        await using var db = await TestDatabase.CreateAsync();
        await Insert(db, "s1", "CreateUser", "Succeeded", T);
        var rows = await db.ScalarAsync<string>("SELECT string_agg(event_id::text, ',' ORDER BY event_id) FROM identity.admin_audit_events");
        var objectsSql = "SELECT string_agg(c.relname || ':' || c.relkind::text, ',' ORDER BY c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='identity' AND c.relname <> 'admin_audit_events_for_read' AND c.relname NOT LIKE '%admin_idem%' AND c.relname NOT LIKE '%invitation%' AND c.relname NOT LIKE '%password_setup%' AND c.relname NOT LIKE '%application%' AND c.relname NOT LIKE '%oidc%' AND c.relname NOT LIKE '%user_profiles%' AND c.relname NOT LIKE '%authorization_decision%'";
        var objects = await db.ScalarAsync<string>(objectsSql);
        var previous = IdentityDatabase.MigrationNames().ToList().BeforeMigration("AdminAuditEventsReadView");

        await IdentityDatabase.RevertAsync(db.DataSource, previous);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.views WHERE table_schema='identity' AND table_name='admin_audit_events_for_read'"));
        Assert.Equal(rows, await db.ScalarAsync<string>("SELECT string_agg(event_id::text, ',' ORDER BY event_id) FROM identity.admin_audit_events")); // eventos intactos
        Assert.Equal(objects, await db.ScalarAsync<string>(objectsSql));
        Assert.Equal(AdminReadOutcome.Unavailable, (await new AdminAuditReader(db.DataSource).ListAsync(Q())).Outcome); // sem a visão: falha, nunca "vazio"

        await IdentityDatabase.MigrateAsync(db.DataSource);
        var r = await new AdminAuditReader(db.DataSource).ListAsync(Q());
        Assert.Equal((AdminReadOutcome.Found, 1L), (r.Outcome, r.TotalCount));
        Assert.Equal(objects, await db.ScalarAsync<string>(objectsSql));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.admin_audit_events"));
    }

    // ---------- leitor ----------

    [PgFact]
    public async Task Historico_vazio_e_pagina_alem_do_fim_trazem_o_total()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminAuditReader(db.DataSource);
        var empty = await reader.ListAsync(Q());
        Assert.Equal((AdminReadOutcome.Found, 0L), (empty.Outcome, empty.TotalCount));
        Assert.Empty(empty.Items);
        for (var i = 0; i < 7; i++) await Insert(db, "s", "UpdateUser", "NoChanges", T.AddMinutes(i));
        var beyond = await reader.ListAsync(Q(page: 5, size: 3));
        Assert.Equal((7L, 0), (beyond.TotalCount, beyond.Items.Count)); // contagem na mesma instrução, mesmo com a página vazia
        var last = await reader.ListAsync(Q(page: 3, size: 3));
        Assert.Equal((7L, 1), (last.TotalCount, last.Items.Count));
    }

    [PgFact]
    public async Task Ordenacao_por_data_decrescente_com_desempate_estavel_por_event_id()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminAuditReader(db.DataSource);
        var same = new List<Guid>();
        for (var i = 0; i < 6; i++) same.Add(await Insert(db, "s", "UpdateUser", "NoChanges", T)); // mesmo instante
        var older = await Insert(db, "s", "UpdateUser", "NoChanges", T.AddHours(-1));
        var newer = await Insert(db, "s", "UpdateUser", "NoChanges", T.AddHours(1));
        var expected = new[] { newer.ToString() }.Concat(same.Select(g => g.ToString()).Order(StringComparer.Ordinal)).Append(older.ToString()).ToArray();
        Assert.Equal(expected, (await reader.ListAsync(Q(size: 100))).Items.Select(e => e.EventId.ToString()));
        var paged = new List<string>();
        for (var p = 1; p <= 3; p++) paged.AddRange((await reader.ListAsync(Q(page: p, size: 3))).Items.Select(e => e.EventId.ToString()));
        Assert.Equal(expected, paged);
    }

    [PgFact]
    public async Task Filtros_exatos_por_identidade_ator_com_emissor_operacao_resultado_e_periodo_inclusivo()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminAuditReader(db.DataSource);
        var p1 = Guid.NewGuid();
        var e1 = await Insert(db, "a1", "CreateUser", "Succeeded", T, p1);
        var e2 = await Insert(db, "a1", "UpdateUser", "Conflict", T.AddDays(1), p1);
        var e3 = await Insert(db, "a2", "UpdateUser", "Succeeded", T.AddDays(2));
        var e4 = await Insert(db, "a1", "DisableUser", "Failed", T.AddDays(3), null, "https://outro.test");
        async Task<string[]> Ids(AdminAuditQuery q) => (await reader.ListAsync(q)).Items.Select(e => e.EventId.ToString()).ToArray();
        string[] S(params Guid[] g) => g.Select(x => x.ToString()).ToArray();

        Assert.Equal(S(e2, e1), await Ids(Q(person: p1)));
        Assert.Equal(S(e2, e1), await Ids(Q(iss: Iss, sub: "a1"))); // o mesmo subject em outro emissor não entra
        Assert.Equal(S(e4), await Ids(Q(iss: "https://outro.test", sub: "a1")));
        Assert.Equal(S(e3, e2), await Ids(Q(op: AdminAuditOperation.UpdateUser)));
        Assert.Equal(S(e3, e1), await Ids(Q(res: AdminAuditResult.Succeeded)));
        Assert.Equal(S(e3), await Ids(Q(from: T.AddDays(2), through: T.AddDays(2)))); // limites inclusivos
        Assert.Equal(S(e4, e3), await Ids(Q(from: T.AddDays(2))));
        Assert.Equal(S(e2, e1), await Ids(Q(through: T.AddDays(1))));
        Assert.Equal(S(e1), await Ids(Q(person: p1, op: AdminAuditOperation.CreateUser, res: AdminAuditResult.Succeeded, iss: Iss, sub: "a1", from: T, through: T)));
        Assert.Empty(await Ids(Q(person: p1, res: AdminAuditResult.Failed)));
        Assert.Empty(await Ids(Q(iss: Iss, sub: "a")));  // sem prefixo
        Assert.Empty(await Ids(Q(iss: Iss, sub: "A1"))); // sem diferença de caixa
        Assert.Empty(await Ids(Q(iss: Iss, sub: "a%")));
        Assert.Empty(await Ids(Q(iss: Iss, sub: "a_")));
    }

    [PgFact]
    public async Task Consulta_fora_dos_limites_e_Invalid_e_sem_valores_no_ToString()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminAuditReader(db.DataSource);
        var bad = new[]
        {
            Q(page: 0), Q(page: AdminAuditQuery.MaxPage + 1), Q(size: 0), Q(size: AdminAuditQuery.MaxPageSize + 1),
            Q(person: Guid.Empty), Q(iss: Iss), Q(sub: "so-subject"), Q(iss: Iss, sub: "com espaco"), Q(iss: Iss, sub: "acentuação"), Q(iss: Iss, sub: new string('x', 257)),
            Q(op: (AdminAuditOperation)99), Q(res: (AdminAuditResult)99),
            Q(from: T, through: T.AddDays(-1)), Q(from: T, through: T.AddDays(367)), Q(from: new DateTimeOffset(2019, 12, 31, 0, 0, 0, TimeSpan.Zero)),
            Q(from: new DateTimeOffset(2026, 3, 10, 12, 0, 0, TimeSpan.FromHours(3))),
        };
        foreach (var q in bad) Assert.Equal(AdminReadOutcome.Invalid, (await reader.ListAsync(q)).Outcome);
        Assert.Equal(AdminReadOutcome.Found, (await reader.ListAsync(Q(from: T, through: T.AddDays(366)))).Outcome); // exatamente no limite
        Assert.DoesNotContain("segredo-do-ator", Q(iss: Iss, sub: "segredo-do-ator").ToString());
        Assert.DoesNotContain(Iss, Q(iss: Iss, sub: "x").ToString());
    }

    [PgFact]
    public async Task Contagem_e_itens_vem_do_mesmo_snapshot_sob_escrita_concorrente()
    {
        await using var db = await TestDatabase.CreateAsync();
        var reader = new AdminAuditReader(db.DataSource);
        using var stop = new CancellationTokenSource();
        var writer = Task.Run(async () =>
        {
            try
            {
                for (var i = 0; i < 150; i++) { await Insert(db, "w", "UpdateUser", "NoChanges", DateTimeOffset.UtcNow); await Task.Delay(5); }
            }
            finally
            {
                stop.Cancel();
            }
        });

        var bad = new List<string>();
        var reads = 0;
        while (!stop.IsCancellationRequested)
        {
            foreach (var page in new[] { 1, 2 })
            {
                var r = await reader.ListAsync(Q(page: page, size: 4));
                reads++;
                var expected = (int)Math.Clamp(r.TotalCount - ((page - 1) * 4), 0, 4);
                if (r.Outcome != AdminReadOutcome.Found || r.Items.Count != expected) bad.Add($"page {page}: {r.Items.Count} itens para total {r.TotalCount}");
            }
        }

        await writer;
        Assert.True(reads > 4);
        Assert.Empty(bad);
        Assert.Equal(150, (await reader.ListAsync(Q())).TotalCount);
    }

    [Fact]
    public void O_contrato_so_expoe_leitura_e_o_registro_so_tem_os_campos_autorizados()
    {
        Assert.Equal(["ListAsync"], typeof(IAdminAuditReader).GetMethods().Select(m => m.Name));
        Assert.Equal(["ActorIssuer", "ActorSubject", "ConfirmedChange", "CorrelationId", "ErrorCode", "EventId", "OccurredAt", "Operation", "PersonId", "Result"],
            typeof(AdminAuditEvent).GetProperties().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(typeof(AdminAuditReader).GetMethods(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.DeclaredOnly), m => m.Name.Contains("Insert") || m.Name.Contains("Record") || m.Name.Contains("Delete"));
    }
}
