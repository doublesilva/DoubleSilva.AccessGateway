using System.Security.Cryptography;
using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

public class MigrationTests
{
    [PgFact]
    public async Task Aplica_cria_tabelas_indices_restricoes_e_gatilhos_e_registra_o_historico()
    {
        await using var db = await TestDatabase.CreateAsync();

        Assert.Equal(["admin_audit_events", "admin_audit_events_for_read", "admin_idempotency_keys", "application_accesses", "applications", "authorization_decision_source", "identities", "identities_for_admin_read", "identities_for_directory", "invitations", "invitations_for_admin_read", "oidc_identity_links", "password_setups", "provisioning_operations", "provisioning_status_for_admin_read", "user_profiles", "username_reservations"], await Names(db, "SELECT table_name FROM information_schema.tables WHERE table_schema='identity' AND table_name NOT LIKE '\\_\\_%' ORDER BY 1"));
        Assert.Equal(
            ["ux_identities_cpf_hmac", "ux_identities_email", "ux_identities_username"],
            await Names(db, "SELECT indexname FROM pg_indexes WHERE schemaname='identity' AND tablename='identities' AND indexdef LIKE 'CREATE UNIQUE%' AND indexname LIKE 'ux\\_%' ORDER BY 1"));
        // índices únicos SEM filtro parcial: valem também para identidades desativadas
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM pg_indexes WHERE schemaname='identity' AND indexdef LIKE '% WHERE %'"));
        Assert.Equal(
            ["ck_identities_cpf_ciphertext", "ck_identities_cpf_hmac", "ck_identities_cpf_key_id", "ck_identities_email", "ck_identities_full_name", "ck_identities_phone",
             "ck_identities_status", "ck_identities_username", "ck_identities_version"],
            await Names(db, "SELECT conname FROM pg_constraint WHERE contype='c' AND conrelid='identity.identities'::regclass ORDER BY 1"));
        Assert.Equal(
            ["trg_identities_before_update", "trg_identities_no_delete", "trg_identities_no_truncate", "trg_reservations_immutable", "trg_reservations_no_truncate"],
            await Names(db, "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgrelid IN ('identity.identities'::regclass,'identity.username_reservations'::regclass) ORDER BY 1"));
        Assert.Equal(["InitialIdentity", "ProvisioningOperations", "ProvisioningIdentityVersion", "ProvisioningIdentityView", "AdminReadView", "AdminProvisioningStatusView", "AdminAuditEvents", "AdminAuditEventsReadView", "AdminIdempotencyKeys", "Invitations", "InvitationAcceptance", "PasswordSetup", "InvitationRevocation", "ApplicationCatalog", "OidcAuthorization", "UserProfiles"], (await Names(db, "SELECT \"MigrationId\" FROM identity.__ef_migrations_history ORDER BY 1")).Select(x => x.Split((char)95)[1]).ToList());
        Assert.Equal(16, IdentityDatabase.MigrationNames().Count);
    }

    [PgFact]
    public async Task Aplicar_de_novo_e_idempotente()
    {
        await using var db = await TestDatabase.CreateAsync();
        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal(16, await db.ScalarAsync<long>("SELECT count(*) FROM identity.__ef_migrations_history"));
    }

    [PgFact]
    public async Task Reversao_remove_tabelas_e_funcoes_e_a_reaplicacao_funciona()
    {
        await using var db = await TestDatabase.CreateAsync();
        await db.Store.AddAsync(Fake.Identity(), Fake.Protected());

        await IdentityDatabase.RevertAsync(db.DataSource, "0");

        Assert.Empty(await Names(db, "SELECT table_name FROM information_schema.tables WHERE table_schema='identity' AND table_name NOT LIKE '\\_\\_%'"));
        Assert.Empty(await Names(db, "SELECT proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='identity'"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.__ef_migrations_history"));

        await IdentityDatabase.MigrateAsync(db.DataSource); // volta limpa
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
        Assert.True((await db.Store.AddAsync(Fake.Identity(), Fake.Protected())).Succeeded);
    }

    [PgFact]
    public async Task Nao_toca_em_tabelas_de_outros_modulos()
    {
        await using var db = await TestDatabase.CreateAsync(migrate: false);
        await db.ExecAsync("CREATE TABLE public.outro_modulo (id int primary key, valor text); INSERT INTO public.outro_modulo VALUES (1, 'intacto')");
        var before = await db.ScalarAsync<string>("SELECT string_agg(table_schema || '.' || table_name, ',' ORDER BY 1) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema')");

        await IdentityDatabase.MigrateAsync(db.DataSource);
        Assert.Equal("intacto", await db.ScalarAsync<string>("SELECT valor FROM public.outro_modulo WHERE id=1"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name <> 'outro_modulo'"));

        await IdentityDatabase.RevertAsync(db.DataSource, "0");
        Assert.Equal("intacto", await db.ScalarAsync<string>("SELECT valor FROM public.outro_modulo WHERE id=1"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name <> 'outro_modulo'"));
        Assert.NotNull(before);
    }

    private static async Task<List<string>> Names(TestDatabase db, string sql)
    {
        await using var cmd = db.DataSource.CreateCommand(sql);
        await using var r = await cmd.ExecuteReaderAsync();
        var list = new List<string>();
        while (await r.ReadAsync()) list.Add(r.GetString(0));
        return list;
    }
}

public class ConstraintTests
{
    private static readonly string[] Columns = ["id", "username", "full_name", "email", "phone", "status", "cpf_ciphertext", "cpf_key_id", "cpf_hmac"];

    /// <summary>INSERT cru (reserva + identidade) com valores válidos, sobrescrevendo alguns. Devolve o SQLSTATE do erro ou null.</summary>
    private static async Task<string?> RawInsert(TestDatabase db, Dictionary<string, object?>? overrides = null, bool reserve = true)
    {
        var id = Guid.NewGuid();
        var n = Guid.NewGuid().ToString("N")[..8];
        var v = new Dictionary<string, object?>
        {
            ["id"] = id, ["username"] = "u" + n, ["full_name"] = "Pessoa Teste", ["email"] = $"u{n}@example.test", ["phone"] = "+5551999990001",
            ["status"] = "Pending", ["cpf_ciphertext"] = RandomNumberGenerator.GetBytes(40), ["cpf_key_id"] = "k1", ["cpf_hmac"] = RandomNumberGenerator.GetBytes(32),
        };
        foreach (var (k, val) in overrides ?? []) v[k] = val;
        var reservedName = (v["username"] as string) ?? "u" + n;
        var sql = (reserve ? "INSERT INTO identity.username_reservations(username, person_id) VALUES (@rn, @id); " : "")
                  + $"INSERT INTO identity.identities({string.Join(",", Columns)}) VALUES ({string.Join(",", Columns.Select(c => "@" + c))})";
        await using var cmd = db.DataSource.CreateCommand(sql);
        cmd.Parameters.AddWithValue("rn", reservedName.ToLowerInvariant().Length is > 0 and <= 32 ? reservedName : "x");
        foreach (var c in Columns)
        {
            var p = new NpgsqlParameter(c, v[c] ?? DBNull.Value);
            if (v[c] is byte[]) p.NpgsqlDbType = NpgsqlTypes.NpgsqlDbType.Bytea;
            cmd.Parameters.Add(p);
        }

        try
        {
            await cmd.ExecuteNonQueryAsync();
            return null;
        }
        catch (PostgresException e)
        {
            return e.SqlState;
        }
    }

    [PgFact]
    public async Task Insercao_crua_valida_e_telefone_ausente_sao_aceitos()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Null(await RawInsert(db));
        Assert.Null(await RawInsert(db, new() { ["phone"] = null }));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities WHERE phone IS NULL"));
    }

    [PgTheory]
    [InlineData("id")]
    [InlineData("username")]
    [InlineData("full_name")]
    [InlineData("email")]
    [InlineData("status")]
    [InlineData("cpf_ciphertext")]
    [InlineData("cpf_key_id")]
    [InlineData("cpf_hmac")]
    public async Task Campos_obrigatorios_recusam_nulo(string column)
    {
        await using var db = await TestDatabase.CreateAsync();
        // reserva à parte para o username nulo não falhar na reserva
        var overrides = new Dictionary<string, object?> { [column] = null };
        var code = column == "username"
            ? await RawInsert(db, overrides, reserve: false)
            : await RawInsert(db, overrides);
        Assert.Equal(PostgresErrorCodes.NotNullViolation, code);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
    }

    [PgTheory]
    [InlineData("username", "Alice")]
    [InlineData("username", "1abc")]
    [InlineData("username", "a")]
    [InlineData("email", "Ana@Example.test")]
    [InlineData("email", "semarroba")]
    [InlineData("full_name", "")]
    [InlineData("full_name", " Ana ")]
    [InlineData("phone", "51999990001")]
    [InlineData("phone", "+0551999990001")]
    [InlineData("phone", "+55-51-99999")]
    [InlineData("status", "Deleted")]
    [InlineData("status", "pending")]
    [InlineData("cpf_key_id", "")]
    [InlineData("cpf_key_id", "com espaço")]
    public async Task Check_constraints_recusam_valores_invalidos(string column, string value)
    {
        await using var db = await TestDatabase.CreateAsync();
        // para username inválido a reserva também é recusada pelo seu próprio CHECK (mesmo SQLSTATE)
        Assert.Equal(PostgresErrorCodes.CheckViolation, await RawInsert(db, new() { [column] = value }));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
    }

    [PgTheory]
    [InlineData(0)]
    [InlineData(1025)]
    public async Task Texto_cifrado_vazio_ou_grande_demais_e_recusado(int length)
        => await CheckBytes("cpf_ciphertext", length);

    [PgTheory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public async Task Hmac_precisa_ter_exatamente_32_bytes(int length)
        => await CheckBytes("cpf_hmac", length);

    private static async Task CheckBytes(string column, int length)
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Equal(PostgresErrorCodes.CheckViolation, await RawInsert(db, new() { [column] = new byte[length] }));
    }

    [PgFact]
    public async Task Identidade_exige_reserva_do_username_para_a_mesma_pessoa()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, await RawInsert(db, new() { ["username"] = "semreserva" }, reserve: false));

        // reserva existe, mas é de OUTRA pessoa: a chave composta (username, id) recusa
        await db.ExecAsync("INSERT INTO identity.username_reservations(username, person_id) VALUES ('alheio', @p)", ("p", Guid.NewGuid()));
        Assert.Equal(PostgresErrorCodes.ForeignKeyViolation, await RawInsert(db, new() { ["username"] = "alheio" }, reserve: false));
    }

    [PgFact]
    public async Task Unicidade_no_banco_para_username_email_e_hmac()
    {
        await using var db = await TestDatabase.CreateAsync();
        var hmac = RandomNumberGenerator.GetBytes(32);
        Assert.Null(await RawInsert(db, new() { ["username"] = "dup", ["email"] = "dup@example.test", ["cpf_hmac"] = hmac }));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, await RawInsert(db, new() { ["email"] = "dup@example.test" }));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, await RawInsert(db, new() { ["cpf_hmac"] = hmac }));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, await RawInsert(db, new() { ["username"] = "dup" }));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"));
    }
}
