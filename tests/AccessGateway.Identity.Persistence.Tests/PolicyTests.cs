using System.Reflection;
using System.Security.Cryptography;
using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

public class ReservationAndDeletionTests
{
    [PgFact]
    public async Task Cada_identidade_cria_a_reserva_permanente_do_username()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "reservado");
        await db.Store.AddAsync(identity, Fake.Protected());

        Assert.Equal(identity.PersonId, await db.ScalarAsync<Guid>("SELECT person_id FROM identity.username_reservations WHERE username = 'reservado'"));
    }

    [PgFact]
    public async Task Exclusao_fisica_e_truncamento_sao_proibidos_pelo_proprio_banco()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "fica");
        await db.Store.AddAsync(identity, Fake.Protected());

        Assert.Equal(PostgresErrorCodes.RestrictViolation, await db.ErrorOfAsync("DELETE FROM identity.identities WHERE id = @id", ("id", identity.PersonId)));
        Assert.Equal(PostgresErrorCodes.RestrictViolation, await db.ErrorOfAsync("DELETE FROM identity.identities"));
        Assert.Equal(PostgresErrorCodes.RestrictViolation, await db.ErrorOfAsync("TRUNCATE identity.identities CASCADE"));
        Assert.Equal(PostgresErrorCodes.RestrictViolation, await db.ErrorOfAsync("DELETE FROM identity.username_reservations WHERE username = 'fica'"));
        Assert.Equal(PostgresErrorCodes.RestrictViolation, await db.ErrorOfAsync("UPDATE identity.username_reservations SET username = 'outro' WHERE username = 'fica'"));
        Assert.Equal(PostgresErrorCodes.RestrictViolation, await db.ErrorOfAsync("UPDATE identity.username_reservations SET person_id = gen_random_uuid() WHERE username = 'fica'"));
        Assert.Equal(PostgresErrorCodes.RestrictViolation, await db.ErrorOfAsync("TRUNCATE identity.username_reservations CASCADE"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"));
    }

    [PgFact]
    public async Task Username_id_e_data_de_criacao_sao_imutaveis()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "fixo");
        await db.Store.AddAsync(identity, Fake.Protected());

        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.identities SET username = 'novo' WHERE id = @id", ("id", identity.PersonId)));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.identities SET id = gen_random_uuid() WHERE id = @id", ("id", identity.PersonId)));
        Assert.Equal(PostgresErrorCodes.CheckViolation, await db.ErrorOfAsync("UPDATE identity.identities SET created_at = now() + interval '1 day' WHERE id = @id", ("id", identity.PersonId)));
        Assert.Equal("fixo", (await db.Store.GetAsync(identity.PersonId))!.Username.Value);
    }

    [PgFact]
    public async Task Mesmo_com_manutencao_privilegiada_o_username_nunca_volta_a_ser_usado_por_outra_pessoa()
    {
        await using var db = await TestDatabase.CreateAsync();
        var first = Fake.Identity(username: "historico");
        await db.Store.AddAsync(first, Fake.Protected());

        // Simula um futuro arquivamento/limpeza feita por superusuário com os gatilhos desligados (session_replication_role = replica).
        await using (var conn = await db.DataSource.OpenConnectionAsync())
        {
            await using var cmd = new NpgsqlCommand("SET session_replication_role = replica; DELETE FROM identity.identities WHERE username = 'historico'", conn);
            await cmd.ExecuteNonQueryAsync();
        }

        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations WHERE username = 'historico'"));
        var again = await db.Store.AddAsync(Fake.Identity(username: "historico"), Fake.Protected());
        Assert.Equal(StoreError.Conflict, again.Error); Assert.Equal([IdentityField.Username], again.ConflictFields);
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities")); // nada entrou
    }

    [Fact]
    public void A_api_publica_nao_tem_nenhuma_operacao_de_exclusao()
    {
        var assembly = typeof(IdentityStore).Assembly;
        var forbidden = new[] { "delete", "remove", "purge", "truncate", "drop", "erase", "destroy", "rename" };
        foreach (var type in assembly.GetExportedTypes())
        {
            Assert.DoesNotContain(type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Where(m => !m.IsSpecialName), m => forbidden.Any(f => m.Name.Contains(f, StringComparison.OrdinalIgnoreCase)));
        }

        Assert.Equal(
            ["AddAsync", "FindByUsernameAsync", "FindConflictFieldsAsync", "GetAsync", "LookupIdempotencyAsync", "SetStatusAsync", "UpdateProfileAsync"],
            typeof(IdentityStore).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly).Select(m => m.Name).Order());
        // não há como alterar o username por esta API
        Assert.DoesNotContain(typeof(ProfileChanges).GetProperties(), p => p.Name.Contains("Username", StringComparison.Ordinal));
        // contexto e entidades não são públicos: ninguém fora do módulo consegue chamar Remove/ExecuteDelete
        Assert.DoesNotContain(assembly.GetExportedTypes(), t => t.Name.Contains("DbContext", StringComparison.Ordinal) || t.Name == "IdentityRecord");
        Assert.DoesNotContain(assembly.GetExportedTypes(), t => typeof(Microsoft.EntityFrameworkCore.DbContext).IsAssignableFrom(t));
    }

    [Fact]
    public void O_dominio_nao_depende_de_EF_Core_nem_de_banco()
    {
        var refs = typeof(HumanIdentity).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(refs, n => n.Contains("EntityFramework", StringComparison.Ordinal) || n.Contains("Npgsql", StringComparison.Ordinal) || n.Contains("Data", StringComparison.Ordinal));
        var persistenceRefs = typeof(IdentityStore).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(persistenceRefs, n => n.Contains("Lldap", StringComparison.Ordinal) || n.Contains("AccessGateway.Users", StringComparison.Ordinal));
    }
}

public class CpfProtectionFieldsTests
{
    [Fact]
    public void ProtectedCpf_valida_o_formato_dos_campos_opacos()
    {
        Assert.Throws<ArgumentException>(() => new ProtectedCpf(Array.Empty<byte>(), "k1", new byte[32]));
        Assert.Throws<ArgumentException>(() => new ProtectedCpf(new byte[1025], "k1", new byte[32]));
        Assert.Throws<ArgumentException>(() => new ProtectedCpf(new byte[8], " ", new byte[32]));
        Assert.Throws<ArgumentException>(() => new ProtectedCpf(new byte[8], new string('k', 65), new byte[32]));
        Assert.Throws<ArgumentException>(() => new ProtectedCpf(new byte[8], "k1", new byte[31]));
        Assert.Throws<ArgumentException>(() => new ProtectedCpf(new byte[8], "k1", new byte[33]));
        Assert.DoesNotContain("k1", new ProtectedCpf(new byte[8], "k1", new byte[32]).ToString());
    }

    [PgFact]
    public async Task Bytes_chave_e_hmac_voltam_identicos_e_o_cpf_em_claro_nao_existe_em_lugar_algum()
    {
        await using var db = await TestDatabase.CreateAsync();
        var cpfDigits = Fake.Cpf(4242);
        var protectedCpf = new ProtectedCpf(RandomNumberGenerator.GetBytes(61), "k-2026-10:a", RandomNumberGenerator.GetBytes(32));
        var identity = Fake.Identity(cpf: cpfDigits);
        await db.Store.AddAsync(identity, protectedCpf);

        var read = (await db.Store.GetAsync(identity.PersonId))!.Cpf;
        Assert.Equal(protectedCpf.Ciphertext.ToArray(), read.Ciphertext.ToArray());
        Assert.Equal(protectedCpf.Hmac.ToArray(), read.Hmac.ToArray());
        Assert.Equal("k-2026-10:a", read.KeyId);
        Assert.Equal(61, await db.ScalarAsync<int>("SELECT octet_length(cpf_ciphertext) FROM identity.identities"));
        Assert.Equal(32, await db.ScalarAsync<int>("SELECT octet_length(cpf_hmac) FROM identity.identities"));

        // as únicas colunas do CPF são opacas: bytea, identificador de chave e bytea
        var columns = await db.ScalarAsync<string>("SELECT string_agg(column_name || ':' || data_type, ',' ORDER BY column_name) FROM information_schema.columns WHERE table_schema='identity' AND table_name='identities' AND column_name LIKE 'cpf%'");
        Assert.Equal("cpf_ciphertext:bytea,cpf_hmac:bytea,cpf_key_id:character varying", columns);
        // nem os 11 dígitos nem a forma pontuada aparecem na linha inteira
        var row = await db.ScalarAsync<string>("SELECT row_to_json(i)::text FROM identity.identities i");
        Assert.DoesNotContain(cpfDigits, row);
        Assert.DoesNotContain($"{cpfDigits[..3]}.{cpfDigits[3..6]}.{cpfDigits[6..9]}-{cpfDigits[9..]}", row);
    }

    [PgFact]
    public async Task Troca_de_chave_atualiza_os_tres_campos_juntos_e_a_unicidade_vale_para_o_novo_hmac()
    {
        await using var db = await TestDatabase.CreateAsync();
        var a = Fake.Identity();
        var b = Fake.Identity();
        var sa = (await db.Store.AddAsync(a, Fake.Protected(keyId: "k-old"))).Value;
        var hmacB = RandomNumberGenerator.GetBytes(32);
        await db.Store.AddAsync(b, Fake.Protected(hmacB));

        var rekey = await db.Store.UpdateProfileAsync(a.PersonId, sa.Version, new ProfileChanges(Cpf: Fake.Protected(keyId: "k-new")));
        Assert.Equal("k-new", rekey.Value.Cpf.KeyId);

        var clash = await db.Store.UpdateProfileAsync(a.PersonId, rekey.Value.Version, new ProfileChanges(Cpf: Fake.Protected(hmacB)));
        Assert.Equal([IdentityField.Cpf], clash.ConflictFields);
    }
}
