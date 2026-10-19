using System.Security.Cryptography;
using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

public class StoreTests
{
    [PgFact]
    public async Task Insere_identidade_valida_e_le_de_volta_com_os_dados_normalizados()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(username: "Ana.Silva", email: "Ana@Example.TEST");
        var cpf = Fake.Protected(keyId: "k-2026-01");

        var added = await db.Store.AddAsync(identity, cpf);

        Assert.True(added.Succeeded);
        var read = (await db.Store.GetAsync(identity.PersonId))!;
        Assert.Equal(identity.PersonId, read.PersonId);
        Assert.Equal("ana.silva", read.Username.Value);
        Assert.Equal("ana@example.test", read.Email.Value);
        Assert.Equal(identity.FullName, read.FullName);
        Assert.Equal("+5551999990001", read.Phone!.E164);
        Assert.Equal(IdentityStatus.Pending, read.Status);
        Assert.Equal(1, read.Version);
        Assert.InRange(read.CreatedAt, DateTimeOffset.UtcNow.AddMinutes(-2), DateTimeOffset.UtcNow.AddMinutes(2));
        Assert.Equal(read.CreatedAt, read.UpdatedAt);
        Assert.Equal(identity.PersonId, (await db.Store.FindByUsernameAsync(identity.Username))!.PersonId);
        Assert.Null(await db.Store.GetAsync(Guid.NewGuid()));
    }

    [PgFact]
    public async Task Telefone_ausente_fica_nulo_no_banco_e_na_leitura()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity(phone: null);
        Assert.True((await db.Store.AddAsync(identity, Fake.Protected())).Succeeded);

        Assert.Null((await db.Store.GetAsync(identity.PersonId))!.Phone);
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities WHERE phone IS NULL"));
        Assert.Equal(0, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities WHERE phone = ''"));
    }

    [PgFact]
    public async Task Username_email_e_cpf_duplicados_sao_conflitos_com_o_campo_e_sem_resquicio()
    {
        await using var db = await TestDatabase.CreateAsync();
        var hmac = RandomNumberGenerator.GetBytes(32);
        var first = Fake.Identity(username: "primeiro", email: "primeiro@example.test");
        Assert.True((await db.Store.AddAsync(first, Fake.Protected(hmac))).Succeeded);

        var byUsername = await db.Store.AddAsync(Fake.Identity(username: "PRIMEIRO"), Fake.Protected());
        var byEmail = await db.Store.AddAsync(Fake.Identity(email: "Primeiro@Example.Test"), Fake.Protected());
        var byCpf = await db.Store.AddAsync(Fake.Identity(), Fake.Protected(hmac));
        var byId = await db.Store.AddAsync(Fake.Identity(id: first.PersonId), Fake.Protected());

        Assert.Equal(StoreError.Conflict, byUsername.Error); Assert.Equal([IdentityField.Username], byUsername.ConflictFields);
        Assert.Equal(StoreError.Conflict, byEmail.Error); Assert.Equal([IdentityField.Email], byEmail.ConflictFields);
        Assert.Equal(StoreError.Conflict, byCpf.Error); Assert.Equal([IdentityField.Cpf], byCpf.ConflictFields);
        Assert.Equal(StoreError.DuplicateId, byId.Error);
        // transação inteira desfeita: nenhuma reserva órfã
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
        Assert.Equal(1, await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"));
        Assert.DoesNotContain("primeiro@", byEmail.ToString()); // resultado sem valores
    }

    [PgFact]
    public async Task Conflitos_sob_concorrencia_username_email_e_cpf()
    {
        await using var db = await TestDatabase.CreateAsync();
        const int n = 24;
        var sameUser = await Race(db, i => (Fake.Identity(username: "corrida"), Fake.Protected()));
        var mail = "corrida@example.test";
        var sameMail = await Race(db, i => (Fake.Identity(email: mail), Fake.Protected()));
        var hmac = RandomNumberGenerator.GetBytes(32);
        var sameCpf = await Race(db, i => (Fake.Identity(), Fake.Protected(hmac)));

        foreach (var (results, field) in new[] { (sameUser, IdentityField.Username), (sameMail, IdentityField.Email), (sameCpf, IdentityField.Cpf) })
        {
            Assert.Equal(n, results.Length);
            var ok = results.Count(r => r.Succeeded);
            var conflicts = results.Where(r => !r.Succeeded).ToList();
            // o primeiro campo de cada corrida só pode ser vencido uma vez; as demais perdem exatamente nele
            Assert.Equal(1, ok);
            Assert.All(conflicts, r => Assert.Equal(StoreError.Conflict, r.Error));
            Assert.All(conflicts, r => Assert.Contains(field, r.ConflictFields));
        }

        Assert.Equal(await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"), await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"));

        static async Task<StoreResult<StoredIdentity>[]> Race(TestDatabase d, Func<int, (HumanIdentity, ProtectedCpf)> make)
        {
            var gate = new TaskCompletionSource();
            var tasks = Enumerable.Range(0, n).Select(async i =>
            {
                var (identity, cpf) = make(i);
                await gate.Task;
                return await d.Store.AddAsync(identity, cpf);
            }).ToArray();
            gate.SetResult();
            return await Task.WhenAll(tasks);
        }
    }

    [PgFact]
    public async Task Corrida_mista_nunca_viola_a_unicidade()
    {
        await using var db = await TestDatabase.CreateAsync();
        var hmacs = Enumerable.Range(0, 5).Select(_ => RandomNumberGenerator.GetBytes(32)).ToArray();
        var rng = new Random(7);
        var attempts = Enumerable.Range(0, 60).Select(i => (Fake.Identity(username: $"mix{rng.Next(8)}", email: $"mix{rng.Next(8)}@example.test"), Fake.Protected(hmacs[rng.Next(5)]))).ToArray();

        var results = await Task.WhenAll(attempts.Select(a => Task.Run(() => db.Store.AddAsync(a.Item1, a.Item2))));

        var ok = results.Count(r => r.Succeeded);
        Assert.InRange(ok, 1, 5); // no máximo 5 CPFs distintos => no máximo 5 linhas
        Assert.Equal(ok, await db.ScalarAsync<long>("SELECT count(*) FROM identity.identities"));
        Assert.Equal(ok, await db.ScalarAsync<long>("SELECT count(DISTINCT username) FROM identity.identities"));
        Assert.Equal(ok, await db.ScalarAsync<long>("SELECT count(DISTINCT email) FROM identity.identities"));
        Assert.Equal(ok, await db.ScalarAsync<long>("SELECT count(DISTINCT cpf_hmac) FROM identity.identities"));
        Assert.Equal(ok, await db.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"));
        Assert.All(results.Where(r => !r.Succeeded), r => Assert.Equal(StoreError.Conflict, r.Error));
    }

    [PgFact]
    public async Task Identidade_desativada_continua_ocupando_username_email_e_cpf()
    {
        await using var db = await TestDatabase.CreateAsync();
        var hmac = RandomNumberGenerator.GetBytes(32);
        var identity = Fake.Identity(username: "saiu", email: "saiu@example.test");
        var stored = (await db.Store.AddAsync(identity, Fake.Protected(hmac))).Value;
        var active = (await db.Store.SetStatusAsync(identity.PersonId, stored.Version, IdentityStatus.Active)).Value;
        var disabled = await db.Store.SetStatusAsync(identity.PersonId, active.Version, IdentityStatus.Disabled);
        Assert.Equal(IdentityStatus.Disabled, disabled.Value.Status);

        Assert.Equal([IdentityField.Username], (await db.Store.AddAsync(Fake.Identity(username: "saiu"), Fake.Protected())).ConflictFields);
        Assert.Equal([IdentityField.Email], (await db.Store.AddAsync(Fake.Identity(email: "saiu@example.test"), Fake.Protected())).ConflictFields);
        Assert.Equal([IdentityField.Cpf], (await db.Store.AddAsync(Fake.Identity(), Fake.Protected(hmac))).ConflictFields);
        Assert.Equal(IdentityStatus.Disabled, (await db.Store.FindByUsernameAsync(identity.Username))!.Status);

        // reativar continua possível (Disabled -> Active)
        Assert.Equal(IdentityStatus.Active, (await db.Store.SetStatusAsync(identity.PersonId, disabled.Value.Version, IdentityStatus.Active)).Value.Status);
    }

    [PgFact]
    public async Task Transicao_de_status_invalida_e_recusada()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity();
        var v1 = (await db.Store.AddAsync(identity, Fake.Protected())).Value;
        var v2 = (await db.Store.SetStatusAsync(identity.PersonId, v1.Version, IdentityStatus.Active)).Value;

        var back = await db.Store.SetStatusAsync(identity.PersonId, v2.Version, IdentityStatus.Pending);

        Assert.Equal(StoreError.InvalidTransition, back.Error);
        Assert.Equal(IdentityStatus.Active, (await db.Store.GetAsync(identity.PersonId))!.Status);
        Assert.Equal(StoreError.NotFound, (await db.Store.SetStatusAsync(Guid.NewGuid(), 1, IdentityStatus.Active)).Error);
    }

    [PgFact]
    public async Task Atualizacao_concorrente_e_detectada_pela_versao()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity();
        var original = (await db.Store.AddAsync(identity, Fake.Protected())).Value;
        Assert.Equal(1, original.Version);

        // dois leitores veem a versão 1
        var a = await db.Store.UpdateProfileAsync(identity.PersonId, 1, new ProfileChanges(FullName: PersonName.Create("Nome Do A").Value));
        var b = await db.Store.UpdateProfileAsync(identity.PersonId, 1, new ProfileChanges(FullName: PersonName.Create("Nome Do B").Value));

        Assert.True(a.Succeeded);
        Assert.Equal(2, a.Value.Version);
        Assert.Equal(StoreError.ConcurrencyConflict, b.Error);
        Assert.Equal("Nome Do A", (await db.Store.GetAsync(identity.PersonId))!.FullName.Value); // a gravação de B NÃO sobrescreveu A
        Assert.True((await db.Store.UpdateProfileAsync(identity.PersonId, 2, new ProfileChanges(FullName: PersonName.Create("Nome Do B").Value))).Succeeded); // relê e reaplica
        Assert.Equal(StoreError.ConcurrencyConflict, (await db.Store.SetStatusAsync(identity.PersonId, 1, IdentityStatus.Active)).Error);
    }

    [PgFact]
    public async Task Corrida_de_atualizacoes_com_a_mesma_versao_tem_um_unico_vencedor()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity();
        Assert.True((await db.Store.AddAsync(identity, Fake.Protected())).Succeeded);

        var gate = new TaskCompletionSource();
        var tasks = Enumerable.Range(0, 16).Select(async i =>
        {
            await gate.Task;
            return await db.Store.UpdateProfileAsync(identity.PersonId, 1, new ProfileChanges(FullName: PersonName.Create($"Nome {(char)('A' + i)}").Value));
        }).ToArray();
        gate.SetResult();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.All(results.Where(r => !r.Succeeded), r => Assert.Equal(StoreError.ConcurrencyConflict, r.Error));
        Assert.Equal(2, (await db.Store.GetAsync(identity.PersonId))!.Version);
    }

    [PgFact]
    public async Task Alteracao_direta_no_banco_tambem_incrementa_a_versao_e_invalida_o_leitor_antigo()
    {
        await using var db = await TestDatabase.CreateAsync();
        var identity = Fake.Identity();
        Assert.True((await db.Store.AddAsync(identity, Fake.Protected())).Succeeded);

        await db.ExecAsync("UPDATE identity.identities SET full_name = 'Alterado Por Fora', version = 99 WHERE id = @id", ("id", identity.PersonId)); // tenta forçar a versão

        var stored = (await db.Store.GetAsync(identity.PersonId))!;
        Assert.Equal(2, stored.Version); // o gatilho decide: versão anterior + 1
        Assert.Equal(StoreError.ConcurrencyConflict, (await db.Store.UpdateProfileAsync(identity.PersonId, 1, new ProfileChanges(FullName: PersonName.Create("Velho").Value))).Error);
    }

    [PgFact]
    public async Task Atualizacao_de_perfil_muda_so_o_informado_e_trata_telefone_e_conflitos()
    {
        await using var db = await TestDatabase.CreateAsync();
        var other = Fake.Identity(email: "outro@example.test");
        await db.Store.AddAsync(other, Fake.Protected());
        var identity = Fake.Identity(phone: null);
        var v1 = (await db.Store.AddAsync(identity, Fake.Protected())).Value;
        await Task.Delay(30);

        var v2 = (await db.Store.UpdateProfileAsync(identity.PersonId, v1.Version, new ProfileChanges(Phone: PhoneChange.Set(PhoneNumber.Create("+351 912 345 678").Value)))).Value;
        Assert.Equal("+351912345678", v2.Phone!.E164);
        Assert.Equal(v1.Email, v2.Email);
        Assert.Equal(v1.CreatedAt, v2.CreatedAt);
        Assert.True(v2.UpdatedAt > v1.UpdatedAt);

        var v3 = (await db.Store.UpdateProfileAsync(identity.PersonId, v2.Version, new ProfileChanges(Phone: PhoneChange.Clear()))).Value;
        Assert.Null(v3.Phone);

        var clash = await db.Store.UpdateProfileAsync(identity.PersonId, v3.Version, new ProfileChanges(Email: EmailAddress.Create("OUTRO@example.test").Value));
        Assert.Equal(StoreError.Conflict, clash.Error); Assert.Equal([IdentityField.Email], clash.ConflictFields);
        Assert.Equal(v3.Email, (await db.Store.GetAsync(identity.PersonId))!.Email);
        Assert.Equal(v3.Version, (await db.Store.GetAsync(identity.PersonId))!.Version); // falha não consome versão

        var newCpf = Fake.Protected(keyId: "k-2");
        var v4 = (await db.Store.UpdateProfileAsync(identity.PersonId, v3.Version, new ProfileChanges(Cpf: newCpf))).Value;
        Assert.Equal("k-2", v4.Cpf.KeyId);
        Assert.Equal(newCpf.Hmac.ToArray(), v4.Cpf.Hmac.ToArray());
        Assert.Equal(StoreError.NotFound, (await db.Store.UpdateProfileAsync(Guid.NewGuid(), 1, new ProfileChanges())).Error);
    }
}
