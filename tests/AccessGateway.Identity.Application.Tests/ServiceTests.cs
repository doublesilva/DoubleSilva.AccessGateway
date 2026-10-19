using AccessGateway.Identity.Protection;

namespace AccessGateway.Identity.Application.Tests;

public class CreationTests
{
    [PgFact]
    public async Task Cadastro_completo_nasce_pendente_e_o_cpf_fica_protegido_no_banco()
    {
        await using var lab = await Lab.CreateAsync();
        var cmd = Data.Command(username: "Ana.Silva", email: "Ana@Example.TEST", cpf: "529.982.247-25");

        var r = await lab.Service.CreateAsync(cmd);

        Assert.True(r.Succeeded, r.ToString());
        var v = r.Value;
        Assert.Equal("ana.silva", v.Username);
        Assert.Equal("ana@example.test", v.Email);
        Assert.Equal("+5551999990001", v.Phone);
        Assert.Equal(IdentityStatus.Pending, v.Status);
        Assert.Equal(1, v.Version);

        // linha no banco: cifra v1 (40 bytes), chave ativa, HMAC = o da camada de proteção; nada em claro
        var cpf = Cpf.Create("52998224725").Value;
        Assert.Equal(40, await lab.ScalarAsync<int>("SELECT octet_length(cpf_ciphertext) FROM identity.identities"));
        Assert.Equal("k2026a", await lab.ScalarAsync<string>("SELECT cpf_key_id FROM identity.identities"));
        Assert.Equal(lab.Protector.ComputeUniquenessId(cpf), await lab.ScalarAsync<byte[]>("SELECT cpf_hmac FROM identity.identities"));
        Assert.DoesNotContain("52998224725", await lab.ScalarAsync<string>("SELECT row_to_json(i)::text FROM identity.identities i"));
        Assert.Equal((1L, 1L), await lab.CountsAsync());
    }

    [PgFact]
    public async Task Descriptografia_de_teste_so_funciona_com_o_PersonId_definitivo()
    {
        await using var lab = await Lab.CreateAsync();
        var fixedId = Guid.Parse("7c9e6679-7425-40de-944b-e07fc1f90ae7");
        var service = lab.ServiceWith(lab.Protector, () => fixedId);

        var v = (await service.CreateAsync(Data.Command(cpf: "111.444.777-35"))).Value;

        Assert.Equal(fixedId, v.PersonId); // o Id gerado ANTES de cifrar é o definitivo
        var stored = (await lab.Store.GetAsync(fixedId))!;
        Assert.Equal("11144477735", lab.Protector.Recover(stored.Cpf.Ciphertext, stored.Cpf.KeyId, fixedId).Digits);
        Assert.Equal(CpfProtectionErrorCode.AuthenticationFailed,
            Assert.Throws<CpfProtectionException>(() => lab.Protector.Recover(stored.Cpf.Ciphertext, stored.Cpf.KeyId, Guid.NewGuid())).Code);
    }

    [PgFact]
    public async Task Cadastro_sem_telefone()
    {
        await using var lab = await Lab.CreateAsync();
        var r = await lab.Service.CreateAsync(Data.Command(phone: null));
        Assert.Null(r.Value.Phone);
        Assert.Equal(1, await lab.ScalarAsync<long>("SELECT count(*) FROM identity.identities WHERE phone IS NULL"));
        Assert.True((await lab.Service.CreateAsync(Data.Command(phone: "   "))).Succeeded);
    }

    [PgFact]
    public async Task O_cpf_e_protegido_ANTES_da_gravacao_e_o_banco_ainda_esta_vazio_nesse_momento()
    {
        await using var lab = await Lab.CreateAsync();
        var spy = new SpyProtector(lab.Protector, () => lab.CountsAsync().GetAwaiter().GetResult());
        var service = lab.ServiceWith(spy);

        Assert.True((await service.CreateAsync(Data.Command())).Succeeded);

        Assert.Equal((0L, 0L), Assert.Single(spy.CountsAtProtect));
        Assert.Equal((1L, 1L), await lab.CountsAsync());
    }

    [PgFact]
    public async Task Dados_invalidos_devolvem_todos_os_erros_sem_gravar_nem_proteger()
    {
        await using var lab = await Lab.CreateAsync();
        var spy = new SpyProtector(lab.Protector, () => (0L, 0L));
        var r = await lab.ServiceWith(spy).CreateAsync(new CreateIdentityCommand("Ana 123", "admin", "semarroba", "529.982.247-24", "(20) 99999-0001"));

        Assert.Equal(ApplicationError.Validation, r.Error);
        Assert.Equal(
            [IdentityField.FullName, IdentityField.Username, IdentityField.Email, IdentityField.Cpf, IdentityField.Phone],
            r.ValidationErrors.Select(e => e.Field));
        Assert.Empty(spy.CountsAtProtect);
        Assert.Equal((0L, 0L), await lab.CountsAsync());
    }

    [PgFact]
    public async Task Username_email_e_cpf_duplicados_sao_conflitos_estaveis()
    {
        await using var lab = await Lab.CreateAsync();
        var first = Data.Command(username: "primeiro", email: "primeiro@example.test", cpf: "529.982.247-25");
        Assert.True((await lab.Service.CreateAsync(first)).Succeeded);

        var byUser = await lab.Service.CreateAsync(Data.Command(username: "PRIMEIRO"));
        var byMail = await lab.Service.CreateAsync(Data.Command(email: "Primeiro@Example.test"));
        var byCpf = await lab.Service.CreateAsync(Data.Command(cpf: "52998224725"));
        var all = await lab.Service.CreateAsync(first);

        Assert.All([byUser, byMail, byCpf, all], r => Assert.Equal(ApplicationError.Conflict, r.Error));
        Assert.Equal([IdentityField.Username], byUser.ConflictFields);
        Assert.Equal([IdentityField.Email], byMail.ConflictFields);
        Assert.Equal([IdentityField.Cpf], byCpf.ConflictFields);
        Assert.Equal([IdentityField.Username, IdentityField.Email, IdentityField.Cpf], all.ConflictFields);
        Assert.Equal((1L, 1L), await lab.CountsAsync());
    }

    [PgFact]
    public async Task Criacoes_concorrentes_so_deixam_um_vencedor_por_chave_unica()
    {
        await using var lab = await Lab.CreateAsync();
        const int n = 24;
        foreach (var (make, field) in new (Func<int, CreateIdentityCommand>, IdentityField)[]
                 {
                     (_ => Data.Command(username: "corrida"), IdentityField.Username),
                     (_ => Data.Command(email: "corrida@example.test"), IdentityField.Email),
                     (_ => Data.Command(cpf: "529.982.247-25"), IdentityField.Cpf),
                 })
        {
            var gate = new TaskCompletionSource();
            var tasks = Enumerable.Range(0, n).Select(async i =>
            {
                var cmd = make(i);
                await gate.Task;
                return await lab.Service.CreateAsync(cmd);
            }).ToArray();
            gate.SetResult();
            var results = await Task.WhenAll(tasks);

            Assert.Equal(1, results.Count(r => r.Succeeded));
            Assert.All(results.Where(r => !r.Succeeded), r =>
            {
                Assert.Equal(ApplicationError.Conflict, r.Error);
                Assert.Contains(field, r.ConflictFields);
            });
        }

        Assert.Equal(await lab.ScalarAsync<long>("SELECT count(*) FROM identity.identities"), await lab.ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"));
    }
}

internal sealed class SpyProtector(ICpfProtector inner, Func<(long, long)> probe) : ICpfProtector
{
    public List<(long, long)> CountsAtProtect { get; } = [];

    public string ActiveKeyId => inner.ActiveKeyId;

    public ProtectedCpfValue Protect(Cpf cpf, Guid personId)
    {
        CountsAtProtect.Add(probe());
        return inner.Protect(cpf, personId);
    }

    public byte[] ComputeUniquenessId(Cpf cpf) => inner.ComputeUniquenessId(cpf);
}
