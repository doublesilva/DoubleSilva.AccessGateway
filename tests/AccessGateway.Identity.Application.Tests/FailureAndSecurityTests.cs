using System.Reflection;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Protection;
using Npgsql;

namespace AccessGateway.Identity.Application.Tests;

internal sealed class FailingProtector(Exception toThrow, ICpfProtector inner, bool failHmac = false) : ICpfProtector
{
    public string ActiveKeyId => inner.ActiveKeyId;

    public ProtectedCpfValue Protect(Cpf cpf, Guid personId) => throw toThrow;

    public byte[] ComputeUniquenessId(Cpf cpf) => failHmac ? throw toThrow : inner.ComputeUniquenessId(cpf);
}

public class FailureTests
{
    [PgFact]
    public async Task Falha_criptografica_na_criacao_nao_grava_nada()
    {
        await using var lab = await Lab.CreateAsync();
        var broken = lab.ServiceWith(new FailingProtector(new CpfProtectionException(CpfProtectionErrorCode.KeyInvalid), lab.Protector));

        var r = await broken.CreateAsync(Data.Command());

        Assert.Equal(ApplicationError.CryptoFailure, r.Error);
        Assert.Equal((0L, 0L), await lab.CountsAsync()); // nem identidade, nem reserva de username
        Assert.True((await lab.Service.CreateAsync(Data.Command(username: "tentardenovo"))).Succeeded);
    }

    [PgFact]
    public async Task Falha_criptografica_tambem_na_consulta_consultiva_vira_CryptoFailure()
    {
        await using var lab = await Lab.CreateAsync();
        var broken = lab.ServiceWith(new FailingProtector(new CpfProtectionException(CpfProtectionErrorCode.KeyMissing), lab.Protector, failHmac: true));
        Assert.Equal(ApplicationError.CryptoFailure, (await broken.CreateAsync(Data.Command())).Error);
        Assert.Equal((0L, 0L), await lab.CountsAsync());
    }

    [PgFact]
    public async Task Falha_criptografica_na_troca_de_cpf_deixa_a_linha_e_a_versao_intactas()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;
        var row = await lab.ScalarAsync<string>("SELECT row_to_json(i)::text FROM identity.identities i");
        var broken = lab.ServiceWith(new FailingProtector(new InvalidOperationException("52998224725 chave secreta"), lab.Protector));

        var r = await broken.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, FullName: "Nome Que Nao Entra", Cpf: "11144477735"));

        Assert.Equal(ApplicationError.CryptoFailure, r.Error);
        Assert.Equal(row, await lab.ScalarAsync<string>("SELECT row_to_json(i)::text FROM identity.identities i")); // nem o nome mudou (nada parcial)
    }

    [PgFact]
    public async Task Falha_de_banco_no_meio_da_criacao_desfaz_identidade_e_reserva_e_o_estado_e_conhecido()
    {
        await using var lab = await Lab.CreateAsync();
        // O INSERT da reserva passa; o da identidade falha (CHECK que nunca é satisfeito): tudo na mesma transação.
        await lab.ExecAsync("ALTER TABLE identity.identities ADD CONSTRAINT zz_falha CHECK (false) NOT VALID");

        var r = await lab.Service.CreateAsync(Data.Command(username: "naoentra"));

        Assert.Equal(ApplicationError.StorageFailure, r.Error);
        Assert.Equal(StorageOutcome.NotApplied, r.Outcome); // comprovado por consulta, não presumido
        Assert.Equal((0L, 0L), await lab.CountsAsync()); // sem reserva órfã

        await lab.ExecAsync("ALTER TABLE identity.identities DROP CONSTRAINT zz_falha");
        Assert.True((await lab.Service.CreateAsync(Data.Command(username: "naoentra"))).Succeeded); // o username NÃO ficou preso
        Assert.Equal((1L, 1L), await lab.CountsAsync());
    }

    [PgFact]
    public async Task Falha_de_banco_na_edicao_nao_perde_integridade()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;
        await lab.ExecAsync("ALTER TABLE identity.identities ADD CONSTRAINT zz_falha CHECK (full_name <> 'Falha Forcada') NOT VALID");

        var r = await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, FullName: "Falha Forcada"));

        Assert.Equal(ApplicationError.StorageFailure, r.Error);
        Assert.Equal(StorageOutcome.NotApplied, r.Outcome); // a versão continua a esperada ⇒ nada foi aplicado
        Assert.Equal(v, (await lab.Service.GetAsync(v.PersonId)).Value);
        await lab.ExecAsync("ALTER TABLE identity.identities DROP CONSTRAINT zz_falha");
        Assert.True((await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, FullName: "Falha Forcada"))).Succeeded);
    }

    [PgFact]
    public async Task Banco_indisponivel_e_resultado_desconhecido_sem_vazar_detalhes_e_sem_retry()
    {
        await using var lab = await Lab.CreateAsync();
        var host = Environment.GetEnvironmentVariable("IDENTITY_PG_HOST")!;
        await using var dead = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder { Host = host, Port = 1, Username = "x", Password = "senha-que-nao-pode-vazar", Database = "x", Timeout = 2, CommandTimeout = 2 }.ConnectionString);
        var service = new IdentityService(new IdentityStore(dead), lab.Protector);

        var created = await service.CreateAsync(Data.Command());
        var read = await service.GetAsync(Guid.NewGuid());
        var edit = await service.UpdateProfileAsync(new UpdateProfileCommand(Guid.NewGuid(), 1, FullName: "Fulano De Tal"));

        Assert.All([created, read, edit], r => Assert.Equal(ApplicationError.StorageFailure, r.Error));
        Assert.Equal(StorageOutcome.NotApplied, created.Outcome); // a falha ocorreu na consulta consultiva, antes de qualquer gravação
        Assert.Equal(StorageOutcome.Unknown, edit.Outcome); // não deu para confirmar o estado: não presumir (e nunca repetir sozinho)
        Assert.DoesNotContain("senha-que-nao-pode-vazar", created.ToString() + read + edit);
        Assert.Equal((0L, 0L), await lab.CountsAsync());
    }
}

public class SensitiveDataTests
{
    private const string Digits = "52998224725";

    [PgFact]
    public async Task Respostas_e_erros_nao_trazem_cpf_cifra_hmac_ou_chaves()
    {
        await using var lab = await Lab.CreateAsync();
        var cmd = Data.Command(username: "sigilo", cpf: "529.982.247-25");
        var ok = await lab.Service.CreateAsync(cmd);
        var cipher = await lab.ScalarAsync<byte[]>("SELECT cpf_ciphertext FROM identity.identities");
        var hmac = await lab.ScalarAsync<byte[]>("SELECT cpf_hmac FROM identity.identities");
        var texts = new List<string> { ok.ToString(), ok.Value.ToString(), cmd.ToString(), new UpdateProfileCommand(ok.Value.PersonId, 1, Cpf: Digits).ToString() };

        texts.Add((await lab.Service.CreateAsync(cmd)).ToString()); // conflito
        texts.Add((await lab.Service.CreateAsync(new CreateIdentityCommand("x", "y", "z", Digits + "0", "w"))).ToString()); // validação
        texts.Add((await lab.ServiceWith(new FailingProtector(new CpfProtectionException(CpfProtectionErrorCode.KeyInvalid), lab.Protector)).CreateAsync(Data.Command())).ToString());
        texts.Add((await lab.ServiceWith(new FailingProtector(new InvalidOperationException(Digits), lab.Protector)).UpdateProfileAsync(new UpdateProfileCommand(ok.Value.PersonId, 1, Cpf: "11144477735"))).ToString());
        texts.Add((await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(ok.Value.PersonId, 99, Cpf: "11144477735"))).ToString());

        foreach (var t in texts)
        {
            Assert.DoesNotContain(Digits, t);
            Assert.DoesNotContain("982247", t);
            Assert.DoesNotContain(Convert.ToHexString(cipher), t, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToHexString(hmac), t, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(hmac), t);
            Assert.DoesNotContain("k2026a", t);
        }
    }

    [Fact]
    public void A_visao_publica_nao_tem_nenhum_campo_de_cpf_e_o_servico_nao_expoe_recuperacao()
    {
        Assert.DoesNotContain(typeof(IdentityView).GetProperties(), p => p.Name.Contains("Cpf", StringComparison.OrdinalIgnoreCase) || p.Name.Contains("Cipher", StringComparison.OrdinalIgnoreCase)
                                                                         || p.Name.Contains("Hmac", StringComparison.OrdinalIgnoreCase) || p.Name.Contains("Key", StringComparison.OrdinalIgnoreCase));
        var assembly = typeof(IdentityService).Assembly;
        foreach (var type in assembly.GetExportedTypes())
        {
            var members = type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly).Where(m => !m.IsSpecialName).ToList();
            // RecoverExpiredAsync é recuperação de POSSE de operações (T09.5.7), nada a ver com CPF.
            Assert.DoesNotContain(members, m => m.ReturnType.IsAssignableTo(typeof(Cpf)) || m.ReturnType == typeof(ProtectedCpfValue) || (m.Name.Contains("Recover", StringComparison.OrdinalIgnoreCase) && m.Name != "RecoverExpiredAsync"));
            Assert.DoesNotContain(type.GetProperties(), p => p.PropertyType == typeof(Cpf) || p.PropertyType == typeof(ICpfRecoverer));
        }

        // o construtor do serviço recebe ICpfProtector (sem recuperação), nunca ICpfRecoverer
        var ctor = typeof(IdentityService).GetConstructors().Single();
        Assert.DoesNotContain(ctor.GetParameters(), p => p.ParameterType == typeof(ICpfRecoverer) || p.ParameterType == typeof(CpfProtector) || p.ParameterType == typeof(CpfKeyring));
        Assert.Contains(ctor.GetParameters(), p => p.ParameterType == typeof(ICpfProtector));
    }

    [Fact]
    public void Camadas_separadas_sem_ASPNET_LDAP_ou_HTTP()
    {
        var refs = typeof(IdentityService).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(refs, n => n.Contains("AspNetCore", StringComparison.Ordinal) || n.Contains("Lldap", StringComparison.Ordinal) || n.Contains("AccessGateway.Users", StringComparison.Ordinal)
                                         || n.Contains("System.Net.Http", StringComparison.Ordinal) || n.Contains("DirectoryServices", StringComparison.Ordinal));
        // domínio e proteção continuam sem conhecer a aplicação nem o banco
        Assert.DoesNotContain(typeof(HumanIdentity).Assembly.GetReferencedAssemblies(), a => a.Name!.Contains("Application", StringComparison.Ordinal) || a.Name.Contains("Persistence", StringComparison.Ordinal));
        Assert.DoesNotContain(typeof(CpfProtector).Assembly.GetReferencedAssemblies(), a => a.Name!.Contains("Application", StringComparison.Ordinal) || a.Name.Contains("Persistence", StringComparison.Ordinal));
        Assert.DoesNotContain(typeof(IdentityStore).Assembly.GetReferencedAssemblies(), a => a.Name!.Contains("Application", StringComparison.Ordinal) || a.Name.Contains("Protection", StringComparison.Ordinal));
    }
}

public class UniquenessCheckerTests
{
    [PgFact]
    public async Task Checker_usa_o_HMAC_da_protecao_inclui_reservas_e_desativados_e_exclui_a_propria_pessoa()
    {
        await using var lab = await Lab.CreateAsync();
        var checker = new PostgresIdentityUniquenessChecker(lab.Store, lab.Protector);
        var v = (await lab.Service.CreateAsync(Data.Command(username: "existente", email: "existente@example.test", cpf: "529.982.247-25"))).Value;
        await lab.Service.DisableAsync(v.PersonId, v.Version);

        UniqueIdentityKeys Keys(string user, string mail, string cpf) => new(Username.Create(user).Value, EmailAddress.Create(mail).Value, Cpf.Create(cpf).Value);

        Assert.Empty(await checker.FindConflictsAsync(Keys("livre", "livre@example.test", "111.444.777-35"), null));
        Assert.Equal([IdentityField.Username, IdentityField.Email, IdentityField.Cpf], await checker.FindConflictsAsync(Keys("existente", "existente@example.test", "52998224725"), null));
        Assert.Empty(await checker.FindConflictsAsync(Keys("existente", "existente@example.test", "52998224725"), v.PersonId)); // numa edição, a própria pessoa
        Assert.Equal([IdentityField.Email], await checker.FindConflictsAsync(Keys("livre", "EXISTENTE@example.test", "111.444.777-35"), Guid.NewGuid()));

        // com OUTRA chave HMAC o mesmo CPF não colide: prova que a comparação é só pelo HMAC da camada de proteção
        var otherHmac = new CpfProtector(CpfKeyring.Create(new Dictionary<string, byte[]> { ["k2026a"] = Enumerable.Range(0, 32).Select(i => (byte)(i + 9)).ToArray() }, "k2026a",
            Enumerable.Range(0, 32).Select(i => (byte)(i * 3 + 77)).ToArray()));
        Assert.Empty(await new PostgresIdentityUniquenessChecker(lab.Store, otherHmac).FindConflictsAsync(Keys("livre", "livre@example.test", "52998224725"), null));
    }

    [PgFact]
    public async Task Reserva_permanente_conta_mesmo_sem_a_linha_da_identidade()
    {
        await using var lab = await Lab.CreateAsync();
        var checker = new PostgresIdentityUniquenessChecker(lab.Store, lab.Protector);
        var v = (await lab.Service.CreateAsync(Data.Command(username: "historico"))).Value;
        await using (var conn = await lab.DataSource.OpenConnectionAsync())
        {
            await using var cmd = new NpgsqlCommand("SET session_replication_role = replica; DELETE FROM identity.identities WHERE username = 'historico'", conn); // manutenção privilegiada simulada
            await cmd.ExecuteNonQueryAsync();
        }

        var keys = new UniqueIdentityKeys(Username.Create("historico").Value, EmailAddress.Create("novo@example.test").Value, Cpf.Create("11144477735").Value);
        Assert.Equal([IdentityField.Username], await checker.FindConflictsAsync(keys, null));
        Assert.Equal(ApplicationError.Conflict, (await lab.Service.CreateAsync(Data.Command(username: "historico"))).Error);
        Assert.Equal(v.PersonId, await lab.ScalarAsync<Guid>("SELECT person_id FROM identity.username_reservations WHERE username='historico'"));
    }
}
