using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Protection;

namespace AccessGateway.Identity.Application.Tests;

public class QueryTests
{
    [PgFact]
    public async Task Consulta_por_id_e_por_username_normalizado()
    {
        await using var lab = await Lab.CreateAsync();
        var created = (await lab.Service.CreateAsync(Data.Command(username: "consulta"))).Value;

        Assert.Equal(created, (await lab.Service.GetAsync(created.PersonId)).Value);
        Assert.Equal(created, (await lab.Service.GetByUsernameAsync("  CONSULTA ")).Value);
        Assert.Equal(ApplicationError.NotFound, (await lab.Service.GetAsync(Guid.NewGuid())).Error);
        Assert.Equal(ApplicationError.NotFound, (await lab.Service.GetByUsernameAsync("naoexiste")).Error);
        var bad = await lab.Service.GetByUsernameAsync("1inválido");
        Assert.Equal(ApplicationError.Validation, bad.Error);
        Assert.Equal(IdentityErrorCode.InvalidFormat, bad.ValidationErrors[0].Code);
    }
}

public class EditTests
{
    [PgFact]
    public async Task Edita_nome_email_e_telefone_com_versao_e_sem_mexer_no_resto()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command(phone: null))).Value;
        var cpfBefore = await lab.ScalarAsync<byte[]>("SELECT cpf_ciphertext FROM identity.identities");

        var v2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "  Nome   Novo ", Email: "Novo@Example.TEST"))).Value;
        Assert.Equal(("Nome Novo", "novo@example.test", 2L), (v2.FullName, v2.Email, v2.Version));
        Assert.Equal(v1.Username, v2.Username);
        Assert.Equal(v1.CreatedAt, v2.CreatedAt);

        var v3 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v2.Version, Phone: PhoneInput.Set("(51) 99999-0001")))).Value; // adiciona
        Assert.Equal("+5551999990001", v3.Phone);
        var v4 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v3.Version, Phone: PhoneInput.Set("+351 912 345 678")))).Value; // substitui
        Assert.Equal("+351912345678", v4.Phone);
        var v5 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v4.Version, Phone: PhoneInput.Clear))).Value; // remove
        Assert.Null(v5.Phone);
        Assert.Equal(1, await lab.ScalarAsync<long>("SELECT count(*) FROM identity.identities WHERE phone IS NULL"));
        Assert.Equal(cpfBefore, await lab.ScalarAsync<byte[]>("SELECT cpf_ciphertext FROM identity.identities")); // o CPF não foi tocado
        Assert.Equal(5, v5.Version);
    }

    [PgFact]
    public async Task Alteracao_de_cpf_gera_nova_cifra_e_novo_hmac_vinculados_ao_mesmo_PersonId()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command(cpf: "529.982.247-25"))).Value;
        var oldCipher = await lab.ScalarAsync<byte[]>("SELECT cpf_ciphertext FROM identity.identities");
        var oldHmac = await lab.ScalarAsync<byte[]>("SELECT cpf_hmac FROM identity.identities");

        var v2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, Cpf: "111.444.777-35"))).Value;

        Assert.Equal(2, v2.Version);
        Assert.NotEqual(oldCipher, await lab.ScalarAsync<byte[]>("SELECT cpf_ciphertext FROM identity.identities"));
        Assert.NotEqual(oldHmac, await lab.ScalarAsync<byte[]>("SELECT cpf_hmac FROM identity.identities"));
        var stored = (await lab.Store.GetAsync(v1.PersonId))!;
        Assert.Equal("11144477735", lab.Protector.Recover(stored.Cpf.Ciphertext, stored.Cpf.KeyId, v1.PersonId).Digits);
        Assert.Equal(lab.Protector.ComputeUniquenessId(Cpf.Create("11144477735").Value), stored.Cpf.Hmac.ToArray());
        // o CPF antigo ficou livre para outra pessoa; o novo, ocupado
        Assert.True((await lab.Service.CreateAsync(Data.Command(cpf: "529.982.247-25"))).Succeeded);
        Assert.Equal([IdentityField.Cpf], (await lab.Service.CreateAsync(Data.Command(cpf: "11144477735"))).ConflictFields);
    }

    [PgFact]
    public async Task Conflitos_na_edicao_de_email_e_cpf_nao_alteram_nada()
    {
        await using var lab = await Lab.CreateAsync();
        await lab.Service.CreateAsync(Data.Command(email: "ocupado@example.test", cpf: "111.444.777-35"));
        var v1 = (await lab.Service.CreateAsync(Data.Command())).Value;

        var byMail = await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Outro Nome", Email: "OCUPADO@example.test"));
        var byCpf = await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, Cpf: "11144477735"));

        Assert.Equal([IdentityField.Email], byMail.ConflictFields);
        Assert.Equal([IdentityField.Cpf], byCpf.ConflictFields);
        Assert.Equal(v1, (await lab.Service.GetAsync(v1.PersonId)).Value); // nome também não mudou, versão idem
    }

    [PgFact]
    public async Task Validacao_na_edicao_e_ausencia_de_mudancas_e_identidade_inexistente()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;

        var invalid = await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, FullName: "A1", Email: "x", Phone: PhoneInput.Set("123"), Cpf: "1"));
        Assert.Equal(ApplicationError.Validation, invalid.Error);
        Assert.Equal([IdentityField.FullName, IdentityField.Email, IdentityField.Cpf, IdentityField.Phone], invalid.ValidationErrors.Select(e => e.Field));
        Assert.Equal(ApplicationError.NoChanges, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version))).Error);
        Assert.Equal(ApplicationError.NoChanges, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, Phone: PhoneInput.Keep))).Error);
        Assert.Equal(ApplicationError.NotFound, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(Guid.NewGuid(), 1, FullName: "Fantasma Silva"))).Error);
        Assert.Equal(ApplicationError.NotFound, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(Guid.NewGuid(), 1, Cpf: "52998224725"))).Error);
        Assert.Equal(v, (await lab.Service.GetAsync(v.PersonId)).Value);
    }

    [Fact]
    public void O_username_nao_pode_ser_alterado_pela_aplicacao()
    {
        Assert.DoesNotContain(typeof(UpdateProfileCommand).GetProperties(), p => p.Name.Contains("Username", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(typeof(IIdentityService).GetMethods(), m => m.Name.Contains("Rename", StringComparison.OrdinalIgnoreCase) || m.Name.Contains("Username", StringComparison.OrdinalIgnoreCase) && m.Name != "GetByUsernameAsync");
    }

    [PgFact]
    public async Task Username_continua_imutavel_no_banco_mesmo_contra_SQL_direto()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command(username: "fixo"))).Value;
        await Assert.ThrowsAsync<Npgsql.PostgresException>(() => lab.ExecAsync($"UPDATE identity.identities SET username = 'outro' WHERE id = '{v.PersonId}'"));
        Assert.Equal("fixo", (await lab.Service.GetAsync(v.PersonId)).Value.Username);
    }
}

public class StatusTests
{
    [PgFact]
    public async Task Ativa_desativa_e_reativa_com_versao()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command())).Value;
        Assert.Equal(IdentityStatus.Pending, v1.Status);

        var active = (await lab.Service.ActivateAsync(v1.PersonId, v1.Version)).Value;
        var disabled = (await lab.Service.DisableAsync(v1.PersonId, active.Version)).Value;
        var again = (await lab.Service.ActivateAsync(v1.PersonId, disabled.Version)).Value;

        Assert.Equal([IdentityStatus.Active, IdentityStatus.Disabled, IdentityStatus.Active], [active.Status, disabled.Status, again.Status]);
        Assert.Equal(4, again.Version);
        Assert.Equal(ApplicationError.NotFound, (await lab.Service.DisableAsync(Guid.NewGuid(), 1)).Error);
    }

    [PgFact]
    public async Task Desativada_continua_ocupando_username_email_e_cpf_e_nada_e_apagado()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command(username: "saiu", email: "saiu@example.test", cpf: "529.982.247-25"))).Value;
        var disabled = (await lab.Service.DisableAsync(v1.PersonId, v1.Version)).Value;
        Assert.Equal(IdentityStatus.Disabled, disabled.Status);

        var r = await lab.Service.CreateAsync(new CreateIdentityCommand("Outra Pessoa Silva", "saiu", "saiu@example.test", "52998224725", null));

        Assert.Equal([IdentityField.Username, IdentityField.Email, IdentityField.Cpf], r.ConflictFields);
        Assert.Equal((1L, 1L), await lab.CountsAsync());
        Assert.Equal(IdentityStatus.Disabled, (await lab.Service.GetByUsernameAsync("saiu")).Value.Status);
    }
}

public class ConcurrencyTests
{
    [PgFact]
    public async Task Conflito_de_versao_nao_sobrescreve_a_alteracao_do_outro()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command())).Value;

        var a = await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Do Usuario A"));
        var b = await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Do Usuario B"));
        var st = await lab.Service.DisableAsync(v1.PersonId, v1.Version);

        Assert.True(a.Succeeded);
        Assert.Equal(ApplicationError.VersionConflict, b.Error);
        Assert.Equal(ApplicationError.VersionConflict, st.Error);
        Assert.Equal("Nome Do Usuario A", (await lab.Service.GetAsync(v1.PersonId)).Value.FullName);
        Assert.Equal(IdentityStatus.Pending, (await lab.Service.GetAsync(v1.PersonId)).Value.Status);
    }

    [PgFact]
    public async Task Conflito_de_versao_numa_troca_de_cpf_nao_grava_o_cpf_novo()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command(cpf: "529.982.247-25"))).Value;
        await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Outro Nome Silva"));
        var hmac = await lab.ScalarAsync<byte[]>("SELECT cpf_hmac FROM identity.identities");

        var stale = await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, Cpf: "11144477735"));

        Assert.Equal(ApplicationError.VersionConflict, stale.Error);
        Assert.Equal(hmac, await lab.ScalarAsync<byte[]>("SELECT cpf_hmac FROM identity.identities"));
    }

    [PgFact]
    public async Task Edicoes_simultaneas_com_a_mesma_versao_tem_um_unico_vencedor()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command())).Value;
        var gate = new TaskCompletionSource();
        var tasks = Enumerable.Range(0, 16).Select(async i =>
        {
            await gate.Task;
            return await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: $"Nome {(char)('A' + i)}"));
        }).ToArray();
        gate.SetResult();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.All(results.Where(r => !r.Succeeded), r => Assert.Equal(ApplicationError.VersionConflict, r.Error));
        Assert.Equal(2, (await lab.Service.GetAsync(v1.PersonId)).Value.Version);
    }

    [PgFact]
    public async Task Troca_de_chave_de_cifra_nao_quebra_a_unicidade_do_cpf()
    {
        await using var lab = await Lab.CreateAsync();
        var created = (await lab.Service.CreateAsync(Data.Command(cpf: "529.982.247-25"))).Value;
        // rotação: k2027a ativa, k2026a só para decifrar; as chaves de cada id e a chave HMAC são as mesmas do laboratório
        var rotated = new CpfProtector(Lab.Keyring("k2027a", "k2026a", "k2027a"));
        var service = lab.ServiceWith(rotated);

        var other = await service.CreateAsync(Data.Command(cpf: "52998224725")); // mesmo CPF: o HMAC não mudou com a rotação
        Assert.Equal([IdentityField.Cpf], other.ConflictFields);
        var fresh = (await service.CreateAsync(Data.Command(cpf: "111.444.777-35"))).Value;
        Assert.Equal("k2027a", await lab.ScalarAsync<string>("SELECT cpf_key_id FROM identity.identities WHERE id = @id", ("id", fresh.PersonId)));
        Assert.Equal("k2026a", await lab.ScalarAsync<string>("SELECT cpf_key_id FROM identity.identities WHERE id = @id", ("id", created.PersonId)));
    }

    // ---------- T09.6.4: versão conferida antes de "sem alterações" ----------

    [PgFact]
    public async Task Versao_antiga_e_conflito_mesmo_em_edicao_sem_campos_ou_identica_ao_gravado()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command(cpf: Data.Cpf(4001)))).Value;
        var v2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Atual Silva"))).Value;
        var ops = await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations");

        // sem nenhum campo: versão antiga ⇒ conflito; versão atual ⇒ NoChanges; inexistente ⇒ NotFound
        Assert.Equal(ApplicationError.VersionConflict, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version))).Error);
        Assert.Equal(ApplicationError.NoChanges, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v2.Version))).Error);
        Assert.Equal(ApplicationError.NotFound, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(Guid.NewGuid(), 1))).Error);

        // idêntica ao gravado (nome, e-mail, telefone e o MESMO CPF): versão antiga ⇒ conflito
        var same = new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: v2.FullName, Email: v2.Email, Phone: v2.Phone is null ? null : PhoneInput.Set(v2.Phone), Cpf: Data.Cpf(4001));
        Assert.Equal(ApplicationError.VersionConflict, (await lab.Service.UpdateProfileAsync(same)).Error);

        // idêntica com a versão atual: sucesso SEM nova versão, sem recifrar o CPF e sem operação
        var cipherBefore = await lab.ScalarAsync<string>("SELECT encode(cpf_ciphertext, 'hex') FROM identity.identities");
        var ok = await lab.Service.UpdateProfileAsync(same with { ExpectedVersion = v2.Version });
        Assert.True(ok.Succeeded);
        Assert.Equal(v2.Version, ok.Value.Version);
        Assert.Equal(cipherBefore, await lab.ScalarAsync<string>("SELECT encode(cpf_ciphertext, 'hex') FROM identity.identities"));
        Assert.Equal(ops, await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"));
    }

    // ---------- T09.6.5: status com versão conferida antes de "estado já alcançado" ----------

    [PgFact]
    public async Task Ativacao_e_desativacao_repetidas_exigem_a_versao_atual_e_nao_geram_versao_nem_operacao()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command())).Value;
        var active = (await lab.Service.ActivateAsync(v1.PersonId, v1.Version)).Value; // v2
        var ops = await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations");

        // estado já alcançado + versão atual: sucesso sem mudança (sem nova versão, sem operação)
        var again = await lab.Service.ActivateAsync(v1.PersonId, active.Version);
        Assert.True(again.Succeeded);
        Assert.Equal(active.Version, again.Value.Version);
        Assert.Equal(ops, await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"));

        // estado já alcançado + versão ANTIGA: conflito (antes era aceito como "sem mudança")
        Assert.Equal(ApplicationError.VersionConflict, (await lab.Service.ActivateAsync(v1.PersonId, v1.Version)).Error);
        Assert.Equal(ApplicationError.VersionConflict, (await lab.Service.ActivateAsync(v1.PersonId, 1)).Error);

        var disabled = (await lab.Service.DisableAsync(v1.PersonId, active.Version)).Value; // v3
        Assert.Equal(ApplicationError.VersionConflict, (await lab.Service.DisableAsync(v1.PersonId, active.Version)).Error);
        Assert.True((await lab.Service.DisableAsync(v1.PersonId, disabled.Version)).Succeeded);
        Assert.Equal(disabled.Version, (await lab.Service.GetAsync(v1.PersonId)).Value.Version);
        Assert.Equal(ops + 1, await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations")); // só a desativação efetiva

        // inexistente continua NotFound
        Assert.Equal(ApplicationError.NotFound, (await lab.Service.ActivateAsync(Guid.NewGuid(), 1)).Error);
    }

    // ---------- T09.6.11: idempotência no serviço ----------

    [PgFact]
    public async Task Cadastro_idempotente_reenvio_apos_commit_vira_IdempotentReplay_e_conteudo_diferente_vira_conflito_de_chave()
    {
        await using var lab = await Lab.CreateAsync();
        var idem = new AdminIdempotency(Enumerable.Repeat((byte)1, 32).ToArray(), Enumerable.Repeat((byte)2, 32).ToArray(), Enumerable.Repeat((byte)3, 32).ToArray());
        var other = new AdminIdempotency(idem.KeyId, Enumerable.Repeat((byte)9, 32).ToArray(), idem.ActorId);
        var command = Data.Command(username: "idem.servico", cpf: Data.Cpf(5001));
        var created = await lab.Service.CreateAsync(command, default, null, idem);
        Assert.True(created.Succeeded);
        var ops = await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations");

        // reenvio: o username/e-mail/CPF "em uso" é a própria identidade criada, não um conflito
        var again = await lab.Service.CreateAsync(command, default, null, idem);
        Assert.Equal(ApplicationError.IdempotentReplay, again.Error);
        Assert.Equal(ApplicationError.IdempotencyKeyConflict, (await lab.Service.CreateAsync(command, default, null, other)).Error);
        Assert.Equal(ApplicationError.IdempotencyKeyConflict, (await lab.Service.CreateAsync(Data.Command(username: "idem.outro", cpf: Data.Cpf(5002)), default, null, other)).Error);
        // sem idempotência o conflito de unicidade continua sendo conflito
        Assert.Equal(ApplicationError.Conflict, (await lab.Service.CreateAsync(command)).Error);
        // outra chave com o mesmo conteúdo: conflito de unicidade comum
        var otherKey = new AdminIdempotency(Enumerable.Repeat((byte)7, 32).ToArray(), idem.Fingerprint, idem.ActorId);
        Assert.Equal(ApplicationError.Conflict, (await lab.Service.CreateAsync(command, default, null, otherKey)).Error);

        Assert.Equal((1L, 1L, ops), (await lab.ScalarAsync<long>("SELECT count(*) FROM identity.identities"), await lab.ScalarAsync<long>("SELECT count(*) FROM identity.admin_idempotency_keys"),
            await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations")));
        // validação rejeitada não consome a chave
        var fresh = new AdminIdempotency(Enumerable.Repeat((byte)4, 32).ToArray(), Enumerable.Repeat((byte)4, 32).ToArray(), idem.ActorId);
        Assert.Equal(ApplicationError.Validation, (await lab.Service.CreateAsync(Data.Command(email: "invalido"), default, null, fresh)).Error);
        Assert.True((await lab.Service.CreateAsync(Data.Command(), default, null, fresh)).Succeeded);
    }
}
