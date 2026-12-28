using AccessGateway.Identity.Persistence;
using Npgsql;

namespace AccessGateway.Identity.Application.Tests;

/// <summary>T09.5.6 — cada mudança de identidade registra a intenção de provisionamento NA MESMA transação. Nada aqui fala com o LLDAP.</summary>
public class OutboxTests
{
    private static readonly TimeSpan Lease = TimeSpan.FromMinutes(5);

    private static async Task<List<(string Kind, string State, long IdentityVersion)>> OpsAsync(Lab lab, Guid person)
    {
        var ops = await new ProvisioningStore(lab.DataSource).ListForPersonAsync(person);
        return [.. ops.Select(o => (o.Kind.ToString(), o.State.ToString(), o.IdentityVersion))];
    }

    private static Task<long> OpCount(Lab lab) => lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations");

    [PgFact]
    public async Task Criacao_registra_exatamente_uma_CreateUser_e_a_identidade_continua_Pendente()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;

        Assert.Equal(IdentityStatus.Pending, v.Status);
        Assert.Equal([("CreateUser", "Pending", 1L)], await OpsAsync(lab, v.PersonId));
        Assert.Equal(1, await OpCount(lab));
        Assert.Equal(ProvisioningIds.Intent(ProvisioningKind.CreateUser, v.PersonId, 1).OperationId,
            await lab.ScalarAsync<Guid>("SELECT operation_id FROM identity.provisioning_operations"));
    }

    [PgFact]
    public async Task Edicao_ativacao_e_desativacao_registram_UpdateUser_e_SetAccessState_com_a_versao_resultante()
    {
        await using var lab = await Lab.CreateAsync();
        var v1 = (await lab.Service.CreateAsync(Data.Command())).Value;
        var v2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Novo"))).Value;
        var v3 = (await lab.Service.ActivateAsync(v1.PersonId, v2.Version)).Value;
        var v4 = (await lab.Service.DisableAsync(v1.PersonId, v3.Version)).Value;

        Assert.Equal([1L, 2L, 3L, 4L], [v1.Version, v2.Version, v3.Version, v4.Version]);
        Assert.Equal(
            [("CreateUser", "Pending", 1L), ("UpdateUser", "Pending", 2L), ("SetAccessState", "Pending", 3L), ("SetAccessState", "Pending", 4L)],
            await OpsAsync(lab, v1.PersonId));
        Assert.Equal(IdentityStatus.Disabled, v4.Status);
    }

    [PgFact]
    public async Task Consultas_e_pedidos_recusados_nao_registram_operacao()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;

        await lab.Service.GetAsync(v.PersonId);
        await lab.Service.GetByUsernameAsync(v.Username);
        Assert.Equal(ApplicationError.NoChanges, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version))).Error);
        Assert.Equal(ApplicationError.Validation, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, Email: "invalido"))).Error);
        Assert.Equal(ApplicationError.VersionConflict, (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, 99, FullName: "Outro Nome"))).Error);
        Assert.Equal(ApplicationError.NotFound, (await lab.Service.ActivateAsync(Guid.NewGuid(), 1)).Error);
        Assert.Equal(1, await OpCount(lab));
    }

    [PgFact]
    public async Task Falha_ao_registrar_a_operacao_desfaz_criacao_reserva_e_edicoes()
    {
        await using var lab = await Lab.CreateAsync();
        var ok = (await lab.Service.CreateAsync(Data.Command(username: "estavel"))).Value;
        // a tabela de operações passa a recusar INSERT: a mudança de identidade da mesma transação precisa desaparecer junto
        await lab.ExecAsync("CREATE FUNCTION identity.zz_recusa() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'recusado'; END $$");
        await lab.ExecAsync("CREATE TRIGGER zz_recusa BEFORE INSERT ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION identity.zz_recusa()");

        var created = await lab.Service.CreateAsync(Data.Command(username: "nao.entra"));
        Assert.Equal((ApplicationError.StorageFailure, StorageOutcome.NotApplied), (created.Error, created.Outcome));
        Assert.Equal((1L, 1L), await lab.CountsAsync()); // sem identidade e sem reserva órfã

        var edited = await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(ok.PersonId, ok.Version, FullName: "Nome Que Nao Fica"));
        Assert.Equal((ApplicationError.StorageFailure, StorageOutcome.NotApplied), (edited.Error, edited.Outcome));
        Assert.Equal(StorageOutcome.NotApplied, (await lab.Service.ActivateAsync(ok.PersonId, ok.Version)).Outcome);
        var current = (await lab.Service.GetAsync(ok.PersonId)).Value;
        Assert.Equal((ok.FullName, ok.Version, IdentityStatus.Pending), (current.FullName, current.Version, current.Status));
        Assert.Equal(1, await OpCount(lab));

        // o username não ficou preso: removido o defeito, o mesmo cadastro funciona
        await lab.ExecAsync("DROP TRIGGER zz_recusa ON identity.provisioning_operations");
        Assert.True((await lab.Service.CreateAsync(Data.Command(username: "nao.entra"))).Succeeded);
        Assert.Equal(2, await OpCount(lab));
    }

    [PgFact]
    public async Task Falha_ao_persistir_a_identidade_nao_deixa_operacao_orfa()
    {
        await using var lab = await Lab.CreateAsync();
        var first = (await lab.Service.CreateAsync(Data.Command(username: "primeiro", email: "primeiro@example.test"))).Value;
        Assert.Equal(ApplicationError.Conflict, (await lab.Service.CreateAsync(Data.Command(username: "primeiro"))).Error);
        Assert.Equal(ApplicationError.Conflict, (await lab.Service.CreateAsync(Data.Command(email: "primeiro@example.test"))).Error);
        Assert.Equal(1, await OpCount(lab));

        await lab.ExecAsync("ALTER TABLE identity.identities ADD CONSTRAINT zz_falha CHECK (false) NOT VALID");
        Assert.Equal(StorageOutcome.NotApplied, (await lab.Service.CreateAsync(Data.Command(username: "naoentra"))).Outcome);
        Assert.Equal(ApplicationError.StorageFailure, (await lab.Service.ActivateAsync(first.PersonId, first.Version)).Error);
        Assert.Equal(1, await OpCount(lab)); // nenhuma operação sem a mudança correspondente
        Assert.Equal((1L, 1L), await lab.CountsAsync());
    }

    [PgFact]
    public async Task Criacoes_concorrentes_em_conflito_deixam_uma_identidade_e_uma_operacao()
    {
        await using var lab = await Lab.CreateAsync();
        var gate = new TaskCompletionSource();
        var tasks = Enumerable.Range(0, 24).Select(async _ =>
        {
            var cmd = Data.Command(username: "corrida");
            await gate.Task;
            return await lab.Service.CreateAsync(cmd);
        }).ToArray();
        gate.SetResult();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.Equal((1L, 1L), await lab.CountsAsync());
        Assert.Equal(1, await OpCount(lab));
    }

    [PgFact]
    public async Task Edicoes_concorrentes_com_a_mesma_versao_geram_uma_unica_operacao()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;
        var gate = new TaskCompletionSource();
        var tasks = Enumerable.Range(0, 16).Select(async i =>
        {
            await gate.Task;
            return await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, FullName: "Nome Concorrente " + (char)('A' + i)));
        }).ToArray();
        gate.SetResult();
        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.All(results.Where(r => !r.Succeeded), r => Assert.Equal(ApplicationError.VersionConflict, r.Error));
        Assert.Equal([("CreateUser", "Pending", 1L), ("UpdateUser", "Pending", 2L)], await OpsAsync(lab, v.PersonId));
    }

    [PgFact]
    public async Task Ordem_por_identidade_na_fila_e_falha_de_uma_nao_bloqueia_outra()
    {
        await using var lab = await Lab.CreateAsync();
        var queue = new ProvisioningStore(lab.DataSource);
        var a = (await lab.Service.CreateAsync(Data.Command())).Value;
        var b = (await lab.Service.CreateAsync(Data.Command())).Value;
        var a2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(a.PersonId, a.Version, FullName: "Nome Segundo"))).Value;
        await lab.Service.ActivateAsync(a.PersonId, a2.Version);

        var la = (await queue.AcquireNextAsync(Lease))!;
        var lb = (await queue.AcquireNextAsync(Lease))!;
        Assert.Equal([a.PersonId, b.PersonId], [la.Operation.PersonId, lb.Operation.PersonId]);
        Assert.All(new[] { la, lb }, l => Assert.Equal(ProvisioningKind.CreateUser, l.Operation.Kind));
        Assert.Null(await queue.AcquireNextAsync(Lease)); // as posteriores de A esperam a CreateUser de A

        var failed = (await queue.FailAsync(la, "Rejected", TimeSpan.Zero)).Value; // falha de A
        Assert.True((await queue.CompleteAsync(lb)).Succeeded); // B segue
        Assert.Null(await queue.AcquireNextAsync(Lease)); // UpdateUser/SetAccessState de A não ultrapassam a CreateUser em falha

        await queue.RequeueAsync(failed.OperationId, failed.Version, TimeSpan.Zero);
        var kinds = new List<ProvisioningKind>();
        while (await queue.AcquireNextAsync(Lease) is { } l)
        {
            kinds.Add(l.Operation.Kind);
            await queue.CompleteAsync(l);
        }

        Assert.Equal([ProvisioningKind.CreateUser, ProvisioningKind.UpdateUser, ProvisioningKind.SetAccessState], kinds);
    }

    [PgFact]
    public async Task Repeticoes_nao_duplicam_e_o_identificador_da_intencao_e_estavel()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;
        var cmd = new UpdateProfileCommand(v.PersonId, v.Version, FullName: "Nome Repetido");
        Assert.True((await lab.Service.UpdateProfileAsync(cmd)).Succeeded);
        Assert.Equal(ApplicationError.VersionConflict, (await lab.Service.UpdateProfileAsync(cmd with { FullName = "Outro Nome Qualquer" })).Error); // tentativa repetida com a versão antiga
        Assert.Equal(ApplicationError.VersionConflict, (await lab.Service.UpdateProfileAsync(cmd)).Error); // T09.6.4: edição idêntica ao gravado, mas com versão antiga, é conflito (antes era aceita como "sem mudança")
        Assert.True((await lab.Service.UpdateProfileAsync(cmd with { ExpectedVersion = 2 })).Succeeded); // idêntica e com a versão atual: nada muda, nada é enfileirado
        Assert.Equal(2, await OpCount(lab));

        var id = ProvisioningIds.Intent(ProvisioningKind.UpdateUser, v.PersonId, 2).OperationId;
        Assert.Equal(id, ProvisioningIds.Intent(ProvisioningKind.UpdateUser, v.PersonId, 2).OperationId);
        Assert.NotEqual(id, ProvisioningIds.Intent(ProvisioningKind.SetAccessState, v.PersonId, 2).OperationId);
        Assert.NotEqual(id, ProvisioningIds.Intent(ProvisioningKind.UpdateUser, v.PersonId, 3).OperationId);
        Assert.NotEqual(id, ProvisioningIds.Intent(ProvisioningKind.UpdateUser, Guid.NewGuid(), 2).OperationId);

        // registrar a mesma intenção de novo é idempotente também na fila
        var again = await new ProvisioningStore(lab.DataSource).EnqueueAsync(id, v.PersonId, ProvisioningKind.UpdateUser);
        Assert.False(again.Value.Created);
        Assert.Equal(2, await OpCount(lab));
    }

    [PgFact]
    public async Task Operacoes_pendentes_sobrevivem_ao_reinicio_do_processo()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;
        await lab.Service.ActivateAsync(v.PersonId, v.Version);

        await using var reopened = NpgsqlDataSource.Create(lab.ConnectionString);
        var ops = await new ProvisioningStore(reopened).ListForPersonAsync(v.PersonId);
        Assert.Equal([ProvisioningKind.CreateUser, ProvisioningKind.SetAccessState], ops.Select(o => o.Kind));
        Assert.All(ops, o => Assert.Equal((ProvisioningState.Pending, 0), (o.State, o.Attempts)));
    }

    [PgFact]
    public async Task Erro_ao_registrar_nao_dispara_nova_tentativa_automatica()
    {
        await using var lab = await Lab.CreateAsync();
        await lab.ExecAsync("CREATE SEQUENCE identity.zz_probe"); // sequências não são transacionais: contam as tentativas mesmo com rollback
        await lab.ExecAsync("CREATE FUNCTION identity.zz_recusa() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM nextval('identity.zz_probe'); RAISE EXCEPTION 'recusado'; END $$");
        await lab.ExecAsync("CREATE TRIGGER zz_recusa BEFORE INSERT ON identity.provisioning_operations FOR EACH ROW EXECUTE FUNCTION identity.zz_recusa()");

        var r = await lab.Service.CreateAsync(Data.Command());

        Assert.Equal(ApplicationError.StorageFailure, r.Error);
        Assert.Equal(1, await lab.ScalarAsync<long>("SELECT last_value FROM identity.zz_probe")); // exatamente uma tentativa
    }

    [PgFact]
    public async Task Nada_sensivel_na_fila_e_contratos_de_consulta_inalterados()
    {
        await using var lab = await Lab.CreateAsync();
        var cmd = Data.Command(username: "sem.segredo", email: "Sem.Segredo@Example.TEST", cpf: "529.982.247-25");
        var v = (await lab.Service.CreateAsync(cmd)).Value;
        await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, FullName: "Fulana Ficticia", Cpf: "111.444.777-35"));

        var dump = await lab.ScalarAsync<string>("SELECT string_agg(row_to_json(p)::text, ' ') FROM identity.provisioning_operations p");
        foreach (var s in new[] { "52998224725", "11144477735", "529.982", "sem.segredo", "example.test", "Fulana", cmd.FullName!, "senha", "password" })
            Assert.DoesNotContain(s, dump, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(
            ["CreatedAt", "Email", "FullName", "PersonId", "Phone", "Status", "UpdatedAt", "Username", "Version"],
            typeof(IdentityView).GetProperties().Select(p => p.Name).Order());
        Assert.Equal(
            ["ActivateAsync", "CreateAsync", "DisableAsync", "GetAsync", "GetByUsernameAsync", "UpdateProfileAsync"],
            typeof(IIdentityService).GetMethods().Select(m => m.Name).Order());
        var loaded = (await lab.Service.GetAsync(v.PersonId)).Value;
        Assert.Equal(("Fulana Ficticia", 2L), (loaded.FullName, loaded.Version));
    }
}
