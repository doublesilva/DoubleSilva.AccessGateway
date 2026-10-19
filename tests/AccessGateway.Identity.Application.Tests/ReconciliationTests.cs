using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Persistence;

namespace AccessGateway.Identity.Application.Tests;

/// <summary>Leitor FALSO e somente leitura: responde por função e conta leituras. Não existe nele nenhuma operação de escrita.</summary>
internal sealed class FakeReader : IDirectoryReader
{
    public int Reads;

    public List<DirectoryLookup> Lookups { get; } = [];

    public Func<DirectoryLookup, CancellationToken, Task<DirectoryObservation>> Behavior { get; set; } =
        (_, _) => Task.FromResult(new DirectoryObservation(DirectoryAccountState.Absent));

    public async Task<DirectoryObservation> ReadAsync(DirectoryLookup lookup, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref Reads);
        lock (Lookups) Lookups.Add(lookup);
        return await Behavior(lookup, cancellationToken);
    }

    public void Always(DirectoryObservation obs) => Behavior = (_, _) => Task.FromResult(obs);
}

public class EvidenceTests
{
    private static ProvisioningOperation Op(ProvisioningKind kind, long identityVersion)
        => new(Guid.NewGuid(), Guid.NewGuid(), kind, ProvisioningState.ReconciliationRequired, 1, 1, default, default, default, null, "Timeout", 3, identityVersion);

    private static IdentityView Identity(long version, IdentityStatus status = IdentityStatus.Pending)
        => new(Guid.NewGuid(), "pessoa", "Pessoa Ficticia", "pessoa@example.test", null, status, default, default, version);

    private static (ReconciliationDecision, string) Assess(ProvisioningKind kind, long opVersion, long identityVersion, DirectoryObservation obs, IdentityStatus status = IdentityStatus.Pending)
        => ReconciliationEvidence.Assess(Op(kind, opVersion), Identity(identityVersion, status), obs);

    [Fact]
    public void CreateUser()
    {
        Assert.Equal(ReconciliationDecision.NotApplied, Assess(ProvisioningKind.CreateUser, 1, 1, new(DirectoryAccountState.Absent)).Item1);
        Assert.Equal(ReconciliationDecision.Applied, Assess(ProvisioningKind.CreateUser, 1, 1, new(DirectoryAccountState.LinkedToPerson, AccessState.Blocked)).Item1);
        Assert.Equal(ReconciliationDecision.Applied, Assess(ProvisioningKind.CreateUser, 1, 5, new(DirectoryAccountState.LinkedToPerson, AccessState.Blocked)).Item1); // vale também com versões posteriores
        Assert.Equal("UnexpectedAccess", Assess(ProvisioningKind.CreateUser, 1, 1, new(DirectoryAccountState.LinkedToPerson, AccessState.Allowed)).Item2);
        Assert.Equal("AccessUnreadable", Assess(ProvisioningKind.CreateUser, 1, 1, new(DirectoryAccountState.LinkedToPerson)).Item2);
        foreach (var state in new[] { DirectoryAccountState.ConflictingAccount, DirectoryAccountState.Ambiguous, DirectoryAccountState.Unavailable })
            Assert.Equal(ReconciliationDecision.Inconclusive, Assess(ProvisioningKind.CreateUser, 1, 1, new(state, AccessState.Blocked)).Item1);
        Assert.Equal("UsernameWithoutLink", Assess(ProvisioningKind.CreateUser, 1, 1, new(DirectoryAccountState.ConflictingAccount, AccessState.Blocked)).Item2);
    }

    [Fact]
    public void UpdateUser()
    {
        var linked = DirectoryAccountState.LinkedToPerson;
        // operação mais recente
        Assert.Equal(ReconciliationDecision.Applied, Assess(ProvisioningKind.UpdateUser, 3, 3, new(linked, ProfileMatches: true)).Item1);
        Assert.Equal(ReconciliationDecision.NotApplied, Assess(ProvisioningKind.UpdateUser, 3, 3, new(linked, ProfileMatches: false)).Item1);
        Assert.Equal(ReconciliationDecision.Inconclusive, Assess(ProvisioningKind.UpdateUser, 3, 3, new(linked)).Item1);
        // marca histórica
        Assert.Equal(ReconciliationDecision.Applied, Assess(ProvisioningKind.UpdateUser, 3, 3, new(linked, AppliedIdentityVersion: 3)).Item1);
        Assert.Equal(ReconciliationDecision.NotApplied, Assess(ProvisioningKind.UpdateUser, 3, 3, new(linked, AppliedIdentityVersion: 2)).Item1);
        // atualização ANTIGA: sem marca, nem um perfil que "confere" com os dados atuais serve de prova
        Assert.Equal("NoHistoricalEvidence", Assess(ProvisioningKind.UpdateUser, 2, 4, new(linked, ProfileMatches: true)).Item2);
        Assert.Equal("NoHistoricalEvidence", Assess(ProvisioningKind.UpdateUser, 2, 4, new(linked, ProfileMatches: false)).Item2);
        Assert.Equal(ReconciliationDecision.Applied, Assess(ProvisioningKind.UpdateUser, 2, 4, new(linked, AppliedIdentityVersion: 4)).Item1);
        Assert.Equal(ReconciliationDecision.NotApplied, Assess(ProvisioningKind.UpdateUser, 2, 4, new(linked, AppliedIdentityVersion: 1)).Item1);
        // conta ausente: anomalia, nunca "não aplicada"
        Assert.Equal("AccountMissing", Assess(ProvisioningKind.UpdateUser, 3, 3, new(DirectoryAccountState.Absent)).Item2);
    }

    [Fact]
    public void SetAccessState()
    {
        var linked = DirectoryAccountState.LinkedToPerson;
        // desejado Allowed (identidade Active)
        Assert.Equal(ReconciliationDecision.Applied, Assess(ProvisioningKind.SetAccessState, 2, 2, new(linked, AccessState.Allowed), IdentityStatus.Active).Item1);
        Assert.Equal(ReconciliationDecision.NotApplied, Assess(ProvisioningKind.SetAccessState, 2, 2, new(linked, AccessState.Blocked), IdentityStatus.Active).Item1);
        // desejado Blocked: coincidir com o estado inicial NÃO prova o efeito
        Assert.Equal("BlockedMatchesInitialState", Assess(ProvisioningKind.SetAccessState, 2, 2, new(linked, AccessState.Blocked), IdentityStatus.Disabled).Item2);
        Assert.Equal(ReconciliationDecision.NotApplied, Assess(ProvisioningKind.SetAccessState, 2, 2, new(linked, AccessState.Allowed), IdentityStatus.Disabled).Item1);
        Assert.Equal("AccessUnreadable", Assess(ProvisioningKind.SetAccessState, 2, 2, new(linked), IdentityStatus.Active).Item2);
        // versão posterior: o estado atual não prova o passado
        Assert.Equal("NoHistoricalEvidence", Assess(ProvisioningKind.SetAccessState, 2, 3, new(linked, AccessState.Allowed), IdentityStatus.Active).Item2);
        // marca histórica vale sempre
        Assert.Equal(ReconciliationDecision.Applied, Assess(ProvisioningKind.SetAccessState, 2, 3, new(linked, AccessState.Blocked, AppliedIdentityVersion: 3), IdentityStatus.Disabled).Item1);
        Assert.Equal(ReconciliationDecision.NotApplied, Assess(ProvisioningKind.SetAccessState, 2, 2, new(linked, AccessState.Blocked, AppliedIdentityVersion: 1), IdentityStatus.Disabled).Item1);
        Assert.Equal("AccountMissing", Assess(ProvisioningKind.SetAccessState, 2, 2, new(DirectoryAccountState.Absent), IdentityStatus.Active).Item2);
    }

    [Fact]
    public void Contrato_do_leitor_e_somente_leitura()
    {
        var methods = typeof(IDirectoryReader).GetMethods();
        var only = Assert.Single(methods);
        Assert.Equal("ReadAsync", only.Name);
        Assert.Equal(typeof(Task<DirectoryObservation>), only.ReturnType);
        Assert.DoesNotContain(typeof(DirectoryObservation).GetProperties(), p => new[] { "cpf", "password", "senha", "email", "name", "phone" }.Any(f => p.Name.Contains(f, StringComparison.OrdinalIgnoreCase)));
        Assert.DoesNotContain("example.test", new DirectoryLookup(Guid.Empty, ProvisioningKind.CreateUser, Identity(1)).ToString());
    }
}

public class ReconciliationTests
{
    private static readonly RetryPolicy Policy = new() { MaxAttempts = 3, InitialDelay = TimeSpan.FromSeconds(1), MaxDelay = TimeSpan.FromSeconds(3) };

    private sealed class Rig
    {
        public required Lab Lab { get; init; }
        public required ProvisioningStore Queue { get; init; }
        public required FakeExecutor Executor { get; init; }
        public required ProvisioningProcessor Processor { get; init; }
        public required FakeReader Reader { get; init; }
        public required ReconciliationProcessor Reconciler { get; init; }
        public required RecordingLog Log { get; init; }
    }

    private static Rig Build(Lab lab, ReconciliationOptions? options = null)
    {
        var queue = new ProvisioningStore(lab.DataSource);
        var executor = new FakeExecutor();
        var log = new RecordingLog();
        var reader = new FakeReader();
        return new Rig
        {
            Lab = lab, Queue = queue, Executor = executor, Reader = reader, Log = log,
            Processor = new ProvisioningProcessor(queue, lab.Service, executor, new ProvisioningProcessorOptions { Retry = Policy }, new ManualTime(), new FixedJitter(0.5), log),
            Reconciler = new ReconciliationProcessor(queue, lab.Service, reader, options, log),
        };
    }

    private static Guid OpId(ProvisioningKind kind, Guid person, long version) => ProvisioningIds.Intent(kind, person, version).OperationId;

    /// <summary>Executa a operação com resultado desconhecido: ela fica em ReconciliationRequired.</summary>
    private static async Task<ProvisioningOperation> MakeUnknown(Rig r, Guid opId)
    {
        r.Executor.Script(opId, ProvisioningExecutionResult.OutcomeUnknown("Timeout"));
        ProcessingOutcome? o;
        do o = await r.Processor.ProcessNextAsync();
        while (o is not null && o.OperationId != opId);
        return (await r.Queue.GetAsync(opId))!;
    }

    private static async Task<IdentityView> NewPerson(Lab lab) => (await lab.Service.CreateAsync(Data.Command())).Value;

    [PgFact]
    public async Task CreateUser_comprovadamente_aplicado_conclui_e_libera_a_seguinte()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, FullName: "Nome Segundo"));
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        await MakeUnknown(r, id);
        Assert.Null(await r.Processor.ProcessNextAsync()); // bloqueada enquanto não reconciliar
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked));

        var report = await r.Reconciler.ReconcileAsync(id);

        Assert.Equal((ReconciliationDecision.Applied, ReconciliationResult.Concluded), (report.Decision, report.Result));
        Assert.Equal(ProvisioningState.Succeeded, (await r.Queue.GetAsync(id))!.State);
        Assert.Single(r.Executor.Calls);
        var next = (await r.Processor.ProcessNextAsync())!; // a UpdateUser agora é liberada
        Assert.Equal(ProvisioningKind.UpdateUser, next.Kind);
    }

    [PgFact]
    public async Task CreateUser_comprovadamente_nao_aplicado_exige_decisao_explicita_para_reenfileirar()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        await MakeUnknown(r, id);
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.Absent));

        var report = await r.Reconciler.ReconcileAsync(id);

        Assert.Equal((ReconciliationDecision.NotApplied, ReconciliationResult.AwaitingRequeueDecision), (report.Decision, report.Result));
        Assert.Equal(ProvisioningState.ReconciliationRequired, (await r.Queue.GetAsync(id))!.State); // nada mudou sozinho
        Assert.Null(await r.Processor.ProcessNextAsync());

        Assert.True(await r.Reconciler.RequeueAsync(report)); // decisão explícita
        Assert.Equal(ProvisioningState.Pending, (await r.Queue.GetAsync(id))!.State);
        Assert.Equal(ProcessingResult.Succeeded, (await r.Processor.ProcessNextAsync())!.Result);
        Assert.Equal(2, r.Executor.Calls.Count);
        Assert.False(await r.Reconciler.RequeueAsync(report)); // a avaliação ficou velha: não reaproveitável
    }

    [PgFact]
    public async Task Requeue_so_aceita_avaliacao_NotApplied()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        await MakeUnknown(r, id);
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.Ambiguous));
        var report = await r.Reconciler.ReconcileAsync(id);
        await Assert.ThrowsAsync<InvalidOperationException>(() => r.Reconciler.RequeueAsync(report));
    }

    [PgFact]
    public async Task Username_existente_sem_vinculo_e_inconclusivo_e_mantem_o_bloqueio()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var a = await NewPerson(lab);
        var b = await NewPerson(lab);
        await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(a.PersonId, a.Version, FullName: "Nome Segundo"));
        var id = OpId(ProvisioningKind.CreateUser, a.PersonId, 1);
        await MakeUnknown(r, id);
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.ConflictingAccount, AccessState.Blocked));

        var report = await r.Reconciler.ReconcileAsync(id);

        Assert.Equal((ReconciliationDecision.Inconclusive, ReconciliationResult.StillRequired, "UsernameWithoutLink"), (report.Decision, report.Result, report.Code));
        Assert.Equal(ProvisioningState.ReconciliationRequired, (await r.Queue.GetAsync(id))!.State);
        // a fila de A continua travada (a UpdateUser não passa); a de B segue
        var outcomes = await r.Processor.ProcessAvailableAsync(10);
        Assert.Equal([b.PersonId], outcomes.Select(o => o.PersonId));
        Assert.Single(r.Executor.Calls, c => c.PersonId == a.PersonId);
    }

    [PgFact]
    public async Task UpdateUser_aplicado_pelo_perfil_quando_e_a_operacao_mais_recente()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        await r.Processor.ProcessNextAsync();
        var v2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, FullName: "Nome Segundo"))).Value;
        var id = OpId(ProvisioningKind.UpdateUser, v.PersonId, v2.Version);
        await MakeUnknown(r, id);
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked, ProfileMatches: true));

        Assert.Equal(ReconciliationResult.Concluded, (await r.Reconciler.ReconcileAsync(id)).Result);
        Assert.Equal(ProvisioningState.Succeeded, (await r.Queue.GetAsync(id))!.State);
    }

    [PgFact]
    public async Task Atualizacao_antiga_com_versao_posterior_so_conclui_com_evidencia_historica()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        await r.Processor.ProcessNextAsync(); // CreateUser ok
        var v2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Segundo"))).Value;
        var v3 = (await lab.Service.ActivateAsync(v1.PersonId, v2.Version)).Value;
        var id = OpId(ProvisioningKind.UpdateUser, v1.PersonId, v2.Version);
        await MakeUnknown(r, id);

        // o perfil atual "confere", mas isso não prova a atualização antiga
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked, ProfileMatches: true));
        var weak = await r.Reconciler.ReconcileAsync(id);
        Assert.Equal((ReconciliationDecision.Inconclusive, "NoHistoricalEvidence"), (weak.Decision, weak.Code));
        Assert.Equal(ProvisioningState.ReconciliationRequired, (await r.Queue.GetAsync(id))!.State);
        Assert.Null(await r.Processor.ProcessNextAsync()); // SetAccessState (v3) continua esperando

        // com a marca histórica de versão, conclui, e a posterior é liberada em ordem
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked, AppliedIdentityVersion: v2.Version));
        Assert.Equal(ReconciliationResult.Concluded, (await r.Reconciler.ReconcileAsync(id)).Result);
        var next = (await r.Processor.ProcessNextAsync())!;
        Assert.Equal((ProvisioningKind.SetAccessState, ProcessingResult.Succeeded), (next.Kind, next.Result));
        Assert.Equal(3, v3.Version);
    }

    [PgFact]
    public async Task SetAccessState_confirmado_e_o_estado_ambiguo_nao_basta()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        await r.Processor.ProcessNextAsync();
        var v2 = (await lab.Service.ActivateAsync(v1.PersonId, v1.Version)).Value;
        var id = OpId(ProvisioningKind.SetAccessState, v1.PersonId, v2.Version);
        await MakeUnknown(r, id);

        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.Ambiguous, AccessState.Allowed));
        Assert.Equal(ReconciliationResult.StillRequired, (await r.Reconciler.ReconcileAsync(id)).Result);

        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Allowed));
        var report = await r.Reconciler.ReconcileAsync(id);
        Assert.Equal((ReconciliationDecision.Applied, "AccessAllowedObserved"), (report.Decision, report.Code));
        Assert.Equal(ProvisioningState.Succeeded, (await r.Queue.GetAsync(id))!.State);
        // o status de negócio é do PostgreSQL e não foi tocado
        Assert.Equal(IdentityStatus.Active, (await lab.Service.GetAsync(v1.PersonId)).Value.Status);
    }

    [PgFact]
    public async Task Desativacao_com_bloqueado_observado_nao_e_prova_de_efeito()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        await r.Processor.ProcessNextAsync();
        var v2 = (await lab.Service.DisableAsync(v1.PersonId, v1.Version)).Value;
        var id = OpId(ProvisioningKind.SetAccessState, v1.PersonId, v2.Version);
        await MakeUnknown(r, id);
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked));

        var report = await r.Reconciler.ReconcileAsync(id);

        Assert.Equal((ReconciliationDecision.Inconclusive, "BlockedMatchesInitialState"), (report.Decision, report.Code));
        Assert.Equal(ProvisioningState.ReconciliationRequired, (await r.Queue.GetAsync(id))!.State);
    }

    [PgFact]
    public async Task Falhas_de_leitura_sao_inconclusivas_nunca_NotApplied_e_nao_vazam_a_mensagem()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab, new ReconciliationOptions { ReadTimeout = TimeSpan.FromMilliseconds(300) });
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        await MakeUnknown(r, id);

        r.Reader.Behavior = (_, _) => throw new InvalidOperationException("bind password=hunter2 cpf 52998224725");
        var thrown = await r.Reconciler.ReconcileAsync(id);
        r.Reader.Behavior = async (_, ct) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(10), ct);
            return new DirectoryObservation(DirectoryAccountState.Absent);
        };
        var timeout = await r.Reconciler.ReconcileAsync(id);
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.Unavailable));
        var unavailable = await r.Reconciler.ReconcileAsync(id);

        Assert.Equal(["ReaderFailed", "ReaderTimeout", "DirectoryUnavailable"], [thrown.Code, timeout.Code, unavailable.Code]);
        Assert.All(new[] { thrown, timeout, unavailable }, x => Assert.Equal((ReconciliationDecision.Inconclusive, ReconciliationResult.StillRequired), (x.Decision, x.Result)));
        Assert.Equal(ProvisioningState.ReconciliationRequired, (await r.Queue.GetAsync(id))!.State);
        var logs = string.Join(' ', r.Log.Events.Select(e => e.ToString()));
        Assert.DoesNotContain("hunter2", logs);
        Assert.DoesNotContain("52998224725", logs);
    }

    [PgFact]
    public async Task Reconciliacao_concorrente_da_mesma_operacao_grava_uma_unica_decisao()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        await MakeUnknown(r, id);
        r.Reader.Behavior = async (_, _) =>
        {
            await Task.Delay(100);
            return new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked);
        };
        var gate = new TaskCompletionSource();
        var tasks = Enumerable.Range(0, 8).Select(async _ =>
        {
            await gate.Task;
            return await r.Reconciler.ReconcileAsync(id);
        }).ToArray();
        gate.SetResult();
        var reports = await Task.WhenAll(tasks);

        Assert.Equal(1, reports.Count(x => x.Result == ReconciliationResult.Concluded));
        Assert.All(reports.Where(x => x.Result != ReconciliationResult.Concluded), x => Assert.Equal(ReconciliationResult.AlreadyDecided, x.Result));
        Assert.Equal(ProvisioningState.Succeeded, (await r.Queue.GetAsync(id))!.State);
    }

    [PgFact]
    public async Task Operacao_alterada_durante_a_leitura_nao_e_sobrescrita()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        var unknown = await MakeUnknown(r, id);
        r.Reader.Behavior = async (_, _) =>
        {
            await r.Queue.ResolveReconciliationAsync(id, unknown.Version, ReconciliationOutcome.NotApplied); // outro ator decide no meio da leitura
            return new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked);
        };

        var report = await r.Reconciler.ReconcileAsync(id);

        Assert.Equal((ReconciliationResult.AlreadyDecided, "OperationChanged"), (report.Result, report.Code));
        Assert.Equal(ProvisioningState.Pending, (await r.Queue.GetAsync(id))!.State); // a decisão do outro ator prevalece
    }

    [PgFact]
    public async Task ReconcileAll_consulta_so_operacoes_em_reconciliacao_uma_por_identidade_em_ordem()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var a = await NewPerson(lab);
        var b = await NewPerson(lab);
        var c = await NewPerson(lab); // permanece Pending
        var idA = OpId(ProvisioningKind.CreateUser, a.PersonId, 1);
        var idB = OpId(ProvisioningKind.CreateUser, b.PersonId, 1);
        r.Executor.Script(idA, ProvisioningExecutionResult.OutcomeUnknown("Timeout"));
        r.Executor.Script(idB, ProvisioningExecutionResult.OutcomeUnknown("Timeout"));
        await r.Processor.ProcessNextAsync();
        await r.Processor.ProcessNextAsync();
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked));

        var reports = await r.Reconciler.ReconcileAllAsync(10);

        Assert.Equal([idA, idB], reports.Select(x => x.OperationId)); // ordem de sequence
        Assert.Equal(2, r.Reader.Reads); // a operação Pending de C não foi consultada
        Assert.Equal(ProvisioningState.Pending, (await r.Queue.GetAsync(OpId(ProvisioningKind.CreateUser, c.PersonId, 1)))!.State);
        Assert.Empty(await r.Reconciler.ReconcileAllAsync(10));
        await Assert.ThrowsAsync<ArgumentException>(() => r.Reconciler.ReconcileAsync(Guid.NewGuid()));
        Assert.Equal(ReconciliationResult.AlreadyDecided, (await r.Reconciler.ReconcileAsync(idA)).Result); // já Succeeded
    }

    [PgFact]
    public async Task Reconciliacao_nao_escreve_no_diretorio_nem_altera_identidades_ou_cria_operacoes()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        await MakeUnknown(r, id);
        var callsBefore = r.Executor.Calls.Count;
        var opsBefore = await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations");
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.Absent));

        await r.Reconciler.ReconcileAsync(id);
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked));
        await r.Reconciler.ReconcileAsync(id);

        Assert.Equal(callsBefore, r.Executor.Calls.Count); // o executor (único que escreve) não foi chamado
        Assert.Equal(opsBefore, await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"));
        var now = (await lab.Service.GetAsync(v.PersonId)).Value;
        Assert.Equal((v.Version, v.Status, v.FullName), (now.Version, now.Status, now.FullName));
        Assert.All(r.Reader.Lookups, l => Assert.Equal(v.PersonId, l.PersonId));
    }

    [PgFact]
    public async Task Nenhum_dado_sensivel_nos_registros_nem_nos_logs()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var cmd = Data.Command(username: "sem.vazar", email: "Sem.Vazar@Example.TEST", cpf: "529.982.247-25");
        var v = (await lab.Service.CreateAsync(cmd)).Value;
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        await MakeUnknown(r, id);
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.ConflictingAccount));
        await r.Reconciler.ReconcileAsync(id);
        r.Reader.Always(new DirectoryObservation(DirectoryAccountState.LinkedToPerson, AccessState.Blocked));
        await r.Reconciler.ReconcileAsync(id);

        var dump = await lab.ScalarAsync<string>("SELECT string_agg(row_to_json(p)::text, ' ') FROM identity.provisioning_operations p");
        var logs = string.Join(' ', r.Log.Events.Select(e => e.ToString()));
        foreach (var s in new[] { "52998224725", "529.982", "sem.vazar", "example.test", cmd.FullName!, "senha", "password" })
        {
            Assert.DoesNotContain(s, dump, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(s, logs, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains(r.Log.Events, e => e.Event.StartsWith("reconciliation-", StringComparison.Ordinal));
    }
}
