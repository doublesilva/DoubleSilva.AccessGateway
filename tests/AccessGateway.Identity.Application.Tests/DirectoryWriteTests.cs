using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Persistence;

namespace AccessGateway.Identity.Application.Tests;

public class DirectoryWriterContractTests
{
    private static readonly Guid P1 = Guid.Parse("11111111-1111-4111-8111-111111111111");
    private static readonly Guid P2 = Guid.Parse("22222222-2222-4222-8222-222222222222");

    private static DirectoryProfile Profile(string user = "ana", string name = "Ana Ficticia", string email = "ana@example.test", string? phone = null) => new(user, name, email, phone);

    private static (InMemoryDirectory Dir, FakeDirectoryWriter W, FakeDirectoryReader R) New()
    {
        var d = new InMemoryDirectory();
        return (d, new FakeDirectoryWriter(d), new FakeDirectoryReader(d));
    }

    private static ProvisioningIdentity View(string user = "ana", string name = "Ana Ficticia", string email = "ana@example.test", long version = 1, Guid? person = null)
        => new(person ?? P1, user, name, email, null, IdentityStatus.Pending, version);

    private static async Task<DirectoryObservation> Read(FakeDirectoryReader r, ProvisioningKind kind, ProvisioningIdentity v)
        => await r.ReadAsync(new DirectoryLookup(v.PersonId, kind, v), default);

    private static DirectoryWriteStatus Status(Task<DirectoryWriteResult> t) => t.GetAwaiter().GetResult().Status;

    [Fact]
    public async Task CreateUser_cria_bloqueado_com_vinculo_por_PersonId_e_evidencia_reconhecida_pelo_leitor()
    {
        var (dir, w, r) = New();

        var res = await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);

        Assert.Equal(DirectoryWriteStatus.Applied, res.Status);
        var acc = Assert.Single(dir.Snapshot());
        Assert.Equal((P1, true, 1L, null), (acc.PersonId, acc.Blocked, acc.ProfileVersion, acc.AccessVersion)); // nasce bloqueada; sem marca de acesso
        var obs = await Read(r, ProvisioningKind.CreateUser, View());
        Assert.Equal((DirectoryAccountState.LinkedToPerson, AccessState.Blocked), (obs.Account, obs.Access));
        var op = new ProvisioningOperation(Guid.NewGuid(), P1, ProvisioningKind.CreateUser, ProvisioningState.ReconciliationRequired, 1, 1, default, default, default, null, "Timeout", 1, 1);
        Assert.Equal(ReconciliationDecision.Applied, ReconciliationEvidence.Assess(op, View(), obs).Decision);
    }

    [Fact]
    public async Task Username_de_outra_identidade_ou_de_conta_tecnica_e_conflito_e_nada_e_escrito()
    {
        var (dir, w, r) = New();
        dir.AddTechnical("gateway-api");
        await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);
        var before = dir.Snapshot().Count;

        var other = await w.CreateUserAsync(new CreateDirectoryUser(P2, Profile(email: "outra@example.test"), 1), default);
        var technical = await w.CreateUserAsync(new CreateDirectoryUser(P2, Profile(user: "gateway-api"), 1), default);
        var linkedElsewhere = await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(user: "ana.outra"), 1), default); // P1 já tem vínculo com "ana"

        Assert.Equal([("UsernameBelongsToOther", DirectoryWriteStatus.Conflict), ("TechnicalAccount", DirectoryWriteStatus.Conflict), ("PersonLinkedElsewhere", DirectoryWriteStatus.Conflict)],
            new[] { other, technical, linkedElsewhere }.Select(x => (x.Code, x.Status)));
        Assert.Equal(before, dir.Snapshot().Count);
        Assert.Equal(P1, dir.ByUsername("ana")!.PersonId); // vínculo intacto
        // o leitor enxerga o username alheio como conflito (não como conta desta pessoa) e a conta técnica também
        Assert.Equal(DirectoryAccountState.ConflictingAccount, (await Read(r, ProvisioningKind.CreateUser, View("ana", person: P2))).Account);
        Assert.Equal(DirectoryAccountState.ConflictingAccount, (await Read(r, ProvisioningKind.CreateUser, View("gateway-api", person: P2))).Account);
        // atualizar com outro username jamais move o vínculo
        Assert.Equal("UsernameImmutable", (await w.UpdateUserAsync(new UpdateDirectoryUser(P1, Profile(user: "outro"), 2), default)).Code);
    }

    [Fact]
    public async Task Atualizacao_grava_perfil_e_versao_e_a_leitura_confere()
    {
        var (dir, w, r) = New();
        await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);

        var res = await w.UpdateUserAsync(new UpdateDirectoryUser(P1, Profile(name: "Ana Nova", phone: "+5551999990001"), 2), default);

        Assert.Equal(DirectoryWriteStatus.Applied, res.Status);
        var acc = dir.ByPerson(P1)!;
        Assert.Equal(("Ana Nova", "+5551999990001", 2L, true), (acc.FullName, acc.Phone, acc.ProfileVersion, acc.Blocked)); // acesso intocado
        var current = View(name: "Ana Nova", version: 2) with { Phone = "+5551999990001" };
        var obs = await Read(r, ProvisioningKind.UpdateUser, current);
        Assert.Equal((2L, true), (obs.AppliedIdentityVersion, obs.ProfileMatches));
    }

    [Fact]
    public async Task Alteracao_de_acesso_usa_marcador_proprio_e_nao_confunde_com_perfil()
    {
        var (dir, w, r) = New();
        await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);
        await w.UpdateUserAsync(new UpdateDirectoryUser(P1, Profile(name: "Ana Nova"), 5), default); // perfil em v5

        var obsBefore = await Read(r, ProvisioningKind.SetAccessState, View(version: 5));
        Assert.Null(obsBefore.AppliedIdentityVersion); // a marca de perfil v5 NÃO prova nenhuma mudança de acesso

        Assert.Equal(DirectoryWriteStatus.Applied, (await w.SetAccessStateAsync(new SetDirectoryAccess(P1, AccessState.Allowed, 6), default)).Status);
        var acc = dir.ByPerson(P1)!;
        Assert.Equal((false, 6L, 5L), (acc.Blocked, acc.AccessVersion, acc.ProfileVersion));
        Assert.Equal((AccessState.Allowed, 6L), ((await Read(r, ProvisioningKind.SetAccessState, View(version: 6))).Access, (await Read(r, ProvisioningKind.SetAccessState, View(version: 6))).AppliedIdentityVersion));
    }

    [Fact]
    public async Task Repeticoes_sao_idempotentes()
    {
        var (dir, w, _) = New();
        var create = new CreateDirectoryUser(P1, Profile(), 1);
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.CreateUserAsync(create, default)).Status);
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.CreateUserAsync(create, default)).Status);
        var update = new UpdateDirectoryUser(P1, Profile(name: "Ana Nova"), 2);
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.UpdateUserAsync(update, default)).Status);
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.UpdateUserAsync(update, default)).Status);
        var access = new SetDirectoryAccess(P1, AccessState.Allowed, 3);
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.SetAccessStateAsync(access, default)).Status);
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.SetAccessStateAsync(access, default)).Status);

        Assert.Single(dir.Snapshot());
        // repetir a CRIAÇÃO depois de liberar o acesso não bloqueia de novo (a criação já estava concluída)
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.CreateUserAsync(create, default)).Status);
        Assert.False(dir.ByPerson(P1)!.Blocked);
        Assert.Equal(["create-account", "block", "mark-applied", "mark-applying", "update-profile", "mark-applied", "mark-applying-access", "set-access", "mark-applied-access"], dir.StepLog);
    }

    [Fact]
    public async Task Versao_antiga_nao_sobrescreve_a_mais_recente()
    {
        var (dir, w, _) = New();
        await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);
        await w.UpdateUserAsync(new UpdateDirectoryUser(P1, Profile(name: "Ana v5"), 5), default);
        await w.SetAccessStateAsync(new SetDirectoryAccess(P1, AccessState.Allowed, 6), default);

        Assert.Equal(DirectoryWriteStatus.AlreadyNewer, (await w.UpdateUserAsync(new UpdateDirectoryUser(P1, Profile(name: "Ana v3"), 3), default)).Status);
        Assert.Equal(DirectoryWriteStatus.AlreadyNewer, (await w.SetAccessStateAsync(new SetDirectoryAccess(P1, AccessState.Blocked, 4), default)).Status);

        var acc = dir.ByPerson(P1)!;
        Assert.Equal(("Ana v5", false, 5L, 6L), (acc.FullName, acc.Blocked, acc.ProfileVersion, acc.AccessVersion));
    }

    [Fact]
    public async Task Update_e_acesso_sem_conta_ou_com_conta_incompleta_nao_escrevem()
    {
        var (dir, w, _) = New();
        Assert.Equal(DirectoryWriteStatus.NotFound, (await w.UpdateUserAsync(new UpdateDirectoryUser(P1, Profile(), 2), default)).Status);
        Assert.Equal(DirectoryWriteStatus.NotFound, (await w.SetAccessStateAsync(new SetDirectoryAccess(P1, AccessState.Allowed, 2), default)).Status);

        dir.Fail("block", FaultKind.NotSent);
        Assert.Equal(DirectoryWriteStatus.Partial, (await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default)).Status);
        Assert.Equal("AccountIncomplete", (await w.UpdateUserAsync(new UpdateDirectoryUser(P1, Profile(), 2), default)).Code);
        Assert.Equal("AccountIncomplete", (await w.SetAccessStateAsync(new SetDirectoryAccess(P1, AccessState.Allowed, 2), default)).Code);
        Assert.Null(dir.ByPerson(P1)!.AccessVersion);
    }

    [Fact]
    public async Task Falha_antes_da_escrita_nada_muda()
    {
        var (dir, w, _) = New();
        dir.Fail("create-account", FaultKind.NotSent);

        var res = await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);

        Assert.Equal(DirectoryWriteStatus.NotExecuted, res.Status);
        Assert.Empty(dir.Snapshot());
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default)).Status); // seguro repetir
    }

    [Fact]
    public async Task Falha_durante_a_escrita_deixa_estado_parcial_que_o_leitor_nao_aceita_como_concluido_e_a_repeticao_retoma()
    {
        var (dir, w, r) = New();
        dir.Fail("block", FaultKind.NotSent);

        var res = await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);

        Assert.Equal(DirectoryWriteStatus.Partial, res.Status);
        var acc = dir.ByPerson(P1)!;
        Assert.Equal((false, null), (acc.Blocked, acc.ProfileVersion)); // existe, sem evidência final
        var obs = await Read(r, ProvisioningKind.CreateUser, View());
        Assert.Equal(DirectoryAccountState.Ambiguous, obs.Account);
        var op = new ProvisioningOperation(Guid.NewGuid(), P1, ProvisioningKind.CreateUser, ProvisioningState.ReconciliationRequired, 1, 1, default, default, default, null, "PartialWrite", 1, 1);
        Assert.Equal(ReconciliationDecision.Inconclusive, ReconciliationEvidence.Assess(op, View(), obs).Decision);

        Assert.Equal(DirectoryWriteStatus.Applied, (await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default)).Status); // retoma e completa
        Assert.Single(dir.Snapshot());
        Assert.Equal((true, 1L), (dir.ByPerson(P1)!.Blocked, dir.ByPerson(P1)!.ProfileVersion));
    }

    [Fact]
    public async Task Atualizacao_parcial_e_ambigua_e_nao_NotApplied()
    {
        var (dir, w, r) = New();
        await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);
        dir.Fail("update-profile", FaultKind.NotSent);

        Assert.Equal(DirectoryWriteStatus.Partial, (await w.UpdateUserAsync(new UpdateDirectoryUser(P1, Profile(name: "Ana Nova"), 2), default)).Status);

        Assert.Equal(DirectoryAccountState.Ambiguous, (await Read(r, ProvisioningKind.UpdateUser, View(name: "Ana Nova", version: 2))).Account); // intenção v2 > aplicada v1
    }

    [Fact]
    public async Task Resposta_perdida_apos_a_escrita_e_Unknown_mas_a_evidencia_existe()
    {
        var (dir, w, r) = New();
        dir.Fail("mark-applied", FaultKind.ResponseLost);

        var res = await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);

        Assert.Equal(DirectoryWriteStatus.Unknown, res.Status); // o chamador não sabe...
        var op = new ProvisioningOperation(Guid.NewGuid(), P1, ProvisioningKind.CreateUser, ProvisioningState.ReconciliationRequired, 1, 1, default, default, default, null, "WriteUnknown", 1, 1);
        Assert.Equal(ReconciliationDecision.Applied, ReconciliationEvidence.Assess(op, View(), await Read(r, ProvisioningKind.CreateUser, View())).Decision); // ...mas a consulta prova
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default)).Status);
    }

    [Fact]
    public async Task Criacoes_concorrentes_deixam_uma_unica_conta_e_um_unico_vinculo()
    {
        var (dir, w, _) = New();
        var gate = new TaskCompletionSource();
        var same = Enumerable.Range(0, 16).Select(async _ =>
        {
            await gate.Task;
            return await w.CreateUserAsync(new CreateDirectoryUser(P1, Profile(), 1), default);
        }).ToArray();
        var rivals = Enumerable.Range(0, 8).Select(async i =>
        {
            await gate.Task;
            return await w.CreateUserAsync(new CreateDirectoryUser(Guid.NewGuid(), Profile(user: "disputado", email: $"d{i}@example.test"), 1), default);
        }).ToArray();
        gate.SetResult();
        var sameResults = await Task.WhenAll(same);
        var rivalResults = await Task.WhenAll(rivals);

Assert.All(sameResults, x => Assert.Contains(x.Status, new[] { DirectoryWriteStatus.Applied, DirectoryWriteStatus.AlreadyApplied }));
        Assert.Equal(1, rivalResults.Count(x => x.Status == DirectoryWriteStatus.Applied));
        Assert.All(rivalResults.Where(x => x.Status != DirectoryWriteStatus.Applied), x => Assert.Equal(DirectoryWriteStatus.Conflict, x.Status));
        Assert.Equal(2, dir.Snapshot().Count);
        Assert.All(dir.Snapshot(), a => Assert.True(a.Blocked && a.ProfileVersion == 1));
    }

    [Fact]
    public void Mapeamento_dos_resultados_de_escrita_para_desfechos_de_execucao()
    {
        ProvisioningExecutionResult Map(DirectoryWriteStatus s, string? c = null) => DirectoryProvisioningExecutor.Map(DirectoryWriteResult.Of(s, c));
        Assert.All(new[] { DirectoryWriteStatus.Applied, DirectoryWriteStatus.AlreadyApplied, DirectoryWriteStatus.AlreadyNewer }, s => Assert.Equal(ExecutionOutcome.ConfirmedSuccess, Map(s).Outcome));
        Assert.Equal((ExecutionOutcome.ConfirmedFailure, "UsernameBelongsToOther"), (Map(DirectoryWriteStatus.Conflict, "UsernameBelongsToOther").Outcome, Map(DirectoryWriteStatus.Conflict, "UsernameBelongsToOther").Code));
        Assert.Equal((ExecutionOutcome.ConfirmedFailure, "AccountMissing"), (Map(DirectoryWriteStatus.NotFound).Outcome, Map(DirectoryWriteStatus.NotFound).Code));
        Assert.Equal(ExecutionOutcome.TransientFailure, Map(DirectoryWriteStatus.NotExecuted, "NotSent").Outcome);
        Assert.Equal(("PartialWrite", ExecutionOutcome.OutcomeUnknown), (Map(DirectoryWriteStatus.Partial).Code, Map(DirectoryWriteStatus.Partial).Outcome)); // parcial nunca é sucesso
        Assert.Equal(ExecutionOutcome.OutcomeUnknown, Map(DirectoryWriteStatus.Unknown).Outcome);
    }

    [Fact]
    public void Dados_de_escrita_nao_carregam_cpf_senha_token_nem_segredo()
    {
        foreach (var t in new[] { typeof(DirectoryProfile), typeof(CreateDirectoryUser), typeof(UpdateDirectoryUser), typeof(SetDirectoryAccess) })
            Assert.DoesNotContain(t.GetProperties(), p => new[] { "cpf", "password", "senha", "token", "secret", "hmac", "cipher" }.Any(f => p.Name.Contains(f, StringComparison.OrdinalIgnoreCase)));
        Assert.DoesNotContain("ana@example.test", new CreateDirectoryUser(P1, Profile(), 1).ToString());
        Assert.DoesNotContain("Ficticia", Profile().ToString());
        // CreateUser não tem como pedir acesso liberado
        Assert.DoesNotContain(typeof(CreateDirectoryUser).GetProperties(), p => p.PropertyType == typeof(AccessState));
        Assert.Equal(["CreateUserAsync", "SetAccessStateAsync", "UpdateUserAsync"], typeof(IDirectoryWriter).GetMethods().Select(m => m.Name).Order());
    }
}

public class DirectoryProvisioningFlowTests
{
    private sealed class Rig
    {
        public required Lab Lab { get; init; }
        public required InMemoryDirectory Dir { get; init; }
        public required FakeDirectoryWriter Writer { get; init; }
        public required ProvisioningStore Queue { get; init; }
        public required ProvisioningProcessor Processor { get; init; }
        public required ReconciliationProcessor Reconciler { get; init; }
        public required RecordingLog Log { get; init; }
    }

    private static Rig Build(Lab lab)
    {
        var dir = new InMemoryDirectory();
        var writer = new FakeDirectoryWriter(dir);
        var queue = new ProvisioningStore(lab.DataSource);
        var log = new RecordingLog();
        return new Rig
        {
            Lab = lab, Dir = dir, Writer = writer, Queue = queue, Log = log,
            Processor = new ProvisioningProcessor(queue, lab.Reader, new DirectoryProvisioningExecutor(writer),
                new ProvisioningProcessorOptions { Retry = new RetryPolicy { MaxAttempts = 3, InitialDelay = TimeSpan.FromMilliseconds(1), MaxDelay = TimeSpan.FromMilliseconds(5) } }, null, new FixedJitter(0.5), log),
            Reconciler = new ReconciliationProcessor(queue, lab.Reader, new FakeDirectoryReader(dir), null, log),
        };
    }

    private static Guid OpId(ProvisioningKind kind, Guid person, long version) => ProvisioningIds.Intent(kind, person, version).OperationId;

    private static async Task<IdentityView> NewPerson(Lab lab) => (await lab.Service.CreateAsync(Data.Command())).Value;

    [PgFact]
    public async Task Fluxo_completo_cria_bloqueado_atualiza_e_libera_somente_por_SetAccessState_em_ordem()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        var v2 = (await lab.Service.ActivateAsync(v1.PersonId, v1.Version)).Value; // identidade já Active quando a CreateUser roda
        var v3 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v2.Version, FullName: "Nome Segundo"))).Value;

        var outcomes = await r.Processor.ProcessAvailableAsync(10);

        Assert.All(outcomes, o => Assert.Equal(ProcessingResult.Succeeded, o.Result));
        Assert.Equal([ProvisioningKind.CreateUser, ProvisioningKind.SetAccessState, ProvisioningKind.UpdateUser], outcomes.Select(o => o.Kind));
        // a conta foi criada bloqueada e só o SetAccessState (v2) a liberou
        var steps = r.Dir.StepLog;
        Assert.True(steps.IndexOf("block") < steps.IndexOf("set-access"));
        var acc = r.Dir.ByPerson(v1.PersonId)!;
        Assert.Equal((false, "Nome Segundo"), (acc.Blocked, acc.FullName));
        Assert.Equal(v3.Version, acc.ProfileVersion); // a versão escrita é a LIDA na execução, nunca uma futura
        Assert.True(acc.AccessVersion <= v3.Version);
        Assert.Equal(IdentityStatus.Active, (await lab.Service.GetAsync(v1.PersonId)).Value.Status);
    }

    [PgFact]
    public async Task Timeout_apos_a_escrita_exige_consulta_e_a_reconciliacao_reconhece_Applied_sem_nova_escrita()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Segundo"));
        r.Dir.Fail("mark-applied", FaultKind.ResponseLost);
        var id = OpId(ProvisioningKind.CreateUser, v1.PersonId, 1);

        var first = (await r.Processor.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.ReconciliationRequired, "WriteUnknown"), (first.Result, first.Code));
        Assert.Null(await r.Processor.ProcessNextAsync()); // nada de nova tentativa nem da operação seguinte
        var writesBefore = r.Dir.WriteCalls;

        var report = await r.Reconciler.ReconcileAsync(id);

        Assert.Equal((ReconciliationDecision.Applied, ReconciliationResult.Concluded), (report.Decision, report.Result));
        Assert.Equal(writesBefore, r.Dir.WriteCalls);
        Assert.Equal(ProvisioningKind.UpdateUser, (await r.Processor.ProcessNextAsync())!.Kind); // a ordem segue
    }

    [PgFact]
    public async Task Timeout_sem_efeito_resulta_em_NotApplied_e_a_repeticao_so_ocorre_por_decisao_explicita()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        r.Dir.Fail("create-account", FaultKind.TimeoutNotApplied);
        var id = OpId(ProvisioningKind.CreateUser, v1.PersonId, 1);

        Assert.Equal(ProcessingResult.ReconciliationRequired, (await r.Processor.ProcessNextAsync())!.Result);
        var report = await r.Reconciler.ReconcileAsync(id);
        Assert.Equal((ReconciliationDecision.NotApplied, ReconciliationResult.AwaitingRequeueDecision), (report.Decision, report.Result));
        Assert.Empty(r.Dir.Snapshot());
        Assert.Null(await r.Processor.ProcessNextAsync());

        Assert.True(await r.Reconciler.RequeueAsync(report));
        Assert.Equal(ProcessingResult.Succeeded, (await r.Processor.ProcessNextAsync())!.Result);
        Assert.Single(r.Dir.Snapshot());
    }

    [PgFact]
    public async Task Escrita_parcial_e_inconclusiva_e_nao_libera_a_fila()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        var other = await NewPerson(lab);
        await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Segundo"));
        r.Dir.Fail("block", FaultKind.NotSent);
        var id = OpId(ProvisioningKind.CreateUser, v1.PersonId, 1);

        var outcomes = await r.Processor.ProcessAvailableAsync(10);

        Assert.Equal((ProcessingResult.ReconciliationRequired, "PartialWrite"), (outcomes[0].Result, outcomes[0].Code));
        Assert.Equal(ProcessingResult.Succeeded, outcomes[1].Result); // outra pessoa segue
        Assert.Equal(2, outcomes.Count); // a UpdateUser da pessoa com escrita parcial não rodou
        var report = await r.Reconciler.ReconcileAsync(id);
        Assert.Equal((ReconciliationDecision.Inconclusive, ReconciliationResult.StillRequired), (report.Decision, report.Result));
        Assert.Null(await r.Processor.ProcessNextAsync());
        Assert.NotNull(other);

        // conta parcial nunca vira "concluída" sozinha; a repetição manual (decisão do operador) retoma e completa
        Assert.Null(r.Dir.ByPerson(v1.PersonId)!.ProfileVersion);
    }

    [PgFact]
    public async Task Evidencia_de_versao_posterior_reconhece_operacao_antiga_como_Applied_e_preserva_a_ordem()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        await r.Processor.ProcessNextAsync(); // CreateUser
        var v2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Segundo"))).Value;
        var v3 = (await lab.Service.ActivateAsync(v1.PersonId, v2.Version)).Value;
        r.Dir.Fail("mark-applied", FaultKind.ResponseLost);
        var id = OpId(ProvisioningKind.UpdateUser, v1.PersonId, v2.Version);
        Assert.Equal(ProcessingResult.ReconciliationRequired, (await r.Processor.ProcessNextAsync())!.Result);

        var report = await r.Reconciler.ReconcileAsync(id); // a operação NÃO é a mais recente (v3 existe), mas a marca de perfil prova

        Assert.Equal((ReconciliationDecision.Applied, "VersionMarkerReached"), (report.Decision, report.Code));
        var next = (await r.Processor.ProcessNextAsync())!;
        Assert.Equal((ProvisioningKind.SetAccessState, ProcessingResult.Succeeded), (next.Kind, next.Result));
        Assert.False(r.Dir.ByPerson(v1.PersonId)!.Blocked);
        Assert.Equal(3, v3.Version);
    }

    [PgFact]
    public async Task Evidencia_contraditoria_conta_de_outra_pessoa_nao_libera_a_fila()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        // o username já pertence a uma conta SEM vínculo (ou de outra pessoa): a criação é recusada como conflito definitivo
        r.Dir.AddTechnical(v1.Username);
        var outcome = (await r.Processor.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.Failed, "TechnicalAccount"), (outcome.Result, outcome.Code));
        Assert.Null(await r.Processor.ProcessNextAsync());
        Assert.Equal(DirectoryAccountState.ConflictingAccount, (await new FakeDirectoryReader(r.Dir).ReadAsync(new DirectoryLookup(v1.PersonId, ProvisioningKind.CreateUser, v1.ToProvisioning()), default)).Account);
    }

    [PgFact]
    public async Task Falha_antes_da_escrita_e_repetida_com_backoff_sem_efeito_no_diretorio()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        r.Dir.Fail("create-account", FaultKind.NotSent, times: 1);

        var first = (await r.Processor.ProcessNextAsync())!;
        Assert.Equal(ProcessingResult.RetryScheduled, first.Result);
        Assert.Empty(r.Dir.Snapshot());
        await Task.Delay(1500); // espera do próximo processamento (relógio do banco, resolução de 1 s no mínimo)
        Assert.Equal(ProcessingResult.Succeeded, (await r.Processor.ProcessNextAsync())!.Result);
        Assert.Single(r.Dir.Snapshot());
        Assert.Equal(v1.PersonId, r.Dir.Snapshot()[0].PersonId);
    }

    [PgFact]
    public async Task Nenhum_dado_sensivel_no_diretorio_falso_na_outbox_nem_nos_logs()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var cmd = Data.Command(username: "sem.vazar", email: "Sem.Vazar@Example.TEST", cpf: "529.982.247-25");
        var v = (await lab.Service.CreateAsync(cmd)).Value;
        r.Dir.Fail("block", FaultKind.NotSent);
        await r.Processor.ProcessAvailableAsync(5);
        await r.Reconciler.ReconcileAllAsync(5);

        var dump = await lab.ScalarAsync<string>("SELECT string_agg(row_to_json(p)::text, ' ') FROM identity.provisioning_operations p");
        var logs = string.Join(' ', r.Log.Events.Select(e => e.ToString()));
        var dirDump = string.Join(' ', r.Dir.Snapshot().Select(a => $"{a.Username} {a.FullName} {a.Email} {a.Phone} {a.PersonId}"));
        foreach (var s in new[] { "52998224725", "529.982", "senha", "password" })
        {
            Assert.DoesNotContain(s, dump, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(s, logs, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(s, dirDump, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains(v.PersonId.ToString(), dirDump);
    }
}
