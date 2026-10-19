using System.Collections.Concurrent;
using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Persistence;
using Npgsql;

namespace AccessGateway.Identity.Application.Tests;

/// <summary>Relógio manual: o processador o usa para decidir se a posse venceu durante a execução.</summary>
internal sealed class ManualTime : TimeProvider
{
    private DateTimeOffset _now = DateTimeOffset.UtcNow;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}

internal sealed class FixedJitter(double value) : IJitterSource
{
    public double Next() => value;
}

internal sealed class RecordingLog : IProvisioningLog
{
    public ConcurrentQueue<ProvisioningLogEvent> Events { get; } = new();

    public void Write(ProvisioningLogEvent logEvent) => Events.Enqueue(logEvent);
}

/// <summary>Executor FALSO: registra chamadas, responde por roteiro e conta efeitos confirmados por operação. Não fala com nada externo.</summary>
internal sealed class FakeExecutor : IProvisioningExecutor
{
    private readonly ConcurrentDictionary<Guid, ConcurrentQueue<Func<ProvisioningWork, Task<ProvisioningExecutionResult>>>> _scripts = new();

    public ConcurrentQueue<ProvisioningWork> Calls { get; } = new();

    public ConcurrentDictionary<Guid, int> ConfirmedEffects { get; } = new();

    public Func<ProvisioningWork, Task<ProvisioningExecutionResult>>? Default { get; set; }

    public void Script(Guid operationId, params Func<ProvisioningWork, Task<ProvisioningExecutionResult>>[] steps)
    {
        var queue = _scripts.GetOrAdd(operationId, _ => new());
        foreach (var s in steps) queue.Enqueue(s);
    }

    public void Script(Guid operationId, params ProvisioningExecutionResult[] results)
        => Script(operationId, results.Select(r => (Func<ProvisioningWork, Task<ProvisioningExecutionResult>>)(_ => Task.FromResult(r))).ToArray());

    public async Task<ProvisioningExecutionResult> ExecuteAsync(ProvisioningWork work, CancellationToken cancellationToken)
    {
        Calls.Enqueue(work);
        Func<ProvisioningWork, Task<ProvisioningExecutionResult>>? step = null;
        if (_scripts.TryGetValue(work.OperationId, out var q)) q.TryDequeue(out step);
        step ??= Default ?? (_ => Task.FromResult(ProvisioningExecutionResult.ConfirmedSuccess()));
        var result = await step(work);
        if (result.Outcome == ExecutionOutcome.ConfirmedSuccess) ConfirmedEffects.AddOrUpdate(work.OperationId, 1, (_, n) => n + 1);
        return result;
    }
}

public class ProcessorPolicyTests
{
    [Fact]
    public void Backoff_exponencial_limitado_e_com_jitter_controlavel()
    {
        var p = new RetryPolicy { InitialDelay = TimeSpan.FromSeconds(2), Multiplier = 2, MaxDelay = TimeSpan.FromSeconds(30), JitterRatio = 0.25 };
        var mid = new FixedJitter(0.5);
        Assert.Equal([2.0, 4.0, 8.0, 16.0, 30.0, 30.0], Enumerable.Range(1, 6).Select(n => p.DelayAfter(n, mid).TotalSeconds));
        Assert.Equal(1.5, p.DelayAfter(1, new FixedJitter(0)).TotalSeconds); // −25%
        Assert.Equal(2.5, p.DelayAfter(1, new FixedJitter(1)).TotalSeconds); // +25%
        Assert.Equal(30.0, p.DelayAfter(10, new FixedJitter(1)).TotalSeconds); // nunca passa do teto
        Assert.Throws<ArgumentOutOfRangeException>(() => (p with { MaxAttempts = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (p with { JitterRatio = 2 }).Validate());
    }

    [Fact]
    public void Regras_de_acesso_por_tipo_nao_inferem_ativacao_na_criacao()
    {
        foreach (var status in Enum.GetValues<IdentityStatus>())
        {
            Assert.Equal(AccessState.Blocked, ProvisioningProcessor.DesiredAccess(ProvisioningKind.CreateUser, status));
            Assert.Null(ProvisioningProcessor.DesiredAccess(ProvisioningKind.UpdateUser, status));
        }

        Assert.Equal(AccessState.Allowed, ProvisioningProcessor.DesiredAccess(ProvisioningKind.SetAccessState, IdentityStatus.Active));
        Assert.Equal(AccessState.Blocked, ProvisioningProcessor.DesiredAccess(ProvisioningKind.SetAccessState, IdentityStatus.Pending));
        Assert.Equal(AccessState.Blocked, ProvisioningProcessor.DesiredAccess(ProvisioningKind.SetAccessState, IdentityStatus.Disabled));
    }

    [Fact]
    public void Contexto_de_execucao_nao_expoe_dados_pessoais_no_texto()
    {
        var view = new IdentityView(Guid.NewGuid(), "ana", "Ana Ficticia", "ana@example.test", "+5551999990001", IdentityStatus.Pending, default, default, 1);
        var text = new ProvisioningWork(Guid.NewGuid(), view.PersonId, ProvisioningKind.CreateUser, 1, 1, view, AccessState.Blocked).ToString();
        Assert.DoesNotContain("Ficticia", text);
        Assert.DoesNotContain("example.test", text);
        Assert.DoesNotContain("5551", text);
    }
}

public class ProcessorTests
{
    private static readonly RetryPolicy FastPolicy = new() { MaxAttempts = 3, InitialDelay = TimeSpan.FromSeconds(1), Multiplier = 2, MaxDelay = TimeSpan.FromSeconds(3), JitterRatio = 0.5 };

    private sealed record Rig(Lab Lab, FakeExecutor Executor, ManualTime Clock, RecordingLog Log, ProvisioningProcessor Processor, ProvisioningStore Queue);

    private static Rig Build(Lab lab, ProvisioningProcessorOptions? options = null, FakeExecutor? executor = null)
    {
        executor ??= new FakeExecutor();
        var clock = new ManualTime();
        var log = new RecordingLog();
        var queue = new ProvisioningStore(lab.DataSource);
        var processor = new ProvisioningProcessor(queue, lab.Service, executor, options ?? new ProvisioningProcessorOptions { Retry = FastPolicy }, clock, new FixedJitter(0.5), log);
        return new Rig(lab, executor, clock, log, processor, queue);
    }

    private static Guid OpId(ProvisioningKind kind, Guid person, long version) => ProvisioningIds.Intent(kind, person, version).OperationId;

    private static async Task<IdentityView> NewPerson(Lab lab) => (await lab.Service.CreateAsync(Data.Command())).Value;

    [PgFact]
    public async Task Execucao_bem_sucedida_conclui_somente_apos_a_confirmacao()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);

        var outcome = (await r.Processor.ProcessNextAsync())!;

        Assert.Equal(ProcessingResult.Succeeded, outcome.Result);
        var work = Assert.Single(r.Executor.Calls);
        Assert.Equal((ProvisioningKind.CreateUser, AccessState.Blocked, 1, true), (work.Kind, work.DesiredAccess, work.Attempt, work.IsLatest));
        Assert.Equal(ProvisioningState.Succeeded, (await r.Queue.GetAsync(outcome.OperationId))!.State);
        Assert.Equal(1, r.Executor.ConfirmedEffects[outcome.OperationId]);
        Assert.Null(await r.Processor.ProcessNextAsync());
        Assert.Equal(IdentityStatus.Pending, (await lab.Service.GetAsync(v.PersonId)).Value.Status); // o executor nunca muda o status de negócio
    }

    [PgFact]
    public async Task Falha_transitoria_usa_backoff_respeita_o_limite_e_preserva_a_operacao()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        r.Executor.Default = _ => Task.FromResult(ProvisioningExecutionResult.TransientFailure("DirectoryUnavailable"));

        var first = (await r.Processor.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.RetryScheduled, TimeSpan.FromSeconds(1)), (first.Result, first.RetryAfter));
        Assert.Equal(ProvisioningState.Pending, (await r.Queue.GetAsync(id))!.State);
        Assert.Null(await r.Processor.ProcessNextAsync()); // ainda dentro da espera

        await Task.Delay(1300);
        var second = (await r.Processor.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.RetryScheduled, TimeSpan.FromSeconds(2), 2), (second.Result, second.RetryAfter, second.Attempt));

        await Task.Delay(2300);
        var third = (await r.Processor.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.RetriesExhausted, 3), (third.Result, third.Attempt));
        var op = (await r.Queue.GetAsync(id))!;
        Assert.Equal((ProvisioningState.Failed, 3, "DirectoryUnavailable"), (op.State, op.Attempts, op.LastErrorCode));
        Assert.Equal(3, r.Executor.Calls.Count);
        Assert.Null(await r.Processor.ProcessNextAsync()); // esgotado: espera intervenção explícita
        Assert.Empty(r.Executor.ConfirmedEffects);
    }

    [PgFact]
    public async Task Falha_transitoria_seguida_de_sucesso()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        r.Executor.Script(id, ProvisioningExecutionResult.TransientFailure("Busy"), ProvisioningExecutionResult.ConfirmedSuccess());

        await r.Processor.ProcessNextAsync();
        await Task.Delay(1300);
        var done = (await r.Processor.ProcessNextAsync())!;

        Assert.Equal((ProcessingResult.Succeeded, 2), (done.Result, done.Attempt));
        Assert.Equal(1, r.Executor.ConfirmedEffects[id]);
    }

    [PgFact]
    public async Task Falha_definitiva_nao_e_repetida_e_bloqueia_as_posteriores_da_mesma_identidade()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var a = await NewPerson(lab);
        var b = await NewPerson(lab);
        var a2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(a.PersonId, a.Version, FullName: "Nome Segundo"))).Value;
        var idA = OpId(ProvisioningKind.CreateUser, a.PersonId, 1);
        r.Executor.Script(idA, ProvisioningExecutionResult.ConfirmedFailure("Rejected"));

        var outcomes = await r.Processor.ProcessAvailableAsync(10);

        Assert.Equal([(a.PersonId, ProcessingResult.Failed), (b.PersonId, ProcessingResult.Succeeded)], outcomes.Select(o => (o.PersonId, o.Result)));
        Assert.Equal(2, r.Executor.Calls.Count); // a UpdateUser de A não ultrapassou a CreateUser em falha
        Assert.Equal(ProvisioningState.Pending, (await r.Queue.GetAsync(OpId(ProvisioningKind.UpdateUser, a.PersonId, a2.Version)))!.State);

        // decisão explícita: reenfileirar a falha
        var failed = (await r.Queue.GetAsync(idA))!;
        await r.Queue.RequeueAsync(idA, failed.Version, TimeSpan.Zero);
        var rest = await r.Processor.ProcessAvailableAsync(10);
        Assert.Equal([ProvisioningKind.CreateUser, ProvisioningKind.UpdateUser], rest.Select(o => o.Kind));
    }

    [PgFact]
    public async Task Resultado_desconhecido_exige_reconciliacao_e_bloqueia_apenas_a_propria_identidade()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var a = await NewPerson(lab);
        var b = await NewPerson(lab);
        await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(a.PersonId, a.Version, FullName: "Nome Segundo"));
        var idA = OpId(ProvisioningKind.CreateUser, a.PersonId, 1);
        r.Executor.Script(idA, ProvisioningExecutionResult.OutcomeUnknown("Timeout"));

        var outcomes = await r.Processor.ProcessAvailableAsync(10);
        Assert.Equal([(a.PersonId, ProcessingResult.ReconciliationRequired), (b.PersonId, ProcessingResult.Succeeded)], outcomes.Select(o => (o.PersonId, o.Result)));
        var unknown = (await r.Queue.GetAsync(idA))!;
        Assert.Equal((ProvisioningState.ReconciliationRequired, "Timeout"), (unknown.State, unknown.LastErrorCode));

        // sem repetição automática, nem ao longo do tempo, nem com um novo processador
        await Task.Delay(300);
        Assert.Null(await r.Processor.ProcessNextAsync());
        Assert.Equal(2, r.Executor.Calls.Count);

        // reconciliação: NÃO aplicada → volta e é executada de novo; aí a UpdateUser segue em ordem
        await r.Queue.ResolveReconciliationAsync(idA, unknown.Version, ReconciliationOutcome.NotApplied);
        var after = await r.Processor.ProcessAvailableAsync(10);
        Assert.Equal([ProvisioningKind.CreateUser, ProvisioningKind.UpdateUser], after.Select(o => o.Kind));
        Assert.Equal(1, r.Executor.ConfirmedEffects[idA]);
    }

    [PgFact]
    public async Task Reconciliada_como_aplicada_conclui_sem_executar_de_novo()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        r.Executor.Script(id, ProvisioningExecutionResult.OutcomeUnknown("ConnectionLost"));
        await r.Processor.ProcessNextAsync();
        var op = (await r.Queue.GetAsync(id))!;

        await r.Queue.ResolveReconciliationAsync(id, op.Version, ReconciliationOutcome.Applied);

        Assert.Null(await r.Processor.ProcessNextAsync());
        Assert.Single(r.Executor.Calls);
        Assert.Equal(ProvisioningState.Succeeded, (await r.Queue.GetAsync(id))!.State);
    }

    [PgFact]
    public async Task Excecao_do_executor_vira_desconhecido_sem_persistir_a_mensagem()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        r.Executor.Script(id, (Func<ProvisioningWork, Task<ProvisioningExecutionResult>>)(_ => throw new InvalidOperationException("bind password=hunter2 cpf 52998224725")));

        var outcome = (await r.Processor.ProcessNextAsync())!;

        Assert.Equal((ProcessingResult.ReconciliationRequired, "ExecutorInterrupted"), (outcome.Result, outcome.Code));
        var dump = await lab.ScalarAsync<string>("SELECT string_agg(row_to_json(p)::text, ' ') FROM identity.provisioning_operations p");
        Assert.DoesNotContain("hunter2", dump);
        Assert.DoesNotContain("52998224725", dump);
        Assert.DoesNotContain("hunter2", string.Join(' ', r.Log.Events.Select(e => e.ToString())));
        Assert.Null(await r.Processor.ProcessNextAsync());
    }

    [PgFact]
    public async Task Codigo_livre_do_executor_e_substituido_por_codigo_generico()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        r.Executor.Script(OpId(ProvisioningKind.CreateUser, v.PersonId, 1), ProvisioningExecutionResult.ConfirmedFailure("falha com cpf 529.982.247-25 e senha"));

        var outcome = (await r.Processor.ProcessNextAsync())!;

        Assert.Equal("ExecutorError", outcome.Code);
        Assert.Equal("ExecutorError", (await r.Queue.GetAsync(outcome.OperationId))!.LastErrorCode);
    }

    [PgFact]
    public async Task Posse_vencida_durante_a_execucao_nao_gera_repeticao_automatica()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab, new ProvisioningProcessorOptions { Retry = FastPolicy, LeaseDuration = TimeSpan.FromMinutes(2) });
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        // o executor demora além da posse e termina com "falha transitória": após o vencimento isso NÃO prova ausência de efeito
        r.Executor.Script(id, (Func<ProvisioningWork, Task<ProvisioningExecutionResult>>)(_ =>
        {
            r.Clock.Advance(TimeSpan.FromMinutes(3));
            return Task.FromResult(ProvisioningExecutionResult.TransientFailure("Busy"));
        }));

        var outcome = (await r.Processor.ProcessNextAsync())!;

        Assert.Equal((ProcessingResult.ReconciliationRequired, "LeaseExpired"), (outcome.Result, outcome.Code));
        Assert.Equal(ProvisioningState.ReconciliationRequired, (await r.Queue.GetAsync(id))!.State);
        Assert.Null(await r.Processor.ProcessNextAsync());
        Assert.Single(r.Executor.Calls);
    }

    [PgFact]
    public async Task Sucesso_confirmado_depois_do_vencimento_mas_antes_da_recuperacao_e_aceito()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        r.Executor.Script(id, (Func<ProvisioningWork, Task<ProvisioningExecutionResult>>)(_ =>
        {
            r.Clock.Advance(TimeSpan.FromMinutes(3));
            return Task.FromResult(ProvisioningExecutionResult.ConfirmedSuccess());
        }));

        Assert.Equal(ProcessingResult.Succeeded, (await r.Processor.ProcessNextAsync())!.Result);
    }

    [PgFact]
    public async Task Posse_recuperada_enquanto_o_executor_trabalha_perde_a_gravacao_e_nao_repete()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab, new ProvisioningProcessorOptions { Retry = FastPolicy, LeaseDuration = TimeSpan.FromMilliseconds(300) });
        var v = await NewPerson(lab);
        var id = OpId(ProvisioningKind.CreateUser, v.PersonId, 1);
        r.Executor.Script(id, async _ =>
        {
            await Task.Delay(700);
            Assert.Equal(1, await r.Processor.RecoverExpiredAsync()); // outro processo recupera a posse vencida
            return ProvisioningExecutionResult.ConfirmedSuccess();
        });

        var outcome = (await r.Processor.ProcessNextAsync())!;

        Assert.Equal(ProcessingResult.LeaseLost, outcome.Result);
        var op = (await r.Queue.GetAsync(id))!;
        Assert.Equal((ProvisioningState.ReconciliationRequired, "LeaseExpired"), (op.State, op.LastErrorCode));
        Assert.Null(await r.Processor.ProcessNextAsync());
        Assert.Single(r.Executor.Calls); // sem repetição; a reconciliação decide
    }

    [PgFact]
    public async Task Posse_abandonada_e_recuperada_vai_para_reconciliacao()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        await NewPerson(lab);
        var lease = (await r.Queue.AcquireNextAsync(TimeSpan.FromMilliseconds(200)))!; // um processador que morreu
        await Task.Delay(500);

        Assert.Equal(1, await r.Processor.RecoverExpiredAsync());

        Assert.Equal(ProvisioningState.ReconciliationRequired, (await r.Queue.GetAsync(lease.Operation.OperationId))!.State);
        Assert.Null(await r.Processor.ProcessNextAsync());
        Assert.Empty(r.Executor.Calls);
    }

    [PgFact]
    public async Task Processadores_concorrentes_executam_cada_operacao_uma_vez_e_na_ordem_da_identidade()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var people = new List<IdentityView>();
        for (var i = 0; i < 6; i++)
        {
            var p = await NewPerson(lab);
            var p2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(p.PersonId, p.Version, FullName: "Nome Segundo"))).Value;
            await lab.Service.ActivateAsync(p.PersonId, p2.Version);
            people.Add(p);
        }

        r.Executor.Default = async _ =>
        {
            await Task.Delay(20);
            return ProvisioningExecutionResult.ConfirmedSuccess();
        };
        const int total = 18;
        var done = 0;
        var workers = Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            var deadline = DateTime.UtcNow.AddSeconds(30);
            while (Volatile.Read(ref done) < total && DateTime.UtcNow < deadline)
            {
                if (await r.Processor.ProcessNextAsync() is { } o) Interlocked.Add(ref done, o.Result == ProcessingResult.Succeeded ? 1 : 0);
                else await Task.Delay(10);
            }
        })).ToArray();
        await Task.WhenAll(workers);

        Assert.Equal(total, done);
        Assert.Equal(total, r.Executor.ConfirmedEffects.Count);
        Assert.All(r.Executor.ConfirmedEffects.Values, n => Assert.Equal(1, n)); // nenhum efeito duplicado
        foreach (var p in people)
            Assert.Equal([ProvisioningKind.CreateUser, ProvisioningKind.UpdateUser, ProvisioningKind.SetAccessState],
                r.Executor.Calls.Where(c => c.PersonId == p.PersonId).Select(c => c.Kind)); // ordem de chamada = ordem da identidade
        Assert.Equal(total, await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations WHERE state = 'Succeeded' AND attempts = 1"));
    }

    [PgFact]
    public async Task Operacoes_antigas_nao_sao_descartadas_e_CreateUser_nao_ativa_por_inferencia()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        var v2 = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Segundo"))).Value;
        var v3 = (await lab.Service.ActivateAsync(v1.PersonId, v2.Version)).Value;
        var v4 = (await lab.Service.DisableAsync(v1.PersonId, v3.Version)).Value;

        // a identidade já está Disabled (v4) quando a CreateUser (v1) roda: tudo executa, em ordem, e cada operação sabe se é a mais recente
        var outcomes = await r.Processor.ProcessAvailableAsync(10);

        Assert.All(outcomes, o => Assert.Equal(ProcessingResult.Succeeded, o.Result));
        Assert.Equal(
            [(ProvisioningKind.CreateUser, 1L, false, AccessState.Blocked), (ProvisioningKind.UpdateUser, 2L, false, null), (ProvisioningKind.SetAccessState, 3L, false, AccessState.Blocked), (ProvisioningKind.SetAccessState, 4L, true, AccessState.Blocked)],
            r.Executor.Calls.Select(c => (c.Kind, c.OperationIdentityVersion, c.IsLatest, c.DesiredAccess)));
        Assert.Equal(4, v4.Version);
        Assert.Equal(IdentityStatus.Disabled, (await lab.Service.GetAsync(v1.PersonId)).Value.Status);
    }

    [PgFact]
    public async Task CreateUser_de_identidade_ja_ativa_continua_bloqueada_e_a_liberacao_vem_de_SetAccessState()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var v1 = await NewPerson(lab);
        await lab.Service.ActivateAsync(v1.PersonId, v1.Version);

        await r.Processor.ProcessAvailableAsync(10);

        Assert.Equal(
            [(ProvisioningKind.CreateUser, AccessState.Blocked), (ProvisioningKind.SetAccessState, AccessState.Allowed)],
            r.Executor.Calls.Select(c => (c.Kind, c.DesiredAccess)));
    }

    [PgFact]
    public async Task Reinicio_do_processador_preserva_pendentes_desconhecidos_e_falhas()
    {
        await using var lab = await Lab.CreateAsync();
        var r1 = Build(lab);
        var a = await NewPerson(lab);
        var b = await NewPerson(lab);
        await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(a.PersonId, a.Version, FullName: "Nome Segundo"));
        r1.Executor.Script(OpId(ProvisioningKind.CreateUser, a.PersonId, 1), ProvisioningExecutionResult.OutcomeUnknown("Timeout"));
        await r1.Processor.ProcessNextAsync(); // A fica em reconciliação; B ainda Pending

        // "reinício": nova conexão, novos objetos, nenhum estado em memória
        await using var reopened = NpgsqlDataSource.Create(lab.ConnectionString);
        var executor2 = new FakeExecutor();
        var p2 = new ProvisioningProcessor(new ProvisioningStore(reopened), lab.Service, executor2, new ProvisioningProcessorOptions { Retry = FastPolicy });

        var outcomes = await p2.ProcessAvailableAsync(10);
        Assert.Equal([b.PersonId], outcomes.Select(o => o.PersonId)); // só B; A continua aguardando decisão
        Assert.Equal(ProvisioningState.ReconciliationRequired, (await new ProvisioningStore(reopened).GetAsync(OpId(ProvisioningKind.CreateUser, a.PersonId, 1)))!.State);
        Assert.Single(executor2.Calls);
    }

    [PgFact]
    public async Task Nenhum_cpf_ou_dado_pessoal_nos_registros_nem_nos_logs()
    {
        await using var lab = await Lab.CreateAsync();
        var r = Build(lab);
        var cmd = Data.Command(username: "sem.vazar", email: "Sem.Vazar@Example.TEST", cpf: "529.982.247-25");
        var v = (await lab.Service.CreateAsync(cmd)).Value;
        await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, v.Version, Cpf: "111.444.777-35"));
        r.Executor.Script(OpId(ProvisioningKind.CreateUser, v.PersonId, 1), ProvisioningExecutionResult.TransientFailure("Busy"));

        await r.Processor.ProcessNextAsync();
        await Task.Delay(1300);
        await r.Processor.ProcessAvailableAsync(10);

        var dump = await lab.ScalarAsync<string>("SELECT string_agg(row_to_json(p)::text, ' ') FROM identity.provisioning_operations p");
        var logs = string.Join(' ', r.Log.Events.Select(e => e.ToString()));
        Assert.NotEmpty(r.Log.Events);
        foreach (var s in new[] { "52998224725", "11144477735", "529.982", "sem.vazar", "example.test", cmd.FullName!, "senha", "password" })
        {
            Assert.DoesNotContain(s, dump, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(s, logs, StringComparison.OrdinalIgnoreCase);
        }

        // o executor recebe a identidade atual SEM nenhum campo de CPF
        Assert.DoesNotContain(typeof(IdentityView).GetProperties(), p => p.Name.Contains("Cpf", StringComparison.OrdinalIgnoreCase));
    }
}
