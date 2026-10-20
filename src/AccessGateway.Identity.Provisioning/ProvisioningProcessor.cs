using System.Text.RegularExpressions;
using AccessGateway.Identity.Persistence;

namespace AccessGateway.Identity.Application.Provisioning;

/// <summary>
/// Processa operações da outbox, uma por chamada (sem timer, sem polling, sem serviço hospedado). Adquire pela posse exclusiva do
/// <see cref="ProvisioningStore"/> (ordem por identidade e bloqueio por falha/reconciliação já garantidos lá), carrega a identidade ATUAL, chama o
/// executor e registra o desfecho. Regras:
/// <list type="bullet">
/// <item>só <see cref="ExecutionOutcome.ConfirmedSuccess"/> conclui;</item>
/// <item>só <see cref="ExecutionOutcome.TransientFailure"/> (sem efeito externo) é repetida, com backoff e limite;</item>
/// <item><see cref="ExecutionOutcome.OutcomeUnknown"/>, exceção do executor, cancelamento ou posse vencida durante a execução ⇒ ReconciliationRequired, nunca repetição;</item>
/// <item>operações antigas NÃO são descartadas por existir versão mais nova: a ordem é preservada e o executor sabe se a operação é a mais recente.</item>
/// </list>
/// </summary>
public sealed partial class ProvisioningProcessor
{
    private readonly ProvisioningStore _store;
    private readonly IProvisioningIdentityReader _identities;
    private readonly IProvisioningExecutor _executor;
    private readonly ProvisioningProcessorOptions _options;
    private readonly TimeProvider _clock;
    private readonly IJitterSource _jitter;
    private readonly IProvisioningLog _log;

    public ProvisioningProcessor(ProvisioningStore store, IProvisioningIdentityReader identities, IProvisioningExecutor executor,
        ProvisioningProcessorOptions? options = null, TimeProvider? clock = null, IJitterSource? jitter = null, IProvisioningLog? log = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _identities = identities ?? throw new ArgumentNullException(nameof(identities));
        _executor = executor ?? throw new ArgumentNullException(nameof(executor));
        _options = options ?? new ProvisioningProcessorOptions();
        _options.Retry.Validate();
        if (_options.LeaseDuration <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options));
        _clock = clock ?? TimeProvider.System;
        _jitter = jitter ?? new RandomJitterSource();
        _log = log ?? new NullProvisioningLog();
    }

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9_.-]{0,63}$")]
    private static partial Regex CodePattern();

    /// <summary>Move para reconciliação as operações cuja posse venceu (nunca para Pending).</summary>
    public async Task<int> RecoverExpiredAsync(CancellationToken cancellationToken = default)
    {
        var recovered = await _store.RecoverExpiredAsync(cancellationToken);
        foreach (var op in recovered) _log.Write(new ProvisioningLogEvent("lease-expired", op.OperationId, op.Kind, op.Attempts, "LeaseExpired"));
        return recovered.Count;
    }

    /// <summary>Processa até <paramref name="maxOperations"/> operações executáveis; para quando não houver mais nenhuma.</summary>
    public async Task<IReadOnlyList<ProcessingOutcome>> ProcessAvailableAsync(int maxOperations, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxOperations, 1);
        var list = new List<ProcessingOutcome>();
        while (list.Count < maxOperations && await ProcessNextAsync(cancellationToken) is { } outcome) list.Add(outcome);
        return list;
    }

    /// <summary>Adquire e processa a próxima operação executável. <c>null</c> se não houver nenhuma.</summary>
    public async Task<ProcessingOutcome?> ProcessNextAsync(CancellationToken cancellationToken = default)
    {
        var lease = await _store.AcquireNextAsync(_options.LeaseDuration, cancellationToken);
        if (lease is null) return null;
        var op = lease.Operation;

        // 1) dados atuais pelo PersonId. Falha de LEITURA acontece antes de qualquer efeito externo ⇒ é transitória.
        ProvisioningIdentity? identity = null;
        string? readFailure = null;
        try
        {
            identity = await _identities.GetAsync(op.PersonId, cancellationToken);
            if (identity is null) readFailure = "IdentityNotFound"; // ausência confirmada pela leitura; falha de leitura é exceção e vira IdentityReadFailed
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            readFailure = "IdentityReadFailed";
        }
        catch (OperationCanceledException)
        {
            readFailure = "IdentityReadFailed"; // ainda sem efeito externo; vira repetição com backoff
        }

        if (identity is null)
        {
            var result = readFailure == "IdentityNotFound" ? ProvisioningExecutionResult.ConfirmedFailure(readFailure) : ProvisioningExecutionResult.TransientFailure(readFailure!);
            return await RecordAsync(lease, result, cancellationToken);
        }

        // 2) execução. O que o executor faz fora daqui é desconhecido até que ele confirme.
        var work = new ProvisioningWork(op.OperationId, op.PersonId, op.Kind, op.IdentityVersion, op.Attempts, identity, DesiredAccess(op.Kind, identity.Status));
        _log.Write(new ProvisioningLogEvent("executing", op.OperationId, op.Kind, op.Attempts, null));
        ProvisioningExecutionResult executed;
        try
        {
            executed = await _executor.ExecuteAsync(work, cancellationToken);
        }
        catch (Exception)
        {
            executed = ProvisioningExecutionResult.OutcomeUnknown("ExecutorInterrupted"); // a mensagem da exceção NUNCA é persistida nem registrada
        }

        // 3) posse vencida durante a execução: só um sucesso CONFIRMADO vale; qualquer outra coisa é desconhecida (outro ator pode ter agido).
        var expiry = lease.Operation.LeaseExpiresAt;
        if (executed.Outcome != ExecutionOutcome.ConfirmedSuccess && expiry is { } e1 && _clock.GetUtcNow() >= e1)
            executed = ProvisioningExecutionResult.OutcomeUnknown("LeaseExpired");

        return await RecordAsync(lease, executed, CancellationToken.None);
    }

    /// <summary>CreateUser sempre bloqueado; UpdateUser não mexe em acesso; SetAccessState reflete o status ATUAL (só Active libera).</summary>
    internal static AccessState? DesiredAccess(ProvisioningKind kind, IdentityStatus status) => kind switch
    {
        ProvisioningKind.CreateUser => AccessState.Blocked,
        ProvisioningKind.UpdateUser => null,
        ProvisioningKind.SetAccessState => status == IdentityStatus.Active ? AccessState.Allowed : AccessState.Blocked,
        _ => AccessState.Blocked,
    };

    private async Task<ProcessingOutcome> RecordAsync(ProvisioningLease lease, ProvisioningExecutionResult result, CancellationToken ct)
    {
        var op = lease.Operation;
        var code = CodePattern().IsMatch(result.Code ?? "") ? result.Code! : "ExecutorError"; // só códigos curtos; nada de texto livre
        ProcessingOutcome Done(ProcessingResult r, TimeSpan? retry = null) => new(op.OperationId, op.PersonId, op.Kind, op.Attempts, r, code, retry);

        switch (result.Outcome)
        {
            case ExecutionOutcome.ConfirmedSuccess:
            {
                var done = await _store.CompleteAsync(lease, ct);
                return Logged(done.Succeeded ? Done(ProcessingResult.Succeeded) : Done(ProcessingResult.LeaseLost), "completed");
            }

            case ExecutionOutcome.OutcomeUnknown:
            {
                var marked = await _store.MarkUnknownAsync(lease, code, ct);
                return Logged(marked.Succeeded ? Done(ProcessingResult.ReconciliationRequired) : Done(ProcessingResult.LeaseLost), "unknown");
            }

            case ExecutionOutcome.ConfirmedFailure:
            {
                var failed = await _store.FailAsync(lease, code, TimeSpan.Zero, ct);
                return Logged(failed.Succeeded ? Done(ProcessingResult.Failed) : Done(ProcessingResult.LeaseLost), "failed");
            }

            case ExecutionOutcome.TransientFailure:
            {
                var delay = _options.Retry.DelayAfter(op.Attempts, _jitter);
                var failed = await _store.FailAsync(lease, code, delay, ct);
                if (!failed.Succeeded) return Logged(Done(ProcessingResult.LeaseLost), "lease-lost");
                if (op.Attempts >= _options.Retry.MaxAttempts) return Logged(Done(ProcessingResult.RetriesExhausted), "retries-exhausted"); // fica Failed
                // Failed → Pending com a espera; se isto falhar, a operação permanece Failed (seguro: nada é repetido sem decisão)
                var requeued = await _store.RequeueAsync(op.OperationId, failed.Value.Version, delay, ct);
                return Logged(requeued.Succeeded ? Done(ProcessingResult.RetryScheduled, delay) : Done(ProcessingResult.Failed), "retry-scheduled");
            }

            default:
                throw new InvalidOperationException("Desfecho desconhecido do executor.");
        }
    }

    private ProcessingOutcome Logged(ProcessingOutcome outcome, string evt)
    {
        _log.Write(new ProvisioningLogEvent(evt, outcome.OperationId, outcome.Kind, outcome.Attempt, outcome.Code));
        return outcome;
    }
}
