using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AccessGateway.Identity.Worker;

/// <summary>
/// Hospeda o ciclo de provisionamento. Desabilitado (padrão): só publica a saúde "Disabled"; o runtime (banco, LLDAP, processadores) NEM é criado.
/// Habilitado: ciclos limitados com pausa; a parada interrompe novas aquisições, dá um prazo à operação em andamento e só depois a cancela
/// (a escrita externa interrompida fica em reconciliação — nunca é marcada como sucesso).
/// </summary>
internal sealed class ProvisioningWorkerService(ProvisioningOptions options, Func<IWorkerRuntime> runtimeFactory, WorkerHealth health, ILogger<ProvisioningWorkerService> logger,
    IHostApplicationLifetime lifetime) : BackgroundService
{
    private bool _healthWriteFailureLogged;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await RunAsync(stoppingToken);
        }
        catch (OverPrivilegedRoleException e)
        {
            logger.LogCritical("fatal reason=over-privileged-database-role detail={Detail}", e.Message);
            Environment.ExitCode = 70;
            lifetime.StopApplication();
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            logger.LogCritical("fatal reason=startup-failure exception={ExceptionType}", e.GetType().Name); // sem mensagem: pode citar caminhos ou valores
            Environment.ExitCode = 78;
            lifetime.StopApplication();
        }
    }

    private async Task RunAsync(CancellationToken stoppingToken)
    {
        health.SetState(WorkerState.Starting);
        Publish();
        stoppingToken.Register(() =>
        {
            health.SetState(WorkerState.Stopping);
            Publish();
        });

        if (!options.Enabled)
        {
            health.SetState(WorkerState.Disabled);
            logger.LogInformation("worker disabled (Provisioning:Enabled=false): nenhuma operação será adquirida e nada será escrito no diretório");
            while (!stoppingToken.IsCancellationRequested)
            {
                Publish();
                if (!await DelayAsync(TimeSpan.FromSeconds(Math.Min(options.PollIntervalSeconds, 15)), stoppingToken)) break;
            }

            return;
        }

        await using var runtime = runtimeFactory();
        using var hardStop = new CancellationTokenSource();
        using var registration = stoppingToken.Register(() => hardStop.CancelAfter(TimeSpan.FromSeconds(options.ShutdownGraceSeconds)));
        logger.LogInformation("worker enabled batch={Batch} poll={Poll}s grace={Grace}s reconcile={Reconcile}", options.BatchSize, options.PollIntervalSeconds, options.ShutdownGraceSeconds, options.Reconcile);

        while (!stoppingToken.IsCancellationRequested)
        {
            health.CycleStarted();
            var result = await runtime.RunCycleAsync(stoppingToken, hardStop.Token);
            health.Record(result.Tally);
            if (result.Failure is { } failure) health.Failure(failure);
            else health.CycleSucceeded();
            logger.LogInformation("cycle processed={Processed} succeeded={Succeeded} retry={Retry} failed={Failed} reconciliation-required={Rr} reconciled={Reconciled} awaiting-decision={Awaiting} inconclusive={Still} failure={Failure}",
                result.Tally.Processed, result.Tally.Succeeded, result.Tally.RetryScheduled, result.Tally.Failed, result.Tally.ReconciliationRequired, result.Tally.Reconciled,
                result.Tally.AwaitingDecision, result.Tally.StillRequired, result.Failure?.ToString() ?? "-");
            Publish();
            if (!await DelayAsync(TimeSpan.FromSeconds(options.PollIntervalSeconds), stoppingToken)) break;
        }

        logger.LogInformation("worker stopping: nenhuma nova operação será adquirida");
    }

    private static async Task<bool> DelayAsync(TimeSpan delay, CancellationToken ct)
    {
        try
        {
            await Task.Delay(delay, ct);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    private void Publish()
    {
        try
        {
            HealthFile.Write(options.HealthFile, health.Snapshot());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (_healthWriteFailureLogged) return;
            _healthWriteFailureLogged = true;
            logger.LogWarning("health-file-write-failed exception={ExceptionType}", e.GetType().Name);
        }
    }
}
