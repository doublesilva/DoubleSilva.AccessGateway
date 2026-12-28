using AccessGateway.Identity.Persistence;

namespace AccessGateway.Identity.Application.Provisioning;

/// <summary>Efeito de acesso pedido ao diretório. <c>CreateUser</c> pede SEMPRE <see cref="Blocked"/>: criar nunca ativa por inferência.</summary>
public enum AccessState
{
    Blocked,
    Allowed,
}

/// <summary>
/// O que o executor recebe: a operação (ids, tipo, versão da identidade que a originou) e a identidade ATUAL (sem CPF). Os dados vêm do
/// <c>PersonId</c> na hora da execução; a outbox nunca os guarda. <see cref="IsLatest"/> é falso quando já existem versões mais novas.
/// </summary>
public sealed record ProvisioningWork(
    Guid OperationId,
    Guid PersonId,
    ProvisioningKind Kind,
    long OperationIdentityVersion,
    int Attempt,
    ProvisioningIdentity Identity,
    AccessState? DesiredAccess)
{
    public bool IsLatest => Identity.Version == OperationIdentityVersion;

    /// <summary>Sem dados pessoais: só identificadores.</summary>
    public override string ToString() => $"ProvisioningWork({OperationId}, {Kind}, v{OperationIdentityVersion}, tentativa {Attempt})";
}

public enum ExecutionOutcome
{
    /// <summary>O efeito externo foi CONFIRMADO (lido de volta, não presumido).</summary>
    ConfirmedSuccess,

    /// <summary>Recusa definitiva e confirmada, sem efeito externo. Não é repetida sozinha.</summary>
    ConfirmedFailure,

    /// <summary>Falha comprovadamente transitória E sem efeito externo (ex.: não conseguiu nem conectar). Pode ser repetida com backoff.</summary>
    TransientFailure,

    /// <summary>Não se sabe se o efeito ocorreu (timeout, conexão perdida, resposta ambígua). Exige reconciliação antes de qualquer repetição.</summary>
    OutcomeUnknown,
}

/// <summary>Resultado do executor: um desfecho e um CÓDIGO curto. Nunca texto de exceção externa, dado pessoal ou segredo.</summary>
public sealed record ProvisioningExecutionResult
{
    private ProvisioningExecutionResult(ExecutionOutcome outcome, string code)
    {
        Outcome = outcome;
        Code = code;
    }

    public ExecutionOutcome Outcome { get; }

    public string Code { get; }

    public static ProvisioningExecutionResult ConfirmedSuccess() => new(ExecutionOutcome.ConfirmedSuccess, "Succeeded");

    public static ProvisioningExecutionResult ConfirmedFailure(string code) => new(ExecutionOutcome.ConfirmedFailure, code);

    public static ProvisioningExecutionResult TransientFailure(string code) => new(ExecutionOutcome.TransientFailure, code);

    public static ProvisioningExecutionResult OutcomeUnknown(string code) => new(ExecutionOutcome.OutcomeUnknown, code);
}

/// <summary>
/// Executa UMA operação contra o diretório. Independente de LLDAP. Deve ser idempotente por <see cref="ProvisioningWork.OperationId"/> quando
/// possível, mas o processador nunca assume isso: após <see cref="ExecutionOutcome.OutcomeUnknown"/> não há nova chamada sem reconciliação.
/// </summary>
public interface IProvisioningExecutor
{
    Task<ProvisioningExecutionResult> ExecuteAsync(ProvisioningWork work, CancellationToken cancellationToken);
}

/// <summary>Eventos de log SEM dados pessoais: apenas ids, tipo, tentativa e código.</summary>
public sealed record ProvisioningLogEvent(string Event, Guid OperationId, ProvisioningKind Kind, int Attempt, string? Code);

public interface IProvisioningLog
{
    void Write(ProvisioningLogEvent logEvent);
}

internal sealed class NullProvisioningLog : IProvisioningLog
{
    public void Write(ProvisioningLogEvent logEvent)
    {
    }
}

/// <summary>Fonte de jitter em [0,1). Injetável para testes determinísticos.</summary>
public interface IJitterSource
{
    double Next();
}

public sealed class RandomJitterSource : IJitterSource
{
    public double Next() => Random.Shared.NextDouble();
}

/// <summary>Política de tentativas: máximo de execuções, espera exponencial limitada e jitter proporcional.</summary>
public sealed record RetryPolicy
{
    public int MaxAttempts { get; init; } = 5;

    public TimeSpan InitialDelay { get; init; } = TimeSpan.FromSeconds(2);

    public double Multiplier { get; init; } = 2.0;

    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Fração (0..1) de variação para mais ou para menos: 0,2 = ±20%.</summary>
    public double JitterRatio { get; init; } = 0.2;

    public void Validate()
    {
        if (MaxAttempts < 1) throw new ArgumentOutOfRangeException(nameof(MaxAttempts));
        if (InitialDelay < TimeSpan.Zero || MaxDelay < InitialDelay) throw new ArgumentOutOfRangeException(nameof(MaxDelay));
        if (Multiplier < 1) throw new ArgumentOutOfRangeException(nameof(Multiplier));
        if (JitterRatio is < 0 or > 1) throw new ArgumentOutOfRangeException(nameof(JitterRatio));
    }

    /// <summary>Espera após a falha da tentativa <paramref name="attempt"/> (1 = primeira): inicial × multiplicador^(n−1), com jitter, limitada a <see cref="MaxDelay"/>.</summary>
    public TimeSpan DelayAfter(int attempt, IJitterSource jitter)
    {
        var exponential = InitialDelay.TotalSeconds * Math.Pow(Multiplier, Math.Max(0, attempt - 1));
        var capped = Math.Min(exponential, MaxDelay.TotalSeconds);
        var factor = 1 - JitterRatio + (2 * JitterRatio * jitter.Next());
        return TimeSpan.FromSeconds(Math.Min(capped * factor, MaxDelay.TotalSeconds));
    }
}

public sealed record ProvisioningProcessorOptions
{
    public RetryPolicy Retry { get; init; } = new();

    /// <summary>Duração da posse enquanto o executor trabalha.</summary>
    public TimeSpan LeaseDuration { get; init; } = TimeSpan.FromMinutes(2);
}

public enum ProcessingResult
{
    /// <summary>Efeito confirmado e operação concluída.</summary>
    Succeeded,

    /// <summary>Falha transitória sem efeito: voltou a Pending com espera (backoff).</summary>
    RetryScheduled,

    /// <summary>Falha transitória, mas as tentativas acabaram: fica Failed, aguardando intervenção.</summary>
    RetriesExhausted,

    /// <summary>Recusa definitiva confirmada: fica Failed, sem repetição automática.</summary>
    Failed,

    /// <summary>Resultado desconhecido (ou posse vencida): ReconciliationRequired.</summary>
    ReconciliationRequired,

    /// <summary>A posse já não era a nossa (foi recuperada): nada foi gravado por este processador.</summary>
    LeaseLost,
}

public sealed record ProcessingOutcome(Guid OperationId, Guid PersonId, ProvisioningKind Kind, int Attempt, ProcessingResult Result, string? Code, TimeSpan? RetryAfter);
