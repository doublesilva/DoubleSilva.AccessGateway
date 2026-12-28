using System.Text.Json;
using System.Text.Json.Serialization;

namespace AccessGateway.Identity.Worker;

public enum WorkerState
{
    Starting,

    /// <summary>Desligado por configuração (estado normal e saudável): nada é adquirido nem escrito no diretório.</summary>
    Disabled,

    Running,

    /// <summary>Habilitado, mas a infraestrutura falha (credencial, TLS, conexão, banco): nenhum ciclo de processamento foi executado.</summary>
    Degraded,

    Stopping,
}

/// <summary>Categoria sanitizada de falha de infraestrutura. Nunca carrega texto de exceção.</summary>
public enum FailureKind
{
    LldapAuth,
    LldapTls,
    LldapConnection,
    DbAuth,
    DbPrivilege,
    DbConnection,
    Unexpected,
}

/// <summary>Sinais do worker (JSON sem dados pessoais, segredos ou texto de exceção). Gravados atomicamente em tmpfs; lidos por <c>--healthcheck</c>. Não existe porta HTTP.</summary>
public sealed record HealthSnapshot
{
    public int Schema { get; init; } = 1;

    public DateTimeOffset UpdatedUtc { get; init; }

    public bool Enabled { get; init; }

    public string State { get; init; } = nameof(WorkerState.Starting);

    public DateTimeOffset StartedUtc { get; init; }

    public DateTimeOffset? LastCycleUtc { get; init; }

    public DateTimeOffset? LastSuccessfulCycleUtc { get; init; }

    public int StaleAfterSeconds { get; init; }

    public int StallSeconds { get; init; }

    /// <summary>Habilitado e sem ciclo concluído com sucesso há <see cref="StallSeconds"/>.</summary>
    public bool NoProgress { get; init; }

    public long Cycles { get; init; }

    public long SkippedCycles { get; init; }

    public long Processed { get; init; }

    public long Succeeded { get; init; }

    public long RetryScheduled { get; init; }

    public long Failed { get; init; }

    public long RetriesExhausted { get; init; }

    /// <summary>Operações que passaram a exigir reconciliação (resultado desconhecido) neste processo.</summary>
    public long ReconciliationRequired { get; init; }

    public long LeaseLost { get; init; }

    /// <summary>Operações concluídas pela reconciliação (efeito provado no diretório).</summary>
    public long Reconciled { get; init; }

    /// <summary>Reconciliadas como NotApplied: aguardam decisão EXPLÍCITA de reenfileirar (o worker nunca decide).</summary>
    public long AwaitingDecision { get; init; }

    /// <summary>Reconciliações inconclusivas: exigem intervenção.</summary>
    public long StillRequired { get; init; }

    public long AuthFailures { get; init; }

    public long TlsFailures { get; init; }

    public long ConnectionFailures { get; init; }

    public long DatabaseFailures { get; init; }

    public string? LastErrorCode { get; init; }
}

/// <summary>Contadores e estado do worker (thread-safe).</summary>
public sealed class WorkerHealth(TimeProvider clock, bool enabled, int pollSeconds, int stallSeconds)
{
    private readonly object _gate = new();
    private readonly DateTimeOffset _started = clock.GetUtcNow();
    private WorkerState _state = WorkerState.Starting;
    private DateTimeOffset? _lastCycle;
    private DateTimeOffset? _lastSuccess;
    private long _cycles, _skipped, _processed, _succeeded, _retry, _failed, _exhausted, _rr, _leaseLost, _reconciled, _awaiting, _still, _auth, _tls, _conn, _db;
    private string? _lastError;

    public WorkerState State
    {
        get { lock (_gate) return _state; }
    }

    public void SetState(WorkerState state)
    {
        lock (_gate) _state = state;
    }

    public void CycleStarted()
    {
        lock (_gate)
        {
            _cycles++;
            _lastCycle = clock.GetUtcNow();
        }
    }

    /// <summary>Ciclo concluído sem falha de infraestrutura (mesmo sem trabalho).</summary>
    public void CycleSucceeded()
    {
        lock (_gate)
        {
            _lastSuccess = clock.GetUtcNow();
            if (_state is WorkerState.Degraded or WorkerState.Starting) _state = WorkerState.Running;
            _lastError = null;
        }
    }

    public void Failure(FailureKind kind)
    {
        lock (_gate)
        {
            _skipped++;
            _state = _state == WorkerState.Stopping ? WorkerState.Stopping : WorkerState.Degraded;
            _lastError = kind.ToString();
            switch (kind)
            {
                case FailureKind.LldapAuth: _auth++; break;
                case FailureKind.LldapTls: _tls++; break;
                case FailureKind.LldapConnection: _conn++; break;
                default: _db++; break;
            }
        }
    }

    public void Record(ProcessingTally t)
    {
        lock (_gate)
        {
            _processed += t.Processed;
            _succeeded += t.Succeeded;
            _retry += t.RetryScheduled;
            _failed += t.Failed;
            _exhausted += t.RetriesExhausted;
            _rr += t.ReconciliationRequired;
            _leaseLost += t.LeaseLost;
            _reconciled += t.Reconciled;
            if (t.ReconcileRan) _awaiting = t.AwaitingDecision; // medidor: o que está aguardando decisão AGORA
            if (t.ReconcileRan) _still = t.StillRequired;
        }
    }

    public HealthSnapshot Snapshot()
    {
        lock (_gate)
        {
            var now = clock.GetUtcNow();
            var basis = _lastSuccess ?? _started;
            return new HealthSnapshot
            {
                UpdatedUtc = now,
                Enabled = enabled,
                State = _state.ToString(),
                StartedUtc = _started,
                LastCycleUtc = _lastCycle,
                LastSuccessfulCycleUtc = _lastSuccess,
                StaleAfterSeconds = StaleAfter(pollSeconds),
                StallSeconds = stallSeconds,
                NoProgress = enabled && (now - basis).TotalSeconds >= stallSeconds,
                Cycles = _cycles,
                SkippedCycles = _skipped,
                Processed = _processed,
                Succeeded = _succeeded,
                RetryScheduled = _retry,
                Failed = _failed,
                RetriesExhausted = _exhausted,
                ReconciliationRequired = _rr,
                LeaseLost = _leaseLost,
                Reconciled = _reconciled,
                AwaitingDecision = _awaiting,
                StillRequired = _still,
                AuthFailures = _auth,
                TlsFailures = _tls,
                ConnectionFailures = _conn,
                DatabaseFailures = _db,
                LastErrorCode = _lastError,
            };
        }
    }

    /// <summary>Idade máxima aceitável do arquivo de saúde.</summary>
    public static int StaleAfter(int pollSeconds) => Math.Max(120, (3 * pollSeconds) + 60);
}

/// <summary>Gravação atômica e avaliação do arquivo de saúde.</summary>
public static class HealthFile
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false, PropertyNamingPolicy = JsonNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.Never };

    public static void Write(string path, HealthSnapshot snapshot)
    {
        var dir = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(dir);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(snapshot, Json));
        File.Move(tmp, path, overwrite: true);
    }

    public static HealthSnapshot? Read(string path)
    {
        try
        {
            return JsonSerializer.Deserialize<HealthSnapshot>(File.ReadAllText(path), Json);
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Saudável: arquivo recente e legível, estado Disabled ou Running, sem "sem progresso". Degraded, Stopping, atrasado ou ilegível ⇒ não saudável.</summary>
    public static (bool Healthy, string Reason) Evaluate(HealthSnapshot? s, DateTimeOffset now)
    {
        if (s is null) return (false, "arquivo de saúde ausente ou ilegível");
        if ((now - s.UpdatedUtc).TotalSeconds > s.StaleAfterSeconds) return (false, "arquivo de saúde desatualizado");
        if (s.State == nameof(WorkerState.Degraded)) return (false, $"degradado ({s.LastErrorCode ?? "infraestrutura"})");
        if (s.State is nameof(WorkerState.Starting) or nameof(WorkerState.Stopping)) return (s.State == nameof(WorkerState.Starting) && (now - s.StartedUtc).TotalSeconds < 120, s.State);
        if (s.NoProgress) return (false, "sem progresso");
        return (true, s.State);
    }
}
