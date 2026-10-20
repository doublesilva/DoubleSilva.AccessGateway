using AccessGateway.Identity.Persistence;

namespace AccessGateway.Identity.Application.Provisioning;

/// <summary>O que a leitura do diretório provou sobre a conta ligada à pessoa. A busca é pelo vínculo com o <c>PersonId</c>, nunca só pelo username.</summary>
public enum DirectoryAccountState
{
    /// <summary>Ausência COMPROVADA: a consulta funcionou e não há conta ligada a esta pessoa nem ocupando o username.</summary>
    Absent,

    /// <summary>Existe conta ligada a esta pessoa (pelo vínculo gravado pelo gateway).</summary>
    LinkedToPerson,

    /// <summary>O username existe, mas SEM vínculo com esta pessoa (outra conta, ou conta sem marca do gateway). Nunca é prova de criação.</summary>
    ConflictingAccount,

    /// <summary>Mais de uma conta candidata ou evidência contraditória.</summary>
    Ambiguous,

    /// <summary>Diretório indisponível ou leitura incompleta. Não é ausência.</summary>
    Unavailable,
}

/// <summary>Evidência lida (somente leitura). Sem dados pessoais: o leitor compara o perfil e devolve apenas se confere.</summary>
/// <param name="Account">Estado da conta.</param>
/// <param name="Access">Acesso observado (bloqueado/liberado), se a conta foi lida.</param>
/// <param name="AppliedIdentityVersion">Marca gravada junto com cada escrita do gateway: maior versão da identidade já refletida na conta. Evidência HISTÓRICA; <c>null</c> se não existe.</param>
/// <param name="ProfileMatches">Se o perfil observado confere com o perfil ATUAL informado na consulta; <c>null</c> se não pôde comparar.</param>
public sealed record DirectoryObservation(DirectoryAccountState Account, AccessState? Access = null, long? AppliedIdentityVersion = null, bool? ProfileMatches = null);

/// <summary>Consulta ao diretório: a identidade ATUAL (para comparar o perfil e reconhecer conflito de username) e o tipo de operação investigada.</summary>
public sealed record DirectoryLookup(Guid PersonId, ProvisioningKind Kind, ProvisioningIdentity Identity)
{
    public override string ToString() => $"DirectoryLookup({PersonId}, {Kind})";
}

/// <summary>Leitor do diretório: SOMENTE LEITURA. Não há nenhum método de escrita neste contrato, e não depende de LLDAP.</summary>
public interface IDirectoryReader
{
    Task<DirectoryObservation> ReadAsync(DirectoryLookup lookup, CancellationToken cancellationToken);
}

public enum ReconciliationDecision
{
    Applied,
    NotApplied,
    Inconclusive,
}

public enum ReconciliationResult
{
    /// <summary>Applied com evidência suficiente: a operação foi concluída (Succeeded).</summary>
    Concluded,

    /// <summary>NotApplied comprovado: a operação segue em ReconciliationRequired até a decisão EXPLÍCITA de reenfileirar.</summary>
    AwaitingRequeueDecision,

    /// <summary>Evidência insuficiente: continua em ReconciliationRequired, bloqueando as posteriores. Exige intervenção.</summary>
    StillRequired,

    /// <summary>Outro ator já decidiu ou alterou a operação (versão/estado mudou): nada foi gravado por este processador.</summary>
    AlreadyDecided,
}

/// <summary>Resultado de uma reconciliação. <see cref="Version"/> é a versão da operação avaliada (base da decisão explícita de reenfileirar).</summary>
public sealed record ReconciliationReport(Guid OperationId, Guid PersonId, ProvisioningKind Kind, ReconciliationDecision Decision, ReconciliationResult Result, string Code, long Version);

public sealed record ReconciliationOptions
{
    /// <summary>Tempo máximo da leitura do diretório; estourar é <c>Inconclusive</c>, nunca <c>NotApplied</c>.</summary>
    public TimeSpan ReadTimeout { get; init; } = TimeSpan.FromSeconds(10);
}

/// <summary>Critérios de evidência. Função pura: nenhuma entrada de fora além da operação, da identidade atual e da observação.</summary>
internal static class ReconciliationEvidence
{
    public static (ReconciliationDecision Decision, string Code) Assess(ProvisioningOperation op, ProvisioningIdentity identity, DirectoryObservation obs)
    {
        static (ReconciliationDecision, string) Inconclusive(string code) => (ReconciliationDecision.Inconclusive, code);

        switch (obs.Account)
        {
            case DirectoryAccountState.Unavailable: return Inconclusive("DirectoryUnavailable");
            case DirectoryAccountState.Ambiguous: return Inconclusive("AmbiguousEvidence");
            case DirectoryAccountState.ConflictingAccount: return Inconclusive("UsernameWithoutLink"); // username existente NÃO prova nada
        }

        var latest = identity.Version == op.IdentityVersion;

        if (op.Kind == ProvisioningKind.CreateUser)
        {
            if (obs.Account == DirectoryAccountState.Absent) return (ReconciliationDecision.NotApplied, "AccountAbsent");
            // conta ligada à pessoa ⇒ a criação ocorreu; o acesso inicial TEM de ser bloqueado, senão há anomalia a investigar
            return obs.Access switch
            {
                AccessState.Blocked => (ReconciliationDecision.Applied, "AccountLinkedBlocked"),
                AccessState.Allowed => Inconclusive("UnexpectedAccess"),
                _ => Inconclusive("AccessUnreadable"),
            };
        }

        // UpdateUser e SetAccessState pressupõem a conta criada por uma operação anterior (a fila garante a ordem): ausência é anomalia, não "não aplicada".
        if (obs.Account == DirectoryAccountState.Absent) return Inconclusive("AccountMissing");

        // 1) evidência histórica: a marca de versão vale para versões antigas ou novas
        if (obs.AppliedIdentityVersion is { } applied)
            return applied >= op.IdentityVersion ? (ReconciliationDecision.Applied, "VersionMarkerReached") : (ReconciliationDecision.NotApplied, "VersionMarkerBehind");

        // 2) sem marca, o estado atual só é evidência para a operação MAIS RECENTE; versões posteriores impedem usar os dados atuais como prova do passado
        if (!latest) return Inconclusive("NoHistoricalEvidence");

        if (op.Kind == ProvisioningKind.UpdateUser)
            return obs.ProfileMatches switch
            {
                true => (ReconciliationDecision.Applied, "ProfileMatches"),
                false => (ReconciliationDecision.NotApplied, "ProfileDiffers"),
                _ => Inconclusive("ProfileUnreadable"),
            };

        // SetAccessState (mais recente, sem marca)
        if (obs.Access is not { } access) return Inconclusive("AccessUnreadable");
        var desired = ProvisioningProcessor.DesiredAccess(ProvisioningKind.SetAccessState, identity.Status)!.Value;
        if (access != desired) return (ReconciliationDecision.NotApplied, "AccessDiffers");
        // coincidir só prova o efeito quando o estado não poderia existir sem a operação: "liberado" nunca é o estado inicial; "bloqueado" é.
        return desired == AccessState.Allowed ? (ReconciliationDecision.Applied, "AccessAllowedObserved") : Inconclusive("BlockedMatchesInitialState");
    }
}

/// <summary>
/// Apura o resultado de operações em <c>ReconciliationRequired</c> lendo o diretório (somente leitura) e registra a decisão pelas transições existentes
/// da outbox: <c>Applied</c> → Succeeded; <c>NotApplied</c> → só com decisão explícita (<see cref="RequeueAsync"/>) volta a Pending;
/// <c>Inconclusive</c> → nada muda (continua bloqueando as posteriores). Sem timer, sem polling, sem escrita no diretório, sem alterar o status de negócio.
/// </summary>
public sealed class ReconciliationProcessor
{
    private readonly ProvisioningStore _store;
    private readonly IProvisioningIdentityReader _identities;
    private readonly IDirectoryReader _reader;
    private readonly ReconciliationOptions _options;
    private readonly IProvisioningLog _log;

    public ReconciliationProcessor(ProvisioningStore store, IProvisioningIdentityReader identities, IDirectoryReader reader, ReconciliationOptions? options = null, IProvisioningLog? log = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _identities = identities ?? throw new ArgumentNullException(nameof(identities));
        _reader = reader ?? throw new ArgumentNullException(nameof(reader));
        _options = options ?? new ReconciliationOptions();
        if (_options.ReadTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options));
        _log = log ?? new NullProvisioningLog();
    }

    /// <summary>Reconcilia, em ordem de <c>sequence</c>, a próxima operação em reconciliação de cada pessoa (no máximo <paramref name="maxOperations"/>).</summary>
    public async Task<IReadOnlyList<ReconciliationReport>> ReconcileAllAsync(int maxOperations, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxOperations, 1);
        var pending = await _store.ListByStateAsync(ProvisioningState.ReconciliationRequired, 1000, cancellationToken);
        var outcomes = new List<ReconciliationReport>();
        var seen = new HashSet<Guid>();
        foreach (var op in pending.OrderBy(o => o.Sequence))
        {
            if (outcomes.Count >= maxOperations) break;
            if (!seen.Add(op.PersonId)) continue; // uma por identidade: a seguinte só depois de decidir esta
            outcomes.Add(await ReconcileAsync(op.OperationId, cancellationToken));
        }

        return outcomes;
    }

    /// <summary>Reconcilia UMA operação. Duas execuções concorrentes sobre a mesma operação resultam em uma única decisão gravada (a outra vê <see cref="ReconciliationResult.AlreadyDecided"/>).</summary>
    public async Task<ReconciliationReport> ReconcileAsync(Guid operationId, CancellationToken cancellationToken = default)
    {
        var op = await _store.GetAsync(operationId, cancellationToken);
        if (op is null) throw new ArgumentException("Operação inexistente.", nameof(operationId));
        ReconciliationReport Make(ReconciliationDecision d, ReconciliationResult r, string code) => Logged(new(op.OperationId, op.PersonId, op.Kind, d, r, code, op.Version));
        if (op.State != ProvisioningState.ReconciliationRequired) return Make(ReconciliationDecision.Inconclusive, ReconciliationResult.AlreadyDecided, "NotInReconciliation");

        // identidade ATUAL pelo PersonId (leitura, sem CPF)
        ProvisioningIdentity? current;
        try
        {
            current = await _identities.GetAsync(op.PersonId, cancellationToken);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return Make(ReconciliationDecision.Inconclusive, ReconciliationResult.StillRequired, "IdentityReadFailed");
        }

        if (current is null) return Make(ReconciliationDecision.Inconclusive, ReconciliationResult.StillRequired, "IdentityNotFound"); // sem a identidade não há como avaliar o efeito
        var identity = current;

        // leitura do diretório: qualquer falha, exceção ou estouro de tempo é INCONCLUSIVO (nunca NotApplied); a mensagem da exceção é descartada
        DirectoryObservation obs;
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            timeout.CancelAfter(_options.ReadTimeout);
            try
            {
                obs = await _reader.ReadAsync(new DirectoryLookup(op.PersonId, op.Kind, identity), timeout.Token);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                return Make(ReconciliationDecision.Inconclusive, ReconciliationResult.StillRequired, "ReaderTimeout");
            }
            catch (Exception)
            {
                return Make(ReconciliationDecision.Inconclusive, ReconciliationResult.StillRequired, "ReaderFailed");
            }
        }

        if (obs is null) return Make(ReconciliationDecision.Inconclusive, ReconciliationResult.StillRequired, "ReaderFailed");
        var (decision, code) = ReconciliationEvidence.Assess(op, identity, obs);

        switch (decision)
        {
            case ReconciliationDecision.Applied:
            {
                var resolved = await _store.ResolveReconciliationAsync(op.OperationId, op.Version, ReconciliationOutcome.Applied, cancellationToken);
                return Make(decision, resolved.Succeeded ? ReconciliationResult.Concluded : ReconciliationResult.AlreadyDecided, resolved.Succeeded ? code : "OperationChanged");
            }

            case ReconciliationDecision.NotApplied:
                // não reenfileira sozinho: a repetição de uma escrita é decisão explícita
                return Make(decision, ReconciliationResult.AwaitingRequeueDecision, code);

            default:
                return Make(decision, ReconciliationResult.StillRequired, code);
        }
    }

    /// <summary>Decisão EXPLÍCITA de repetir uma operação avaliada como <c>NotApplied</c>: ReconciliationRequired → Pending. Falha se a operação mudou desde a avaliação.</summary>
    public async Task<bool> RequeueAsync(ReconciliationReport assessed, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(assessed);
        if (assessed.Decision != ReconciliationDecision.NotApplied || assessed.Result != ReconciliationResult.AwaitingRequeueDecision)
            throw new InvalidOperationException("Só uma avaliação NotApplied pode ser reenfileirada.");
        var resolved = await _store.ResolveReconciliationAsync(assessed.OperationId, assessed.Version, ReconciliationOutcome.NotApplied, cancellationToken);
        _log.Write(new ProvisioningLogEvent(resolved.Succeeded ? "reconciliation-requeued" : "reconciliation-requeue-refused", assessed.OperationId, assessed.Kind, 0, resolved.Succeeded ? null : resolved.Error.ToString()));
        return resolved.Succeeded;
    }

    private ReconciliationReport Logged(ReconciliationReport outcome)
    {
        _log.Write(new ProvisioningLogEvent("reconciliation-" + outcome.Result, outcome.OperationId, outcome.Kind, 0, outcome.Code));
        return outcome;
    }
}
