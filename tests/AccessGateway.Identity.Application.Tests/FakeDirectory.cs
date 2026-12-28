using AccessGateway.Identity.Application.Provisioning;

namespace AccessGateway.Identity.Application.Tests;

public enum FaultKind
{
    /// <summary>A chamada nem chegou ao diretório (nada da etapa foi escrito).</summary>
    NotSent,

    /// <summary>Timeout sem efeito: o chamador não sabe, mas a etapa NÃO foi escrita.</summary>
    TimeoutNotApplied,

    /// <summary>A etapa foi escrita, mas a resposta se perdeu.</summary>
    ResponseLost,
}

internal sealed class DirectoryFaultException(string step, FaultKind kind) : Exception($"falha simulada em {step}")
{
    public string Step { get; } = step;

    public FaultKind Kind { get; } = kind;
}

internal sealed class FakeAccount
{
    public required string Username { get; set; }

    public Guid? PersonId { get; set; }

    public bool Technical { get; set; }

    public string FullName { get; set; } = "";

    public string Email { get; set; } = "";

    public string? Phone { get; set; }

    public bool Blocked { get; set; }

    public long? ProfileVersion { get; set; }

    public long? ProfileApplying { get; set; }

    public long? AccessVersion { get; set; }

    public long? AccessApplying { get; set; }

    public FakeAccount Clone() => (FakeAccount)MemberwiseClone();
}

/// <summary>Diretório em memória COMPARTILHADO pelo escritor e pelo leitor falsos. Sem transação entre etapas: cada etapa é atômica, o conjunto não é.</summary>
internal sealed class InMemoryDirectory
{
    private readonly object _gate = new();
    private readonly Dictionary<string, FakeAccount> _accounts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (FaultKind Kind, int Remaining)> _faults = [];

    public List<string> StepLog { get; } = [];

    public int WriteCalls;

    public void AddTechnical(string username) => _accounts[username] = new FakeAccount { Username = username, Technical = true, Blocked = false };

    public void Fail(string step, FaultKind kind, int times = 1) { lock (_gate) _faults[step] = (kind, times); }

    public IReadOnlyList<FakeAccount> Snapshot() { lock (_gate) return [.. _accounts.Values.Select(a => a.Clone())]; }

    public FakeAccount? ByPerson(Guid personId) { lock (_gate) return _accounts.Values.FirstOrDefault(a => a.PersonId == personId)?.Clone(); }

    public FakeAccount? ByUsername(string username) { lock (_gate) return _accounts.TryGetValue(username, out var a) ? a.Clone() : null; }

    /// <summary>Executa uma etapa (atômica). As falhas simuladas entram antes ou depois dela.</summary>
    internal void Step(string step, Action<Dictionary<string, FakeAccount>> action)
    {
        lock (_gate)
        {
            var fault = _faults.TryGetValue(step, out var f) && f.Remaining > 0 ? f : ((FaultKind, int)?)null;
            if (fault is { } ff) _faults[step] = (ff.Item1, ff.Item2 - 1);
            if (fault is { Item1: FaultKind.NotSent or FaultKind.TimeoutNotApplied }) throw new DirectoryFaultException(step, fault.Value.Item1);
            action(_accounts);
            StepLog.Add(step);
            if (fault is { Item1: FaultKind.ResponseLost }) throw new DirectoryFaultException(step, FaultKind.ResponseLost);
        }
    }

    internal T Read<T>(Func<Dictionary<string, FakeAccount>, T> read) { lock (_gate) return read(_accounts); }
}

internal sealed class FakeDirectoryWriter(InMemoryDirectory dir) : IDirectoryWriter
{
    public Task<DirectoryWriteResult> CreateUserAsync(CreateDirectoryUser r, CancellationToken ct)
    {
        Interlocked.Increment(ref dir.WriteCalls);
        var p = r.Profile;
        var (byName, byPerson) = dir.Read(a => (a.GetValueOrDefault(p.Username)?.Clone(), a.Values.FirstOrDefault(x => x.PersonId == r.PersonId)?.Clone()));
        if (byPerson is not null && byPerson.Username != p.Username) return Done(DirectoryWriteStatus.Conflict, "PersonLinkedElsewhere"); // vínculo nunca é substituído
        if (byName is not null && byName.Technical) return Done(DirectoryWriteStatus.Conflict, "TechnicalAccount");
        if (byName is not null && byName.PersonId != r.PersonId) return Done(DirectoryWriteStatus.Conflict, "UsernameBelongsToOther");
        if (byName is { ProfileVersion: not null }) return Done(DirectoryWriteStatus.AlreadyApplied); // criação concluída: não toca no acesso nem no perfil

        return Run(steps:
        [
            ("create-account", true, a =>
            {
                if (a.TryGetValue(p.Username, out var existing)) { if (existing.PersonId != r.PersonId) throw new InvalidOperationException("corrida"); return; } // outro criou entre a leitura e a etapa: a mesma pessoa retoma, outra pessoa é conflito
                a[p.Username] = new FakeAccount { Username = p.Username, PersonId = r.PersonId, FullName = p.FullName, Email = p.Email, Phone = p.Phone, Blocked = false, ProfileApplying = r.AppliedVersion };
            }),
            ("block", true, a => a[p.Username].Blocked = true), // sem senha e bloqueada ANTES da evidência final
            ("mark-applied", true, a => a[p.Username].ProfileVersion = r.AppliedVersion),
        ]);
    }

    public Task<DirectoryWriteResult> UpdateUserAsync(UpdateDirectoryUser r, CancellationToken ct)
    {
        Interlocked.Increment(ref dir.WriteCalls);
        var p = r.Profile;
        var acc = dir.ByPerson(r.PersonId);
        if (acc is null) return Done(DirectoryWriteStatus.NotFound);
        if (acc.Username != p.Username) return Done(DirectoryWriteStatus.Conflict, "UsernameImmutable");
        if (acc.ProfileVersion is null) return Done(DirectoryWriteStatus.Conflict, "AccountIncomplete");
        if (acc.ProfileVersion > r.AppliedVersion || acc.ProfileApplying > r.AppliedVersion) return Done(DirectoryWriteStatus.AlreadyNewer);
        if (acc.ProfileVersion == r.AppliedVersion && acc.ProfileApplying == r.AppliedVersion && Same(acc, p)) return Done(DirectoryWriteStatus.AlreadyApplied);
        return Run(
        [
            ("mark-applying", true, a => a[p.Username].ProfileApplying = r.AppliedVersion),
            ("update-profile", true, a => { var x = a[p.Username]; x.FullName = p.FullName; x.Email = p.Email; x.Phone = p.Phone; }),
            ("mark-applied", true, a => a[p.Username].ProfileVersion = r.AppliedVersion),
        ]);
    }

    public Task<DirectoryWriteResult> SetAccessStateAsync(SetDirectoryAccess r, CancellationToken ct)
    {
        Interlocked.Increment(ref dir.WriteCalls);
        var acc = dir.ByPerson(r.PersonId);
        if (acc is null) return Done(DirectoryWriteStatus.NotFound);
        if (acc.ProfileVersion is null) return Done(DirectoryWriteStatus.Conflict, "AccountIncomplete");
        if (acc.AccessVersion > r.AppliedVersion || acc.AccessApplying > r.AppliedVersion) return Done(DirectoryWriteStatus.AlreadyNewer);
        var blocked = r.Access == AccessState.Blocked;
        if (acc.AccessVersion == r.AppliedVersion && acc.AccessApplying == r.AppliedVersion && acc.Blocked == blocked) return Done(DirectoryWriteStatus.AlreadyApplied);
        var name = acc.Username;
        return Run(
        [
            ("mark-applying-access", true, a => a[name].AccessApplying = r.AppliedVersion),
            ("set-access", true, a => a[name].Blocked = blocked),
            ("mark-applied-access", true, a => a[name].AccessVersion = r.AppliedVersion),
        ]);
    }

    private static bool Same(FakeAccount a, DirectoryProfile p) => a.FullName == p.FullName && a.Email == p.Email && a.Phone == p.Phone;

    private static Task<DirectoryWriteResult> Done(DirectoryWriteStatus s, string? code = null) => Task.FromResult(DirectoryWriteResult.Of(s, code));

    /// <summary>Executa as etapas em ordem. Classifica a falha pelo que se SABE: antes da 1ª escrita ⇒ NotExecuted; no meio ⇒ Partial; resposta perdida ou timeout ⇒ Unknown.</summary>
    private Task<DirectoryWriteResult> Run((string Name, bool Enabled, Action<Dictionary<string, FakeAccount>> Action)[] steps)
    {
        var wrote = false;
        foreach (var (name, enabled, action) in steps)
        {
            if (!enabled) continue;
            try
            {
                dir.Step(name, action);
                wrote = true;
            }
            catch (DirectoryFaultException e) when (e.Kind == FaultKind.NotSent)
            {
                return Done(wrote ? DirectoryWriteStatus.Partial : DirectoryWriteStatus.NotExecuted, wrote ? "PartialWrite" : "NotSent");
            }
            catch (DirectoryFaultException)
            {
                return Done(DirectoryWriteStatus.Unknown, "WriteUnknown"); // timeout ou resposta perdida: não se sabe se esta etapa nem as seguintes ocorreram
            }
            catch (InvalidOperationException)
            {
                return Done(DirectoryWriteStatus.Conflict, "RaceLost"); // outra identidade tomou o username entre a leitura e a escrita; nada foi escrito
            }
        }

        return Done(DirectoryWriteStatus.Applied);
    }
}

/// <summary>Leitor falso sobre o MESMO diretório. Aplica o contrato do <c>IDirectoryReader</c>: vínculo pelo PersonId, conflito por username, parcial ⇒ ambíguo.</summary>
internal sealed class FakeDirectoryReader(InMemoryDirectory dir) : IDirectoryReader
{
    public int Reads;

    public Task<DirectoryObservation> ReadAsync(DirectoryLookup lookup, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref Reads);
        var access = lookup.Kind == AccessGateway.Identity.Persistence.ProvisioningKind.SetAccessState;
        var obs = dir.Read(accounts =>
        {
            var linked = accounts.Values.FirstOrDefault(a => a.PersonId == lookup.PersonId);
            if (linked is null)
                return accounts.ContainsKey(lookup.Identity.Username)
                    ? new DirectoryObservation(DirectoryAccountState.ConflictingAccount) // conta técnica, de outra pessoa ou sem vínculo
                    : new DirectoryObservation(DirectoryAccountState.Absent);

            // escrita no meio: conta sem a evidência final de criação, ou marca de intenção à frente da marca aplicada
            if (linked.ProfileVersion is null) return new DirectoryObservation(DirectoryAccountState.Ambiguous);
            var applied = access ? linked.AccessVersion : linked.ProfileVersion;
            var applying = access ? linked.AccessApplying : linked.ProfileApplying;
            if (applying is not null && applying > (applied ?? 0)) return new DirectoryObservation(DirectoryAccountState.Ambiguous);

            var i = lookup.Identity;
            var matches = linked.FullName == i.FullName && linked.Email == i.Email && linked.Phone == i.Phone;
            return new DirectoryObservation(DirectoryAccountState.LinkedToPerson, linked.Blocked ? AccessState.Blocked : AccessState.Allowed, applied, matches);
        });
        return Task.FromResult(obs);
    }
}
