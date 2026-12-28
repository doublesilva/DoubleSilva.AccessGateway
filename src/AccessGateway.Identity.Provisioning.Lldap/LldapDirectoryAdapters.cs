using System.Globalization;
using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Lldap;

namespace AccessGateway.Identity.Provisioning.Lldap;

/// <summary>Convenções do diretório compartilhadas pelo escritor e pelo leitor.</summary>
internal static class LldapConventions
{
    public const string ServiceAccountsGroup = "service-accounts";
    public const string PhoneAttribute = "phone";

    /// <summary>Contas técnicas: o grupo <c>service-accounts</c> ou qualquer grupo nativo <c>lldap_*</c>. Nunca são identidades humanas.</summary>
    public static bool IsTechnical(LldapUser user)
        => user.Groups.Any(g => string.Equals(g, ServiceAccountsGroup, StringComparison.OrdinalIgnoreCase) || g.StartsWith("lldap_", StringComparison.OrdinalIgnoreCase));

    public static bool IsBlocked(LldapUser user) => user.Groups.Any(g => string.Equals(g, DirectoryEvidence.BlockedGroup, StringComparison.OrdinalIgnoreCase));

    public static string? Single(LldapUser user, string attribute)
        => user.Attributes.TryGetValue(attribute, out var v) && v.Count == 1 ? v[0] : null;

    /// <summary>Vínculo com o <c>PersonId</c>. <c>Valid=false</c>: o atributo existe mas não é um uuid (evidência corrompida).</summary>
    public static (bool Linked, bool Valid, Guid PersonId) Link(LldapUser user)
    {
        if (!user.Attributes.TryGetValue(DirectoryEvidence.PersonId, out var v)) return (false, true, Guid.Empty);
        return v.Count == 1 && Guid.TryParseExact(v[0], "D", out var id) ? (true, true, id) : (true, false, Guid.Empty);
    }

    /// <summary>Versão gravada. <c>Present=false</c>: ausente. <c>Valid=false</c>: presente e inválida.</summary>
    public static (bool Present, bool Valid, long Value) Version(LldapUser user, string attribute)
    {
        if (!user.Attributes.TryGetValue(attribute, out var v)) return (false, true, 0);
        return v.Count == 1 && long.TryParse(v[0], NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n >= 1 ? (true, true, n) : (true, false, 0);
    }

    public static bool SameProfile(LldapUser user, DirectoryProfile p)
        => string.Equals(user.DisplayName, p.FullName, StringComparison.Ordinal)
           && string.Equals(user.Email, p.Email, StringComparison.OrdinalIgnoreCase)
           && string.Equals(Single(user, PhoneAttribute), p.Phone, StringComparison.Ordinal);

    public static async Task<LldapUser?> GetByNameAsync(ILldapDirectory dir, string username, CancellationToken ct)
    {
        try
        {
            return await dir.GetUserAsync(username, ct);
        }
        catch (LldapException e) when (e.Kind == LldapErrorKind.NotFound)
        {
            return null;
        }
    }

    /// <summary>Contas ligadas à pessoa. O LLDAP não garante unicidade de atributo personalizado: o chamador trata mais de uma como ambiguidade.</summary>
    public static async Task<IReadOnlyList<LldapUser>> FindLinkedAsync(ILdapDirectoryView dir, Guid personId, CancellationToken ct)
        => [.. (await dir.ListUsersAsync(null, ct)).Where(u => Link(u) is { Linked: true, Valid: true } l && l.PersonId == personId)];
}

/// <summary>Visão mínima de leitura usada pelas buscas (o <see cref="ILldapDirectory"/> a satisfaz).</summary>
internal interface ILdapDirectoryView
{
    Task<IReadOnlyList<LldapUser>> ListUsersAsync(string? groupName, CancellationToken cancellationToken);
}

/// <summary>
/// <see cref="IDirectoryWriter"/> sobre o GraphQL do LLDAP (via <see cref="ILldapDirectory"/>). Segue a semântica da T09.5.9: vínculo por <c>gateway-person-id</c>,
/// marca de intenção antes e marca de versão por último, criação sempre em <c>gateway-disabled</c> e sem senha. O LLDAP não tem transação entre
/// atributos, grupos e contas: falhas entre etapas viram <see cref="DirectoryWriteStatus.Partial"/> e respostas perdidas, <see cref="DirectoryWriteStatus.Unknown"/>.
/// Não cria esquema (os atributos precisam existir) e não grava CPF, senha ou token.
/// </summary>
public sealed class LldapDirectoryWriter(ILldapDirectory directory) : IDirectoryWriter
{
    private sealed class StopException(DirectoryWriteResult result) : Exception
    {
        public DirectoryWriteResult Result { get; } = result;
    }

    private readonly ILdapDirectoryView _view = new View(directory);

    private sealed class View(ILldapDirectory dir) : ILdapDirectoryView
    {
        public Task<IReadOnlyList<LldapUser>> ListUsersAsync(string? groupName, CancellationToken cancellationToken) => dir.ListUsersAsync(groupName, cancellationToken);
    }

    public async Task<DirectoryWriteResult> CreateUserAsync(CreateDirectoryUser r, CancellationToken ct)
    {
        var p = r.Profile;
        LldapUser? byName;
        IReadOnlyList<LldapUser> linked;
        try
        {
            byName = await LldapConventions.GetByNameAsync(directory, p.Username, ct);
            linked = await LldapConventions.FindLinkedAsync(_view, r.PersonId, ct);
        }
        catch (Exception e)
        {
            return ReadFailure(e);
        }

        if (linked.Count > 1) return Result(DirectoryWriteStatus.Conflict, "AmbiguousLink");
        if (linked.Count == 1 && !string.Equals(linked[0].UserId, p.Username, StringComparison.Ordinal)) return Result(DirectoryWriteStatus.Conflict, "PersonLinkedElsewhere");
        if (byName is not null)
        {
            if (LldapConventions.IsTechnical(byName)) return Result(DirectoryWriteStatus.Conflict, "TechnicalAccount");
            var link = LldapConventions.Link(byName);
            if (!link.Valid) return Result(DirectoryWriteStatus.Conflict, "LinkInvalid");
            if (!link.Linked || link.PersonId != r.PersonId) return Result(DirectoryWriteStatus.Conflict, "UsernameBelongsToOther");
            if (LldapConventions.Version(byName, DirectoryEvidence.ProfileVersion).Present) return Result(DirectoryWriteStatus.AlreadyApplied); // criação concluída: não toca em acesso nem perfil
        }

        var steps = new List<(string, Func<Task>)>();
        if (byName is null)
            steps.Add(("create-account", () => CreateAccountAsync(r, ct)));
        steps.Add(("block", () => directory.AddUserToGroupAsync(p.Username, DirectoryEvidence.BlockedGroup, ct)));
        steps.Add(("mark-applied", () => Set(p.Username, DirectoryEvidence.ProfileVersion, r.AppliedVersion, ct)));
        return await RunAsync(steps);
    }

    public async Task<DirectoryWriteResult> UpdateUserAsync(UpdateDirectoryUser r, CancellationToken ct)
    {
        var p = r.Profile;
        var found = await FindOneAsync(r.PersonId, ct);
        if (found.Stop is not null) return found.Stop;
        var acc = found.User;
        if (acc is null) return Result(DirectoryWriteStatus.NotFound);
        if (!string.Equals(acc.UserId, p.Username, StringComparison.Ordinal)) return Result(DirectoryWriteStatus.Conflict, "UsernameImmutable");
        var applied = LldapConventions.Version(acc, DirectoryEvidence.ProfileVersion);
        var applying = LldapConventions.Version(acc, DirectoryEvidence.ProfileApplying);
        if (!applied.Present) return Result(DirectoryWriteStatus.Conflict, "AccountIncomplete");
        if (!applied.Valid || !applying.Valid) return Result(DirectoryWriteStatus.Conflict, "MarkerInvalid");
        if (applied.Value > r.AppliedVersion || (applying.Present && applying.Value > r.AppliedVersion)) return Result(DirectoryWriteStatus.AlreadyNewer);
        if (applied.Value == r.AppliedVersion && applying.Present && applying.Value == r.AppliedVersion && LldapConventions.SameProfile(acc, p)) return Result(DirectoryWriteStatus.AlreadyApplied);

        return await RunAsync(
        [
            ("mark-applying", () => Set(p.Username, DirectoryEvidence.ProfileApplying, r.AppliedVersion, ct)),
            ("update-profile", async () =>
            {
                await directory.UpdateUserAsync(p.Username, new LldapUserUpdate(p.Email, p.FullName), ct);
                if (p.Phone is null) await directory.RemoveAttributesAsync(p.Username, [LldapConventions.PhoneAttribute], ct);
                else await directory.SetAttributesAsync(p.Username, new Dictionary<string, IReadOnlyList<string>> { [LldapConventions.PhoneAttribute] = [p.Phone] }, ct);
            }),
            ("mark-applied", () => Set(p.Username, DirectoryEvidence.ProfileVersion, r.AppliedVersion, ct)),
        ]);
    }

    public async Task<DirectoryWriteResult> SetAccessStateAsync(SetDirectoryAccess r, CancellationToken ct)
    {
        var found = await FindOneAsync(r.PersonId, ct);
        if (found.Stop is not null) return found.Stop;
        var acc = found.User;
        if (acc is null) return Result(DirectoryWriteStatus.NotFound);
        var profile = LldapConventions.Version(acc, DirectoryEvidence.ProfileVersion);
        var applied = LldapConventions.Version(acc, DirectoryEvidence.AccessVersion);
        var applying = LldapConventions.Version(acc, DirectoryEvidence.AccessApplying);
        if (!profile.Present) return Result(DirectoryWriteStatus.Conflict, "AccountIncomplete");
        if (!applied.Valid || !applying.Valid) return Result(DirectoryWriteStatus.Conflict, "MarkerInvalid");
        if ((applied.Present && applied.Value > r.AppliedVersion) || (applying.Present && applying.Value > r.AppliedVersion)) return Result(DirectoryWriteStatus.AlreadyNewer);
        var wantBlocked = r.Access == AccessState.Blocked;
        if (applied.Present && applied.Value == r.AppliedVersion && applying.Present && applying.Value == r.AppliedVersion && LldapConventions.IsBlocked(acc) == wantBlocked)
            return Result(DirectoryWriteStatus.AlreadyApplied);

        var name = acc.UserId;
        return await RunAsync(
        [
            ("mark-applying-access", () => Set(name, DirectoryEvidence.AccessApplying, r.AppliedVersion, ct)),
            ("set-access", async () =>
            {
                if (wantBlocked) await directory.AddUserToGroupAsync(name, DirectoryEvidence.BlockedGroup, ct);
                else await directory.RemoveUserFromGroupAsync(name, DirectoryEvidence.BlockedGroup, ct);
            }),
            ("mark-applied-access", () => Set(name, DirectoryEvidence.AccessVersion, r.AppliedVersion, ct)),
        ]);
    }

    private async Task<(LldapUser? User, DirectoryWriteResult? Stop)> FindOneAsync(Guid personId, CancellationToken ct)
    {
        try
        {
            var linked = await LldapConventions.FindLinkedAsync(_view, personId, ct);
            return linked.Count switch
            {
                0 => (null, null),
                1 => (linked[0], null),
                _ => (null, Result(DirectoryWriteStatus.Conflict, "AmbiguousLink")),
            };
        }
        catch (Exception e)
        {
            return (null, ReadFailure(e));
        }
    }

    private async Task CreateAccountAsync(CreateDirectoryUser r, CancellationToken ct)
    {
        var p = r.Profile;
        var attributes = new Dictionary<string, IReadOnlyList<string>>
        {
            [DirectoryEvidence.PersonId] = [r.PersonId.ToString("D")],
            [DirectoryEvidence.ProfileApplying] = [r.AppliedVersion.ToString(CultureInfo.InvariantCulture)],
        };
        if (p.Phone is not null) attributes[LldapConventions.PhoneAttribute] = [p.Phone];
        try
        {
            await directory.CreateUserAsync(new NewLldapUser(p.Username, p.Email, p.FullName, attributes), ct); // sem senha
        }
        catch (LldapException e) when (e.Kind == LldapErrorKind.Conflict)
        {
            // outro escritor criou entre a leitura e a escrita: a mesma pessoa retoma; outra pessoa/e-mail em uso é conflito
            var existing = await LldapConventions.GetByNameAsync(directory, p.Username, ct);
            if (existing is not null && LldapConventions.Link(existing) is { Linked: true, Valid: true } l && l.PersonId == r.PersonId) return;
            throw new StopException(Result(DirectoryWriteStatus.Conflict, e.ConflictField == LldapConflictField.Email ? "EmailInUse" : "UsernameBelongsToOther"));
        }
    }

    private Task Set(string username, string attribute, long version, CancellationToken ct)
        => directory.SetAttributesAsync(username, new Dictionary<string, IReadOnlyList<string>> { [attribute] = [version.ToString(CultureInfo.InvariantCulture)] }, ct);

    /// <summary>Executa em ordem e classifica pelo que se SABE: antes da 1ª escrita ⇒ NotExecuted (ou recusa definitiva); no meio ⇒ Partial; resposta perdida ou cancelamento ⇒ Unknown.</summary>
    private static async Task<DirectoryWriteResult> RunAsync(IEnumerable<(string Name, Func<Task> Run)> steps)
    {
        var wrote = false;
        foreach (var (_, run) in steps)
        {
            try
            {
                await run();
                wrote = true;
            }
            catch (StopException s) when (!wrote)
            {
                return s.Result;
            }
            catch (LldapException e) when (e.WriteOutcome == WriteOutcome.Unknown || e.Kind == LldapErrorKind.OutcomeUnknown)
            {
                return Result(DirectoryWriteStatus.Unknown, "WriteUnknown"); // enviado e sem resposta: nem esta etapa nem as seguintes são conhecidas
            }
            catch (LldapException e)
            {
                if (wrote) return Result(DirectoryWriteStatus.Partial, "PartialWrite");
                if (e.Kind is LldapErrorKind.InvalidCredentials or LldapErrorKind.PermissionDenied) return Result(DirectoryWriteStatus.NotExecuted, "DirectoryAuth"); // configuracao da conta tecnica: nada escrito, tentativa futura
                return e.Kind is LldapErrorKind.Unavailable or LldapErrorKind.Timeout
                    ? Result(DirectoryWriteStatus.NotExecuted, e.Kind.ToString())
                    : Result(DirectoryWriteStatus.Conflict, "DirectoryRejected"); // recusa definitiva do servidor (esquema): nada foi escrito
            }
            catch (OperationCanceledException)
            {
                return Result(DirectoryWriteStatus.Unknown, "WriteUnknown"); // cancelado depois de enviar pode ter sido aplicado
            }
            catch (StopException s)
            {
                return Result(DirectoryWriteStatus.Partial, s.Result.Code);
            }
        }

        return Result(DirectoryWriteStatus.Applied);
    }

    private static DirectoryWriteResult ReadFailure(Exception e) => e switch
    {
        // credencial/permissão da conta técnica é problema de CONFIGURAÇÃO, não do pedido: nada foi escrito e a operação NÃO pode virar falha definitiva (T09.5.17)
        LldapException { Kind: LldapErrorKind.InvalidCredentials or LldapErrorKind.PermissionDenied } => Result(DirectoryWriteStatus.NotExecuted, "DirectoryAuth"),
        LldapException { Kind: LldapErrorKind.Unavailable or LldapErrorKind.Timeout } => Result(DirectoryWriteStatus.NotExecuted, "DirectoryUnavailable"), // leitura: nada foi escrito
        OperationCanceledException => Result(DirectoryWriteStatus.NotExecuted, "Cancelled"),
        _ => Result(DirectoryWriteStatus.Conflict, "DirectoryRejected"),
    };

    private static DirectoryWriteResult Result(DirectoryWriteStatus s, string? code = null) => DirectoryWriteResult.Of(s, code);
}

/// <summary>
/// <see cref="IDirectoryReader"/> sobre o GraphQL do LLDAP: SOMENTE LEITURA (usa só <c>GetUserAsync</c>/<c>ListUsersAsync</c>). Encontra a conta pelo vínculo
/// com o <c>PersonId</c>; username ocupado sem vínculo é <c>ConflictingAccount</c>. Conta sem marca de criação ou com marca de intenção à frente da aplicada é
/// <c>Ambiguous</c> (escrita no meio). Falha de leitura é <c>Unavailable</c>, nunca ausência.
/// </summary>
public sealed class LldapDirectoryReader(ILldapDirectory directory) : IDirectoryReader
{
    public async Task<DirectoryObservation> ReadAsync(DirectoryLookup lookup, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(lookup);
        try
        {
            var users = await directory.ListUsersAsync(null, cancellationToken);
            var linked = users.Where(u => LldapConventions.Link(u) is { Linked: true, Valid: true } l && l.PersonId == lookup.PersonId).ToList();
            var corrupted = users.Any(u => LldapConventions.Link(u) is { Linked: true, Valid: false } && string.Equals(u.UserId, lookup.Identity.Username, StringComparison.Ordinal));
            if (corrupted || linked.Count > 1) return new DirectoryObservation(DirectoryAccountState.Ambiguous);
            if (linked.Count == 0)
            {
                var named = users.Any(u => string.Equals(u.UserId, lookup.Identity.Username, StringComparison.OrdinalIgnoreCase));
                return named ? new DirectoryObservation(DirectoryAccountState.ConflictingAccount) : new DirectoryObservation(DirectoryAccountState.Absent);
            }

            var u0 = linked[0];
            var access = lookup.Kind == AccessGateway.Identity.Persistence.ProvisioningKind.SetAccessState;
            var profileMark = LldapConventions.Version(u0, DirectoryEvidence.ProfileVersion);
            if (!profileMark.Present || !profileMark.Valid) return new DirectoryObservation(DirectoryAccountState.Ambiguous); // sem a evidência final de criação
            var applied = LldapConventions.Version(u0, access ? DirectoryEvidence.AccessVersion : DirectoryEvidence.ProfileVersion);
            var applying = LldapConventions.Version(u0, access ? DirectoryEvidence.AccessApplying : DirectoryEvidence.ProfileApplying);
            if (!applied.Valid || !applying.Valid) return new DirectoryObservation(DirectoryAccountState.Ambiguous);
            if (applying.Present && applying.Value > (applied.Present ? applied.Value : 0)) return new DirectoryObservation(DirectoryAccountState.Ambiguous); // escrita iniciada e não concluída

            var i = lookup.Identity;
            var matches = string.Equals(u0.DisplayName, i.FullName, StringComparison.Ordinal)
                          && string.Equals(u0.Email, i.Email, StringComparison.OrdinalIgnoreCase)
                          && string.Equals(LldapConventions.Single(u0, LldapConventions.PhoneAttribute), i.Phone, StringComparison.Ordinal);
            return new DirectoryObservation(DirectoryAccountState.LinkedToPerson, LldapConventions.IsBlocked(u0) ? AccessState.Blocked : AccessState.Allowed,
                applied.Present ? applied.Value : null, matches);
        }
        catch (LldapException)
        {
            return new DirectoryObservation(DirectoryAccountState.Unavailable); // leitura falhou: não é prova de ausência
        }
    }
}
