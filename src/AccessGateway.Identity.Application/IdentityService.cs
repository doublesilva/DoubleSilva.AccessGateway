using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Protection;

namespace AccessGateway.Identity.Application;

/// <summary>
/// Verificação CONSULTIVA de unicidade sobre o PostgreSQL. Username: também pelas reservas permanentes; e-mail: normalizado; CPF: SOMENTE pelo HMAC
/// calculado pela camada de proteção (o banco nunca vê o CPF). Há uma janela entre consultar e gravar: a garantia final é do índice único.
/// </summary>
public sealed class PostgresIdentityUniquenessChecker(IdentityStore store, ICpfProtector protector) : IIdentityUniquenessChecker
{
    public async Task<IReadOnlyCollection<IdentityField>> FindConflictsAsync(UniqueIdentityKeys keys, Guid? excludingPersonId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keys);
        return await store.FindConflictFieldsAsync(keys.Username, keys.Email, protector.ComputeUniquenessId(keys.Cpf), excludingPersonId, cancellationToken);
    }
}

/// <summary>
/// Casos de uso das identidades humanas. Fluxo de criação: valida (domínio) → gera o <c>PersonId</c> definitivo → consulta unicidade (consultiva) →
/// protege o CPF (AES-GCM + HMAC) → grava identidade + reserva de username numa única transação → resultado sem CPF. Nenhum caminho grava CPF
/// em claro ou parcialmente protegido; qualquer falha criptográfica ocorre ANTES de tocar o banco.
/// </summary>
public sealed class IdentityService : IIdentityService
{
    private readonly IdentityStore _store;
    private readonly ICpfProtector _protector;
    private readonly IIdentityUniquenessChecker _checker;
    private readonly Func<Guid> _newId;

    public IdentityService(IdentityStore store, ICpfProtector protector, IIdentityUniquenessChecker? checker = null, Func<Guid>? idGenerator = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        _checker = checker ?? new PostgresIdentityUniquenessChecker(store, protector);
        _newId = idGenerator ?? Guid.CreateVersion7;
    }

    public async Task<IdentityResult<IdentityView>> CreateAsync(CreateIdentityCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null)
    {
        ArgumentNullException.ThrowIfNull(command);
        var personId = _newId(); // definitivo, ANTES de cifrar: entra como dado autenticado da cifra
        var input = new HumanIdentityInput(command.FullName, command.Username, command.Email, command.Cpf, command.Phone);

        HumanIdentity identity;
        try
        {
            var registered = await HumanIdentityRegistration.ValidateNewAsync(personId, input, _checker, cancellationToken);
            if (!registered.IsSuccess)
            {
                var conflicts = registered.Errors.Where(e => e.Code == IdentityErrorCode.AlreadyInUse).Select(e => e.Field).ToList();
                var rejected = conflicts.Count > 0 && conflicts.Count == registered.Errors.Count
                    ? IdentityResult<IdentityView>.Conflicted(conflicts)
                    : IdentityResult<IdentityView>.Invalid(registered.Errors);
                // T09.6.11: um reenvio da MESMA requisição depois do commit encontra a identidade já criada (username/e-mail/CPF "em uso"): isso é reenvio, não conflito
                return idempotency is not null && rejected.Error == ApplicationError.Conflict ? await ResolveIdempotencyAsync(idempotency, rejected, cancellationToken) : rejected;
            }

            identity = registered.Value;
        }
        catch (CpfProtectionException)
        {
            return IdentityResult<IdentityView>.Failed(ApplicationError.CryptoFailure); // o HMAC da consulta consultiva falhou: nada gravado
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.NotApplied); // só leitura consultiva falhou: nada gravado
        }

        ProtectedCpf cpf;
        try
        {
            cpf = ToPersisted(_protector.Protect(identity.Cpf, personId));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return IdentityResult<IdentityView>.Failed(ApplicationError.CryptoFailure); // antes de qualquer gravação
        }

        try
        {
            var added = await _store.AddAsync(identity, cpf, cancellationToken, ProvisioningIds.Intent(ProvisioningKind.CreateUser, personId, 1), audit, idempotency, invitation);
            var mapped = Map(added);
            return idempotency is not null && mapped.Error == ApplicationError.Conflict ? await ResolveIdempotencyAsync(idempotency, mapped, cancellationToken) : mapped;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // O resultado é desconhecido até que se consulte: o PersonId é único, então a existência da linha decide.
            return await ResolveCreateOutcomeAsync(personId, cancellationToken);
        }
    }

    /// <summary>Confere se um "conflito" é na verdade o reenvio (ou a reutilização indevida) de uma chave de idempotência já confirmada. Só leitura: nada foi gravado.</summary>
    private async Task<IdentityResult<IdentityView>> ResolveIdempotencyAsync(AdminIdempotency idempotency, IdentityResult<IdentityView> original, CancellationToken ct)
    {
        try
        {
            var found = await _store.LookupIdempotencyAsync(idempotency, ct);
            return found.Status switch
            {
                IdempotencyStatus.SameRequest => IdentityResult<IdentityView>.Failed(ApplicationError.IdempotentReplay),
                IdempotencyStatus.DifferentRequest => IdentityResult<IdentityView>.Failed(ApplicationError.IdempotencyKeyConflict),
                _ => original,
            };
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.NotApplied); // só leitura falhou: nada foi gravado
        }
    }

    public async Task<IdentityResult<IdentityView>> GetAsync(Guid personId, CancellationToken cancellationToken = default)
    {
        try
        {
            var stored = await _store.GetAsync(personId, cancellationToken);
            return stored is null ? IdentityResult<IdentityView>.Failed(ApplicationError.NotFound) : IdentityResult<IdentityView>.Ok(ToView(stored));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure);
        }
    }

    public async Task<IdentityResult<IdentityView>> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default)
    {
        var parsed = Username.Create(username);
        if (!parsed.IsSuccess) return IdentityResult<IdentityView>.Invalid(parsed.Errors);
        try
        {
            var stored = await _store.FindByUsernameAsync(parsed.Value, cancellationToken);
            return stored is null ? IdentityResult<IdentityView>.Failed(ApplicationError.NotFound) : IdentityResult<IdentityView>.Ok(ToView(stored));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure);
        }
    }

    public async Task<IdentityResult<IdentityView>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null)
    {
        ArgumentNullException.ThrowIfNull(command);
        var phone = command.Phone ?? PhoneInput.Keep;
        if (command.FullName is null && command.Email is null && command.Cpf is null && phone.Action == PhoneAction.Keep)
        {
            // T09.6.4: a versão é conferida ANTES de concluir "sem alterações" (versão antiga ⇒ conflito, nunca NoChanges)
            try
            {
                var current = await _store.GetAsync(command.PersonId, cancellationToken);
                if (current is null) return IdentityResult<IdentityView>.Failed(ApplicationError.NotFound);
                return current.Version != command.ExpectedVersion
                    ? IdentityResult<IdentityView>.Failed(ApplicationError.VersionConflict)
                    : IdentityResult<IdentityView>.Failed(ApplicationError.NoChanges);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                return IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.NotApplied); // só leitura: nada foi gravado
            }
        }

        // 1) validação de todos os campos informados (todos os erros de uma vez)
        var errors = new List<IdentityError>();
        PersonName? name = null;
        EmailAddress? email = null;
        Cpf? cpf = null;
        PhoneChange? phoneChange = null;
        if (command.FullName is not null) Collect(PersonName.Create(command.FullName), errors, v => name = v);
        if (command.Email is not null) Collect(EmailAddress.Create(command.Email), errors, v => email = v);
        if (command.Cpf is not null) Collect(Cpf.Create(command.Cpf), errors, v => cpf = v);
        if (phone.Action == PhoneAction.Set) Collect(PhoneNumber.Create(phone.Value), errors, v => phoneChange = PhoneChange.Set(v));
        if (phone.Action == PhoneAction.Clear) phoneChange = PhoneChange.Clear();
        if (errors.Count > 0) return IdentityResult<IdentityView>.Invalid(errors);

        // 2) proteção do CPF novo, ainda sem tocar no banco (PersonId do próprio registro como dado autenticado)
        byte[]? hmac = null;
        ProtectedCpf? protectedCpf = null;
        if (cpf is not null)
        {
            try
            {
                var value = _protector.Protect(cpf, command.PersonId);
                protectedCpf = ToPersisted(value);
                hmac = value.UniquenessHmac.ToArray();
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                return IdentityResult<IdentityView>.Failed(ApplicationError.CryptoFailure);
            }
        }

        // 3) conflitos consultivos só dos campos que mudam (o banco decide de verdade ao gravar)
        try
        {
            if (email is not null || hmac is not null)
            {
                var existing = await _store.GetAsync(command.PersonId, cancellationToken);
                if (existing is null) return IdentityResult<IdentityView>.Failed(ApplicationError.NotFound);
                if (existing.Version != command.ExpectedVersion) return IdentityResult<IdentityView>.Failed(ApplicationError.VersionConflict); // versão antes de qualquer conclusão de "sem mudança"
                if (hmac is not null && System.Linq.Enumerable.SequenceEqual(existing.Cpf.Hmac.ToArray(), hmac))
                {
                    // mesmo CPF já gravado: não recifra (um nonce novo contaria como mudança e geraria versão/operação à toa)
                    protectedCpf = null;
                    hmac = null;
                }

                var advisory = await _store.FindConflictFieldsAsync(null, email, hmac, command.PersonId, cancellationToken);
                if (advisory.Count > 0) return IdentityResult<IdentityView>.Conflicted(advisory);
            }

            var result = await _store.UpdateProfileAsync(command.PersonId, command.ExpectedVersion, new ProfileChanges(name, email, phoneChange, protectedCpf), cancellationToken,
                ProvisioningIds.Intent(ProvisioningKind.UpdateUser, command.PersonId, command.ExpectedVersion + 1), audit);
            return Map(result);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return await ResolveUpdateOutcomeAsync(command.PersonId, command.ExpectedVersion, cancellationToken);
        }
    }

    public Task<IdentityResult<IdentityView>> ActivateAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null)
        => ChangeStatusAsync(personId, expectedVersion, IdentityStatus.Active, cancellationToken, audit);

    public Task<IdentityResult<IdentityView>> DisableAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null)
        => ChangeStatusAsync(personId, expectedVersion, IdentityStatus.Disabled, cancellationToken, audit);

    private async Task<IdentityResult<IdentityView>> ChangeStatusAsync(Guid personId, long expectedVersion, IdentityStatus to, CancellationToken ct, AdminAuditEntry? audit = null)
    {
        try
        {
            return Map(await _store.SetStatusAsync(personId, expectedVersion, to, ct, ProvisioningIds.Intent(ProvisioningKind.SetAccessState, personId, expectedVersion + 1), audit));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return await ResolveUpdateOutcomeAsync(personId, expectedVersion, ct);
        }
    }

    /// <summary>Após uma exceção no INSERT: se a linha com o PersonId existe, a criação foi aplicada; se a consulta confirma que não, nada foi gravado; senão, desconhecido.</summary>
    private async Task<IdentityResult<IdentityView>> ResolveCreateOutcomeAsync(Guid personId, CancellationToken ct)
    {
        try
        {
            var stored = await _store.GetAsync(personId, ct);
            return stored is not null
                ? IdentityResult<IdentityView>.Ok(ToView(stored)) // o commit aconteceu apesar do erro
                : IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.NotApplied);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.Unknown);
        }
    }

    /// <summary>
    /// Após uma exceção num UPDATE: versão ainda igual à esperada ⇒ nada foi aplicado (toda gravação incrementa a versão); versão diferente ou consulta
    /// impossível ⇒ desconhecido (pode ter sido esta operação ou outra). Nunca se repete a operação automaticamente.
    /// </summary>
    private async Task<IdentityResult<IdentityView>> ResolveUpdateOutcomeAsync(Guid personId, long expectedVersion, CancellationToken ct)
    {
        try
        {
            var stored = await _store.GetAsync(personId, ct);
            return stored is not null && stored.Version == expectedVersion
                ? IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.NotApplied)
                : IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.Unknown);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.Unknown);
        }
    }

    private static void Collect<T>(Result<T> result, List<IdentityError> errors, Action<T> onValue)
    {
        if (result.IsSuccess) onValue(result.Value); else errors.AddRange(result.Errors);
    }

    private static ProtectedCpf ToPersisted(ProtectedCpfValue v) => new(v.Ciphertext, v.KeyId, v.UniquenessHmac);

    private static IdentityResult<IdentityView> Map(StoreResult<StoredIdentity> r) => r.Succeeded
        ? IdentityResult<IdentityView>.Ok(ToView(r.Value))
        : r.Error switch
        {
            StoreError.NotFound => IdentityResult<IdentityView>.Failed(ApplicationError.NotFound),
            StoreError.Conflict => IdentityResult<IdentityView>.Conflicted(r.ConflictFields),
            StoreError.DuplicateId => IdentityResult<IdentityView>.Conflicted([IdentityField.Username]),
            StoreError.ConcurrencyConflict => IdentityResult<IdentityView>.Failed(ApplicationError.VersionConflict),
            StoreError.InvalidTransition => IdentityResult<IdentityView>.Failed(ApplicationError.InvalidTransition),
            StoreError.SelfDisable => IdentityResult<IdentityView>.Failed(ApplicationError.SelfDisable),
            StoreError.ActorDisabled => IdentityResult<IdentityView>.Failed(ApplicationError.ActorDisabled),
            StoreError.IdempotencyReplay => IdentityResult<IdentityView>.Failed(ApplicationError.IdempotentReplay),
            StoreError.IdempotencyKeyConflict => IdentityResult<IdentityView>.Failed(ApplicationError.IdempotencyKeyConflict),
            StoreError.InvitationUnavailable => IdentityResult<IdentityView>.Failed(ApplicationError.InvitationUnavailable),
            StoreError.ActivationNotReady => IdentityResult<IdentityView>.NotReady(r.PendingSteps),
            StoreError.ProvisioningConflict => IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.NotApplied), // transação desfeita inteira
            _ => IdentityResult<IdentityView>.Failed(ApplicationError.StorageFailure, StorageOutcome.Unknown),
        };

    private static IdentityView ToView(StoredIdentity s) => new(s.PersonId, s.Username.Value, s.FullName.Value, s.Email.Value, s.Phone?.E164, s.Status, s.CreatedAt, s.UpdatedAt, s.Version);
}
