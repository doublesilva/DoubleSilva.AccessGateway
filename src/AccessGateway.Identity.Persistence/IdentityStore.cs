using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>
/// CPF já PROTEGIDO, produzido por outra camada (ainda não implementada): bytes cifrados opacos, identificador da chave e HMAC-SHA256 do
/// CPF normalizado. Este módulo não cifra, não calcula HMAC e nunca recebe o CPF em claro.
/// </summary>
public sealed class ProtectedCpf
{
    public const int HmacLength = 32;

    public ProtectedCpf(ReadOnlyMemory<byte> ciphertext, string keyId, ReadOnlyMemory<byte> hmac)
    {
        if (ciphertext.IsEmpty || ciphertext.Length > 1024) throw new ArgumentException("Texto cifrado vazio ou grande demais.", nameof(ciphertext));
        if (string.IsNullOrWhiteSpace(keyId) || keyId.Length > 64) throw new ArgumentException("Identificador de chave inválido.", nameof(keyId));
        if (hmac.Length != HmacLength) throw new ArgumentException("O HMAC-SHA256 tem 32 bytes.", nameof(hmac));
        Ciphertext = ciphertext.ToArray();
        KeyId = keyId;
        Hmac = hmac.ToArray();
    }

    public ReadOnlyMemory<byte> Ciphertext { get; }

    public string KeyId { get; }

    public ReadOnlyMemory<byte> Hmac { get; }

    /// <summary>Sem bytes nem chave na representação textual.</summary>
    public override string ToString() => "ProtectedCpf(***)";
}

/// <summary>Identidade como armazenada. Não traz o CPF (só <see cref="Cpf"/> protegido): decifrar é de outra camada.</summary>
public sealed record StoredIdentity(
    Guid PersonId,
    Username Username,
    PersonName FullName,
    EmailAddress Email,
    PhoneNumber? Phone,
    IdentityStatus Status,
    ProtectedCpf Cpf,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    long Version)
{
    public override string ToString() => $"StoredIdentity({PersonId}, {Username}, {Status}, v{Version})";
}

public enum StoreError
{
    None,

    /// <summary>Identidade inexistente.</summary>
    NotFound,

    /// <summary>Username, e-mail ou CPF já usado (ver <see cref="StoreResult{T}.ConflictFields"/>).</summary>
    Conflict,

    /// <summary>Já existe uma identidade com este <c>PersonId</c>.</summary>
    DuplicateId,

    /// <summary>A versão esperada não é mais a do banco: alguém alterou antes. Recarregue e reaplique.</summary>
    ConcurrencyConflict,

    /// <summary>A intenção de provisionamento não pôde ser registrada (identificador já usado por outra pessoa/tipo). Nada foi gravado.</summary>
    ProvisioningConflict,

    /// <summary>Transição de status não permitida pelo domínio.</summary>
    InvalidTransition,

    /// <summary>O ator (vínculo OIDC) é a própria identidade a desativar: nada foi gravado.</summary>
    SelfDisable,

    /// <summary>A identidade do ator já está desativada: nada foi gravado.</summary>
    ActorDisabled,

    /// <summary>A chave de idempotência já tem resultado confirmado para a MESMA requisição: nada foi gravado, use o resultado anterior.</summary>
    IdempotencyReplay,

    /// <summary>A chave de idempotência já foi usada com requisição DIFERENTE: nada foi gravado.</summary>
    IdempotencyKeyConflict,

    /// <summary>O convite não está ativo (inexistente, expirado, revogado, consumido) ou o e-mail não é o dele: nada foi gravado.</summary>
    InvitationUnavailable,

    /// <summary>T09.7.4 — identidade criada por convite sem os pré-requisitos da ativação (ver <see cref="StoreResult{T}.PendingSteps"/>): nada foi gravado.</summary>
    ActivationNotReady,
}

public sealed class StoreResult<T>
{
    private readonly T? _value;

    private StoreResult(T? value, StoreError error, IReadOnlyList<IdentityField> fields, IReadOnlyList<string>? pending = null)
    {
        _value = value;
        Error = error;
        ConflictFields = fields;
        PendingSteps = pending ?? [];
    }

    /// <summary>Etapas gerais pendentes (só para <see cref="StoreError.ActivationNotReady"/>): nomes fixos, sem segredo nem dado pessoal.</summary>
    public IReadOnlyList<string> PendingSteps { get; }

    public bool Succeeded => Error == StoreError.None;

    public StoreError Error { get; }

    /// <summary>Campos que colidiram (só para <see cref="StoreError.Conflict"/>); sem valores.</summary>
    public IReadOnlyList<IdentityField> ConflictFields { get; }

    public T Value => Succeeded ? _value! : throw new InvalidOperationException($"Operação falhou: {Error}.");

    internal static StoreResult<T> Ok(T value) => new(value, StoreError.None, []);

    internal static StoreResult<T> Fail(StoreError error, params IdentityField[] fields) => new(default, error, fields);

    internal static StoreResult<T> NotReady(IReadOnlyList<string> pending) => new(default, StoreError.ActivationNotReady, [], pending);

    public override string ToString() => Succeeded ? "ok" : $"{Error} [{string.Join(",", ConflictFields)}]";
}

/// <summary>Alteração do telefone: definir/substituir ou remover. Ausente em <see cref="ProfileChanges"/> = não mexer.</summary>
public sealed record PhoneChange
{
    private PhoneChange(PhoneNumber? value) => Value = value;

    public PhoneNumber? Value { get; }

    public static PhoneChange Set(PhoneNumber phone) => new(phone ?? throw new ArgumentNullException(nameof(phone)));

    public static PhoneChange Clear() => new((PhoneNumber?)null);
}

/// <summary>Campos editáveis do perfil (o username NÃO está aqui: é imutável). Só o que for informado muda.</summary>
public sealed record ProfileChanges(PersonName? FullName = null, EmailAddress? Email = null, PhoneChange? Phone = null, ProtectedCpf? Cpf = null)
{
    internal bool IsEmpty => FullName is null && Email is null && Phone is null && Cpf is null;
}

/// <summary>
/// Armazenamento das identidades. <b>Não existe exclusão física</b> (nem método público, nem permissão do gatilho no banco): o
/// desligamento é a mudança de status para <see cref="IdentityStatus.Disabled"/>, e o username fica reservado para sempre.
/// Cada operação usa um contexto próprio e uma transação curta; conflitos viram <see cref="StoreResult{T}"/>, não exceções.
/// </summary>
public sealed class IdentityStore(NpgsqlDataSource dataSource)
{
    internal const string UsernameUnique = "ux_identities_username";
    internal const string EmailUnique = "ux_identities_email";
    internal const string CpfUnique = "ux_identities_cpf_hmac";
    internal const string ReservationPk = "pk_username_reservations";
    internal const string IdentityPk = "pk_identities";

    private IdentityDbContext NewContext() => IdentityDatabase.CreateContext(dataSource);

    /// <summary>Cria a identidade (e a reserva permanente do username) numa única transação. O status inicial é o do domínio (Pendente).</summary>
    public async Task<StoreResult<StoredIdentity>> AddAsync(HumanIdentity identity, ProtectedCpf cpf, CancellationToken cancellationToken = default, ProvisioningIntent? intent = null, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(cpf);
        await using var db = NewContext();
        db.UsernameReservations.Add(new UsernameReservation { Username = identity.Username.Value, PersonId = identity.PersonId });
        var record = new IdentityRecord
        {
            Id = identity.PersonId,
            Username = identity.Username.Value,
            FullName = identity.FullName.Value,
            Email = identity.Email.Value,
            Phone = identity.Phone?.E164,
            Status = identity.Status,
            CpfCiphertext = cpf.Ciphertext.ToArray(),
            CpfKeyId = cpf.KeyId,
            CpfHmac = cpf.Hmac.ToArray(),
        };
        db.Identities.Add(record);
        return await SaveWithIntentAsync(db, record, intent, cancellationToken, audit, idempotency, invitation);
    }

    /// <summary>
    /// Grava a mudança e, se houver, a intenção de provisionamento NA MESMA transação PostgreSQL: ou as duas são confirmadas, ou nenhuma.
    /// Qualquer falha (inclusive exceção ao registrar a intenção) desfaz a mudança de identidade.
    /// </summary>
    private static async Task<StoreResult<StoredIdentity>> SaveWithIntentAsync(IdentityDbContext db, IdentityRecord record, ProvisioningIntent? intent, CancellationToken ct, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null, bool requireInvitationReadiness = false, bool guardActor = false)
    {
        var changed = db.ChangeTracker.HasChanges(); // edição sem diferença não gera UPDATE (nem nova versão): então também não gera intenção
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        try
        {
            if (idempotency is not null)
            {
                // T09.6.11: reivindica a chave ANTES de gravar a identidade, na mesma transação. Se outra transação com a mesma chave está aberta, esta espera o desfecho
                // (índice único) e então vê o resultado confirmado: só uma executa a criação. Nada foi gravado se a chave já existe.
                var existing = await AdminIdempotencyStore.ClaimAsync((NpgsqlTransaction)tx.GetDbTransaction(), idempotency, record.Id, ct);
                if (existing is { } found)
                {
                    await tx.RollbackAsync(ct);
                    return StoreResult<StoredIdentity>.Fail(found.Status == IdempotencyStatus.SameRequest ? StoreError.IdempotencyReplay : StoreError.IdempotencyKeyConflict);
                }
            }

            if (invitation is not null)
            {
                // T09.7.2: consome o convite (exclusão mútua pelo UPDATE) ANTES de gravar a identidade, na MESMA transação. Convite inativo, já consumido ou com e-mail diferente
                // do da identidade ⇒ nada é gravado e o convite permanece como estava.
                if (!await InvitationAcceptanceReader.ConsumeAsync((NpgsqlTransaction)tx.GetDbTransaction(), invitation.TokenHash, record.Email, record.Id, ct))
                {
                    await tx.RollbackAsync(ct);
                    return StoreResult<StoredIdentity>.Fail(StoreError.InvitationUnavailable);
                }
            }

            if (requireInvitationReadiness)
            {
                // T09.7.4: na MESMA transação da ativação; as etapas só avançam (estados terminais), então o que foi lido aqui não regride antes do commit
                var pending = await ActivationReadiness.PendingStepsAsync((NpgsqlTransaction)tx.GetDbTransaction(), record.Id, ct);
                if (pending.Count > 0)
                {
                    await tx.RollbackAsync(ct);
                    return StoreResult<StoredIdentity>.NotReady(pending);
                }
            }

            if (guardActor && changed && audit is not null
                && await CheckDisablingActorAsync((NpgsqlTransaction)tx.GetDbTransaction(), audit, record.Id, ct) is var refusal and not StoreError.None)
            {
                await tx.RollbackAsync(ct);
                return StoreResult<StoredIdentity>.Fail(refusal);
            }

            await db.SaveChangesAsync(ct);
            if (invitation?.PasswordSetup is { } grant) await PasswordSetupStore.InsertAsync((NpgsqlTransaction)tx.GetDbTransaction(), grant, record.Id, ct);
            if (intent is not null && changed)
            {
                var queued = await ProvisioningStore.EnqueueAsync((NpgsqlTransaction)tx.GetDbTransaction(), intent.OperationId, record.Id, intent.Kind, ct);
                if (!queued.Succeeded)
                {
                    await tx.RollbackAsync(ct);
                    return StoreResult<StoredIdentity>.Fail(StoreError.ProvisioningConflict);
                }
            }

            // T09.6.8: o evento de auditoria da alteração confirmada entra na MESMA transação (identidade + outbox + auditoria); falha aqui desfaz tudo
            if (audit is not null && changed) await AdminAuditWriter.InsertConfirmedAsync((NpgsqlTransaction)tx.GetDbTransaction(), audit, record.Id, ct);
            await tx.CommitAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            return StoreResult<StoredIdentity>.Fail(StoreError.ConcurrencyConflict);
        }
        catch (DbUpdateException e) when (Classify(e) is { } failure)
        {
            return failure.ToResult<StoredIdentity>();
        }

        return StoreResult<StoredIdentity>.Ok(ToStored(record));
    }

    /// <summary>Resultado confirmado de uma chave de idempotência (T09.6.11). Falhas de armazenamento propagam como exceção.</summary>
    public Task<IdempotencyLookup> LookupIdempotencyAsync(AdminIdempotency idempotency, CancellationToken cancellationToken = default)
        => new AdminIdempotencyStore(dataSource).LookupAsync(idempotency, cancellationToken);

    public async Task<StoredIdentity?> GetAsync(Guid personId, CancellationToken cancellationToken = default)
    {
        await using var db = NewContext();
        var record = await db.Identities.AsNoTracking().SingleOrDefaultAsync(x => x.Id == personId, cancellationToken);
        return record is null ? null : ToStored(record);
    }

    public async Task<StoredIdentity?> FindByUsernameAsync(Username username, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(username);
        await using var db = NewContext();
        var record = await db.Identities.AsNoTracking().SingleOrDefaultAsync(x => x.Username == username.Value, cancellationToken);
        return record is null ? null : ToStored(record);
    }

    /// <summary>
    /// Consulta CONSULTIVA de conflitos (sem lock): quais dos valores informados já pertencem a OUTRA identidade. O username conta também quando só a
    /// reserva permanente o guarda. O CPF é comparado exclusivamente pelo HMAC (<paramref name="cpfHmac"/>), nunca em claro. A garantia definitiva
    /// continua sendo a restrição única do banco no momento da gravação.
    /// </summary>
    public async Task<IReadOnlyList<IdentityField>> FindConflictFieldsAsync(Username? username, EmailAddress? email, byte[]? cpfHmac,
        Guid? excludingPersonId, CancellationToken cancellationToken = default)
    {
        if (cpfHmac is not null && cpfHmac.Length != ProtectedCpf.HmacLength) throw new ArgumentException("O HMAC-SHA256 tem 32 bytes.", nameof(cpfHmac));
        await using var db = NewContext();
        var fields = new List<IdentityField>();
        var other = excludingPersonId ?? Guid.Empty; // Guid.Empty nunca é PersonId válido: equivale a "sem exclusão"
        if (username is not null)
        {
            var u = username.Value;
            if (await db.UsernameReservations.AnyAsync(x => x.Username == u && x.PersonId != other, cancellationToken)) fields.Add(IdentityField.Username);
        }

        if (email is not null)
        {
            var e = email.Value;
            if (await db.Identities.AnyAsync(x => x.Email == e && x.Id != other, cancellationToken)) fields.Add(IdentityField.Email);
        }

        if (cpfHmac is not null)
        {
            var h = cpfHmac;
            if (await db.Identities.AnyAsync(x => x.CpfHmac == h && x.Id != other, cancellationToken)) fields.Add(IdentityField.Cpf);
        }

        return fields;
    }

    /// <summary>Atualiza o perfil se (e só se) a versão ainda for <paramref name="expectedVersion"/>.</summary>
    public async Task<StoreResult<StoredIdentity>> UpdateProfileAsync(Guid personId, long expectedVersion, ProfileChanges changes, CancellationToken cancellationToken = default, ProvisioningIntent? intent = null, AdminAuditEntry? audit = null)
    {
        ArgumentNullException.ThrowIfNull(changes);
        await using var db = NewContext();
        var record = await db.Identities.SingleOrDefaultAsync(x => x.Id == personId, cancellationToken);
        if (record is null) return StoreResult<StoredIdentity>.Fail(StoreError.NotFound);
        if (record.Version != expectedVersion) return StoreResult<StoredIdentity>.Fail(StoreError.ConcurrencyConflict); // T09.6.4: versão antiga ⇒ conflito, mesmo que a edição seja idêntica ao gravado
        if (changes.FullName is not null) record.FullName = changes.FullName.Value;
        if (changes.Email is not null) record.Email = changes.Email.Value;
        if (changes.Phone is not null) record.Phone = changes.Phone.Value?.E164;
        if (changes.Cpf is not null)
        {
            record.CpfCiphertext = changes.Cpf.Ciphertext.ToArray();
            record.CpfKeyId = changes.Cpf.KeyId;
            record.CpfHmac = changes.Cpf.Hmac.ToArray();
        }

        return await SaveAsync(db, record, expectedVersion, intent, cancellationToken, audit);
    }

    /// <summary>Muda o status (regras de <see cref="HumanIdentity.IsAllowed"/>) se a versão ainda for a esperada. Desativar NÃO libera nada.</summary>
    public async Task<StoreResult<StoredIdentity>> SetStatusAsync(Guid personId, long expectedVersion, IdentityStatus to, CancellationToken cancellationToken = default, ProvisioningIntent? intent = null, AdminAuditEntry? audit = null)
    {
        if (!Enum.IsDefined(to)) throw new ArgumentOutOfRangeException(nameof(to));
        await using var db = NewContext();
        var record = await db.Identities.SingleOrDefaultAsync(x => x.Id == personId, cancellationToken);
        if (record is null) return StoreResult<StoredIdentity>.Fail(StoreError.NotFound);
        if (record.Version != expectedVersion) return StoreResult<StoredIdentity>.Fail(StoreError.ConcurrencyConflict); // T09.6.5: versão antiga ⇒ conflito, mesmo que o estado desejado já tenha sido alcançado
        if (!HumanIdentity.IsAllowed(record.Status, to)) return StoreResult<StoredIdentity>.Fail(StoreError.InvalidTransition);
        record.Status = to;
        return await SaveAsync(db, record, expectedVersion, intent, cancellationToken, audit, requireInvitationReadiness: to == IdentityStatus.Active, guardActor: to == IdentityStatus.Disabled);
    }

    /// <summary>
    /// Mantém ao menos um administrador ativo: quem desativa nunca é o próprio alvo nem alguém já desativado, e as desativações são serializadas (dois
    /// administradores não se desativam ao mesmo tempo). O grupo de administradores fica só no diretório, por isso a regra parte de quem age, não de uma contagem.
    /// Sem vínculo OIDC não há como saber qual cadastro é o do ator, e a desativação segue.
    /// </summary>
    private static async Task<StoreError> CheckDisablingActorAsync(NpgsqlTransaction tx, AdminAuditEntry actor, Guid targetId, CancellationToken ct)
    {
        await using (var guard = new NpgsqlCommand("SELECT pg_advisory_xact_lock(hashtextextended('agw-disable-identity', 0))", tx.Connection, tx))
            await guard.ExecuteNonQueryAsync(ct);
        await using var cmd = new NpgsqlCommand(
            "SELECT i.id, i.status FROM identity.oidc_identity_links l JOIN identity.identities i ON i.id = l.person_id WHERE l.issuer = @i AND l.subject = @s", tx.Connection, tx);
        cmd.Parameters.AddWithValue("i", actor.ActorIssuer);
        cmd.Parameters.AddWithValue("s", actor.ActorSubject);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (!await r.ReadAsync(ct)) return StoreError.None;
        if (r.GetGuid(0) == targetId) return StoreError.SelfDisable;
        return r.GetString(1) == nameof(IdentityStatus.Disabled) ? StoreError.ActorDisabled : StoreError.None;
    }

    private static async Task<StoreResult<StoredIdentity>> SaveAsync(IdentityDbContext db, IdentityRecord record, long expectedVersion, ProvisioningIntent? intent, CancellationToken ct, AdminAuditEntry? audit = null, bool requireInvitationReadiness = false, bool guardActor = false)
    {
        db.Entry(record).Property(x => x.Version).OriginalValue = expectedVersion; // UPDATE ... WHERE id = @id AND version = @esperada
        return await SaveWithIntentAsync(db, record, intent, ct, audit, requireInvitationReadiness: requireInvitationReadiness, guardActor: guardActor);
    }

    private readonly record struct Failure(StoreError Error, IdentityField[] Fields)
    {
        public StoreResult<T> ToResult<T>() => StoreResult<T>.Fail(Error, Fields);
    }

    /// <summary>Traduz violações de unicidade pelo NOME da restrição (nunca pelo texto com valores).</summary>
    private static Failure? Classify(DbUpdateException e)
    {
        if (e.InnerException is not PostgresException { SqlState: PostgresErrorCodes.UniqueViolation } pg) return null;
        return pg.ConstraintName switch
        {
            UsernameUnique or ReservationPk => new Failure(StoreError.Conflict, [IdentityField.Username]),
            EmailUnique => new Failure(StoreError.Conflict, [IdentityField.Email]),
            CpfUnique => new Failure(StoreError.Conflict, [IdentityField.Cpf]),
            IdentityPk or "ux_username_reservations_person_id" => new Failure(StoreError.DuplicateId, []),
            _ => null,
        };
    }

    private static StoredIdentity ToStored(IdentityRecord r) => new(
        r.Id,
        Username.Create(r.Username).Value,
        PersonName.Create(r.FullName).Value,
        EmailAddress.Create(r.Email).Value,
        r.Phone is null ? null : PhoneNumber.Create(r.Phone).Value,
        r.Status,
        new ProtectedCpf(r.CpfCiphertext, r.CpfKeyId, r.CpfHmac),
        r.CreatedAt,
        r.UpdatedAt,
        r.Version);
}
