using AccessGateway.Identity.Persistence;
namespace AccessGateway.Identity.Application;

/// <summary>Categoria estável do resultado de uma operação. Nunca carrega dado pessoal nem texto de exceção.</summary>
public enum ApplicationError
{
    None,

    /// <summary>Dados inválidos: ver <see cref="IdentityResult{T}.ValidationErrors"/> (campo + código, sem valores).</summary>
    Validation,

    /// <summary>Username, e-mail ou CPF já em uso: ver <see cref="IdentityResult{T}.ConflictFields"/>.</summary>
    Conflict,

    NotFound,

    /// <summary>A versão informada não é mais a atual: alguém alterou antes. Releia e reaplique; nada foi sobrescrito.</summary>
    VersionConflict,

    /// <summary>Transição de status não permitida.</summary>
    InvalidTransition,

    /// <summary>O administrador tentou desativar a própria conta. Nada foi gravado.</summary>
    SelfDisable,

    /// <summary>A conta do administrador que pediu a desativação já está desativada. Nada foi gravado.</summary>
    ActorDisabled,

    /// <summary>Falha da camada criptográfica (chave, formato). Nada foi gravado.</summary>
    CryptoFailure,

    /// <summary>Comando de edição sem nenhuma alteração.</summary>
    NoChanges,

    /// <summary>Falha de armazenamento; ver <see cref="IdentityResult{T}.Outcome"/> para saber se a operação foi aplicada.</summary>
    StorageFailure,

    /// <summary>A chave de idempotência já tem resultado confirmado para a MESMA requisição (nada foi gravado; use o resultado anterior).</summary>
    IdempotentReplay,

    /// <summary>A chave de idempotência já foi usada com requisição DIFERENTE (nada foi gravado).</summary>
    IdempotencyKeyConflict,

    /// <summary>O convite informado não está ativo (ou o e-mail não é o dele): nada foi gravado e o convite não foi consumido.</summary>
    InvitationUnavailable,

    /// <summary>Identidade criada por convite sem os pré-requisitos da ativação (ver <see cref="IdentityResult{T}.PendingSteps"/>): nada foi alterado.</summary>
    ActivationNotReady,
}

/// <summary>O que se sabe sobre o efeito de uma operação que falhou por armazenamento.</summary>
public enum StorageOutcome
{
    NotApplicable,

    /// <summary>Comprovado: nada foi gravado.</summary>
    NotApplied,

    /// <summary>Não foi possível determinar. NÃO repita às cegas: consulte o estado antes.</summary>
    Unknown,
}

public sealed class IdentityResult<T>
{
    private readonly T? _value;

    private IdentityResult(T? value, ApplicationError error, IReadOnlyList<IdentityError> validation, IReadOnlyList<IdentityField> conflicts, StorageOutcome outcome, IReadOnlyList<string>? pending = null)
    {
        PendingSteps = pending ?? [];
        _value = value;
        Error = error;
        ValidationErrors = validation;
        ConflictFields = conflicts;
        Outcome = outcome;
    }

    public bool Succeeded => Error == ApplicationError.None;

    public ApplicationError Error { get; }

    public IReadOnlyList<IdentityError> ValidationErrors { get; }

    public IReadOnlyList<IdentityField> ConflictFields { get; }

    public StorageOutcome Outcome { get; }

    /// <summary>Etapas gerais pendentes (só para <see cref="ApplicationError.ActivationNotReady"/>); nomes fixos, sem segredo.</summary>
    public IReadOnlyList<string> PendingSteps { get; }

    public T Value => Succeeded ? _value! : throw new InvalidOperationException($"Operação sem sucesso: {Error}.");

    internal static IdentityResult<T> Ok(T value) => new(value, ApplicationError.None, [], [], StorageOutcome.NotApplicable);

    internal static IdentityResult<T> Invalid(IReadOnlyList<IdentityError> errors) => new(default, ApplicationError.Validation, errors, [], StorageOutcome.NotApplicable);

    internal static IdentityResult<T> Conflicted(IReadOnlyList<IdentityField> fields) => new(default, ApplicationError.Conflict, [], fields, StorageOutcome.NotApplicable);

    internal static IdentityResult<T> NotReady(IReadOnlyList<string> pending) => new(default, ApplicationError.ActivationNotReady, [], [], StorageOutcome.NotApplicable, pending);

    internal static IdentityResult<T> Failed(ApplicationError error, StorageOutcome outcome = StorageOutcome.NotApplicable) => new(default, error, [], [], outcome);

    public override string ToString() => Succeeded ? "ok"
        : $"{Error}{(ConflictFields.Count > 0 ? $" [{string.Join(",", ConflictFields)}]" : "")}{(ValidationErrors.Count > 0 ? $" [{string.Join(",", ValidationErrors)}]" : "")}"
          + (Outcome == StorageOutcome.NotApplicable ? "" : $" ({Outcome})");
}

/// <summary>
/// Identidade como a aplicação a expõe. <b>Não contém nenhum dado do CPF</b> (nem em claro, nem cifrado, nem HMAC, nem identificador de chave).
/// </summary>
public sealed record IdentityView(
    Guid PersonId,
    string Username,
    string FullName,
    string Email,
    string? Phone,
    IdentityStatus Status,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    long Version)
{
    public override string ToString() => $"IdentityView({PersonId}, {Username}, {Status}, v{Version})";
}

/// <summary>Cadastro: os mesmos campos e regras do domínio (telefone opcional). A identidade nasce <see cref="IdentityStatus.Pending"/>.</summary>
public sealed record CreateIdentityCommand(string? FullName, string? Username, string? Email, string? Cpf, string? Phone)
{
    public override string ToString() => "CreateIdentityCommand(***)";
}

/// <summary>Alteração do telefone: manter, definir/substituir ou remover.</summary>
public sealed record PhoneInput
{
    private PhoneInput(PhoneAction action, string? value)
    {
        Action = action;
        Value = value;
    }

    public PhoneAction Action { get; }

    public string? Value { get; }

    public static PhoneInput Keep { get; } = new(PhoneAction.Keep, null);

    public static PhoneInput Clear { get; } = new(PhoneAction.Clear, null);

    public static PhoneInput Set(string? phone) => new(PhoneAction.Set, phone);

    public override string ToString() => $"PhoneInput({Action})";
}

public enum PhoneAction
{
    Keep,
    Set,
    Clear,
}

/// <summary>
/// Edição de perfil. <b>Não há username</b>: ele é imutável. <paramref name="ExpectedVersion"/> é a versão que o chamador leu; se mudou,
/// o resultado é <see cref="ApplicationError.VersionConflict"/> e nada é gravado. Campos nulos não mudam.
/// </summary>
public sealed record UpdateProfileCommand(Guid PersonId, long ExpectedVersion, string? FullName = null, string? Email = null, PhoneInput? Phone = null, string? Cpf = null)
{
    public override string ToString() => $"UpdateProfileCommand({PersonId}, v{ExpectedVersion})";
}

/// <summary>
/// Operações de identidade humana. Não existe exclusão, renomeação de username, nem leitura do CPF: a recuperação (<c>ICpfRecoverer</c>) não é
/// exposta por este contrato.
/// </summary>
public interface IIdentityService
{
    Task<IdentityResult<IdentityView>> CreateAsync(CreateIdentityCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null, AdminIdempotency? idempotency = null, InvitationConsumption? invitation = null);

    Task<IdentityResult<IdentityView>> GetAsync(Guid personId, CancellationToken cancellationToken = default);

    Task<IdentityResult<IdentityView>> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default);

    Task<IdentityResult<IdentityView>> UpdateProfileAsync(UpdateProfileCommand command, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null);

    /// <summary>Pendente/Desativada → Ativa.</summary>
    Task<IdentityResult<IdentityView>> ActivateAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null);

    /// <summary>Pendente/Ativa → Desativada. Nada é apagado e o username continua reservado.</summary>
    Task<IdentityResult<IdentityView>> DisableAsync(Guid personId, long expectedVersion, CancellationToken cancellationToken = default, AdminAuditEntry? audit = null);
}
