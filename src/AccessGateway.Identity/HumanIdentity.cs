namespace AccessGateway.Identity;

/// <summary>
/// Status da identidade (T09.3.9b.1 §2.3). Projetado no LLDAP pelo grupo <c>gateway-disabled</c>: <see cref="Pending"/> e
/// <see cref="Disabled"/> não fazem login; só <see cref="Active"/> faz.
/// </summary>
public enum IdentityStatus
{
    /// <summary>Cadastrada, ainda sem acesso (ex.: aguardando o primeiro acesso/definição de senha).</summary>
    Pending,

    /// <summary>Pode autenticar.</summary>
    Active,

    /// <summary>Acesso bloqueado. A identidade e o username são preservados (nunca reutilizados).</summary>
    Disabled,
}

/// <summary>Dados brutos de cadastro/edição, como chegam de fora. Nome, username, e-mail e CPF são obrigatórios; o telefone é OPCIONAL (null, vazio ou só espaços = sem telefone).</summary>
public sealed record HumanIdentityInput(string? FullName, string? Username, string? Email, string? Cpf, string? Phone);

/// <summary>Os campos já validados e normalizados. <see cref="Phone"/> é <c>null</c> quando a pessoa não tem telefone (nunca uma string vazia).</summary>
public sealed record HumanIdentityFields(PersonName FullName, Username Username, EmailAddress Email, Cpf Cpf, PhoneNumber? Phone)
{
    /// <summary>Valida os campos de uma vez e devolve TODOS os erros (não para no primeiro), sem valores.</summary>
    public static Result<HumanIdentityFields> Validate(HumanIdentityInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var name = PersonName.Create(input.FullName);
        var username = Identity.Username.Create(input.Username);
        var email = EmailAddress.Create(input.Email);
        var cpf = Identity.Cpf.Create(input.Cpf);
        // Telefone opcional: ausente => sem telefone; informado => validado pelo padrão existente (E.164).
        var phone = string.IsNullOrWhiteSpace(input.Phone) ? null : PhoneNumber.Create(input.Phone);
        var errors = name.Errors.Concat(username.Errors).Concat(email.Errors).Concat(cpf.Errors).Concat(phone?.Errors ?? []).ToList();
        return errors.Count > 0
            ? Result<HumanIdentityFields>.Fail(errors)
            : Result<HumanIdentityFields>.Ok(new HumanIdentityFields(name.Value, username.Value, email.Value, cpf.Value, phone?.Value));
    }

    /// <summary>Sem dados pessoais na representação textual.</summary>
    public override string ToString() => $"HumanIdentityFields(username={Username})";
}

/// <summary>
/// Identidade de um USUÁRIO HUMANO do AccessGateway, independente do LLDAP. Contas técnicas (authelia, gateway-api, gateway-pw, admin...)
/// não são modeladas aqui: os nomes delas são reservados em <see cref="Identity.Username"/>.
/// <list type="bullet">
/// <item><see cref="PersonId"/> é a chave interna (UUID, gerada fora do LLDAP); não muda nunca.</item>
/// <item><see cref="Username"/> é definido na criação e <b>não pode ser renomeado</b>: não há setter nem operação para isso.</item>
/// <item>Nome, e-mail, CPF e telefone (opcional) são editáveis (quem pode editar o quê é regra de aplicação/auditoria, não deste tipo).</item>
/// <item>Status: <c>Pending → Active</c>, <c>Pending → Disabled</c>, <c>Active → Disabled</c>, <c>Disabled → Active</c>.
/// Voltar a <c>Pending</c> não é permitido. Repetir o estado atual é aceito (idempotente).</item>
/// </list>
/// Unicidade (username, e-mail, CPF) NÃO é verificada aqui: ver <see cref="IIdentityUniquenessChecker"/>; a garantia final é do armazenamento.
/// </summary>
public sealed class HumanIdentity
{
    private HumanIdentity(Guid personId, HumanIdentityFields fields, IdentityStatus status)
    {
        PersonId = personId;
        Username = fields.Username;
        FullName = fields.FullName;
        Email = fields.Email;
        Cpf = fields.Cpf;
        Phone = fields.Phone;
        Status = status;
    }

    public Guid PersonId { get; }

    public Username Username { get; }

    public PersonName FullName { get; private set; }

    public EmailAddress Email { get; private set; }

    public Cpf Cpf { get; private set; }

    /// <summary>Opcional: <c>null</c> = sem telefone.</summary>
    public PhoneNumber? Phone { get; private set; }

    public IdentityStatus Status { get; private set; }

    /// <summary>Nova identidade, sempre <see cref="IdentityStatus.Pending"/>.</summary>
    public static Result<HumanIdentity> Register(Guid personId, HumanIdentityInput input)
    {
        if (personId == Guid.Empty) throw new ArgumentException("PersonId vazio.", nameof(personId));
        var fields = HumanIdentityFields.Validate(input);
        return fields.IsSuccess
            ? Result<HumanIdentity>.Ok(new HumanIdentity(personId, fields.Value, IdentityStatus.Pending))
            : Result<HumanIdentity>.Fail(fields.Errors);
    }

    /// <summary>Reconstrói uma identidade já existente (ex.: lida do armazenamento) a partir de valores validados.</summary>
    public static HumanIdentity Restore(Guid personId, HumanIdentityFields fields, IdentityStatus status)
    {
        if (personId == Guid.Empty) throw new ArgumentException("PersonId vazio.", nameof(personId));
        ArgumentNullException.ThrowIfNull(fields);
        if (!Enum.IsDefined(status)) throw new ArgumentOutOfRangeException(nameof(status));
        return new HumanIdentity(personId, fields, status);
    }

    public void ChangeFullName(PersonName value) => FullName = value ?? throw new ArgumentNullException(nameof(value));

    public void ChangeEmail(EmailAddress value) => Email = value ?? throw new ArgumentNullException(nameof(value));

    public void ChangeCpf(Cpf value) => Cpf = value ?? throw new ArgumentNullException(nameof(value));

    /// <summary>Adiciona ou substitui o telefone. Para remover use <see cref="RemovePhone"/> (null não é aceito: evita remover por engano).</summary>
    public void ChangePhone(PhoneNumber value) => Phone = value ?? throw new ArgumentNullException(nameof(value));

    /// <summary>Remove o telefone (idempotente).</summary>
    public void RemovePhone() => Phone = null;

    /// <summary>Pending/Disabled → Active.</summary>
    public Result<IdentityStatus> Activate() => Transition(IdentityStatus.Active);

    /// <summary>Pending/Active → Disabled.</summary>
    public Result<IdentityStatus> Disable() => Transition(IdentityStatus.Disabled);

    public static bool IsAllowed(IdentityStatus from, IdentityStatus to) => from == to || (from, to) switch
    {
        (IdentityStatus.Pending, IdentityStatus.Active) => true,
        (IdentityStatus.Pending, IdentityStatus.Disabled) => true,
        (IdentityStatus.Active, IdentityStatus.Disabled) => true,
        (IdentityStatus.Disabled, IdentityStatus.Active) => true,
        _ => false,
    };

    private Result<IdentityStatus> Transition(IdentityStatus to)
    {
        if (!IsAllowed(Status, to)) return Result<IdentityStatus>.Fail(IdentityField.Status, IdentityErrorCode.InvalidTransition);
        Status = to;
        return Result<IdentityStatus>.Ok(to);
    }

    /// <summary>Sem dados pessoais.</summary>
    public override string ToString() => $"HumanIdentity({PersonId}, {Username}, {Status})";
}
