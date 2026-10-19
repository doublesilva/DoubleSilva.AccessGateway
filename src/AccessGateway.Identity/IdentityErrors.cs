namespace AccessGateway.Identity;

/// <summary>Campo da identidade a que um erro se refere.</summary>
public enum IdentityField
{
    FullName,
    Username,
    Email,
    Cpf,
    Phone,
    Status,
}

/// <summary>Código estável do erro (para API, tradução e testes). Nunca carrega o valor informado.</summary>
public enum IdentityErrorCode
{
    /// <summary>Campo obrigatório ausente ou vazio.</summary>
    Required,

    /// <summary>Menor que o mínimo permitido.</summary>
    TooShort,

    /// <summary>Maior que o máximo permitido.</summary>
    TooLong,

    /// <summary>Contém caractere fora do conjunto permitido.</summary>
    InvalidCharacters,

    /// <summary>Formato inválido para o campo.</summary>
    InvalidFormat,

    /// <summary>CPF com dígitos verificadores errados.</summary>
    InvalidCheckDigits,

    /// <summary>CPF com todos os dígitos iguais (ex.: 111.111.111-11), que passa no cálculo mas não é emitido.</summary>
    RepeatedDigits,

    /// <summary>Username reservado para contas técnicas ou administrativas.</summary>
    Reserved,

    /// <summary>Código de país ou DDD inexistente.</summary>
    InvalidArea,

    /// <summary>Valor já usado por outra identidade (resultado da verificação de unicidade).</summary>
    AlreadyInUse,

    /// <summary>Transição de status não permitida.</summary>
    InvalidTransition,
}

/// <summary>
/// Erro de validação SEM dados sensíveis: só o campo e o código. A mensagem é fixa por código, nunca repete o que foi digitado
/// (nome, e-mail, CPF ou telefone não podem aparecer em logs, respostas de erro ou exceções).
/// </summary>
public sealed record IdentityError(IdentityField Field, IdentityErrorCode Code)
{
    public string Message => Code switch
    {
        IdentityErrorCode.Required => "Campo obrigatório.",
        IdentityErrorCode.TooShort => "Valor curto demais.",
        IdentityErrorCode.TooLong => "Valor longo demais.",
        IdentityErrorCode.InvalidCharacters => "Contém caracteres não permitidos.",
        IdentityErrorCode.InvalidFormat => "Formato inválido.",
        IdentityErrorCode.InvalidCheckDigits => "Dígitos verificadores inválidos.",
        IdentityErrorCode.RepeatedDigits => "Sequência de dígitos inválida.",
        IdentityErrorCode.Reserved => "Valor reservado.",
        IdentityErrorCode.InvalidArea => "Código de país ou de área inválido.",
        IdentityErrorCode.AlreadyInUse => "Valor já em uso.",
        _ => "Transição de status não permitida.",
    };

    public override string ToString() => $"{Field}: {Code}";
}

/// <summary>Resultado de uma validação: o valor normalizado OU a lista de erros (nunca os dois).</summary>
public sealed class Result<T>
{
    private readonly T? _value;

    private Result(T? value, IReadOnlyList<IdentityError> errors)
    {
        _value = value;
        Errors = errors;
    }

    public bool IsSuccess => Errors.Count == 0;

    public IReadOnlyList<IdentityError> Errors { get; }

    /// <exception cref="IdentityValidationException">se o resultado for de falha.</exception>
    public T Value => IsSuccess ? _value! : throw new IdentityValidationException(Errors);

    internal static Result<T> Ok(T value) => new(value, []);

    internal static Result<T> Fail(IReadOnlyList<IdentityError> errors) => new(default, errors.Count > 0 ? errors : throw new ArgumentException("Falha sem erros.", nameof(errors)));

    internal static Result<T> Fail(IdentityField field, IdentityErrorCode code) => Fail([new IdentityError(field, code)]);

    public override string ToString() => IsSuccess ? "sucesso" : string.Join("; ", Errors);
}

/// <summary>Validação recusada. A mensagem lista apenas campos e códigos, nunca valores.</summary>
public sealed class IdentityValidationException(IReadOnlyList<IdentityError> errors)
    : Exception("Identidade inválida: " + string.Join("; ", errors))
{
    public IReadOnlyList<IdentityError> Errors { get; } = errors;
}
