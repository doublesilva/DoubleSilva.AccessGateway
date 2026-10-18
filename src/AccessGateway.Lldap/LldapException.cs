namespace AccessGateway.Lldap;

/// <summary>Classe do erro, estável entre versões do LLDAP (o LLDAP 0.6.3 só devolve texto; a tradução fica dentro da biblioteca).</summary>
public enum LldapErrorKind
{
    /// <summary>Usuário ou grupo inexistente.</summary>
    NotFound,

    /// <summary>Username ou e-mail já em uso (ver <see cref="LldapException.ConflictField"/>).</summary>
    Conflict,

    /// <summary>Autenticada, mas a conta técnica não tem permissão para a operação.</summary>
    PermissionDenied,

    /// <summary>A credencial da conta técnica (ou a senha verificada) foi recusada.</summary>
    InvalidCredentials,

    /// <summary>LLDAP inacessível (conexão recusada, DNS, TLS recusado, fila de operações cheia).</summary>
    Unavailable,

    /// <summary>Prazo esgotado SEM que a operação tenha sido enviada (leituras, ou escritas ainda na fase de conexão).</summary>
    Timeout,

    /// <summary>O LLDAP entendeu e recusou a operação (entrada inválida, atributo fora do esquema...).</summary>
    Rejected,

    /// <summary>Falha de comunicação DEPOIS de enviar uma escrita: ela pode ou não ter sido aplicada. Verifique o estado antes de repetir.</summary>
    OutcomeUnknown,
}

/// <summary>O que se sabe sobre o efeito de uma operação que falhou.</summary>
public enum WriteOutcome
{
    /// <summary>Operação de leitura.</summary>
    NotApplicable,

    /// <summary>Falha comprovada antes do envio, ou recusa explícita do servidor: nada foi alterado.</summary>
    NotApplied,

    /// <summary>Resultado desconhecido (timeout ou queda da conexão depois do envio).</summary>
    Unknown,
}

public enum LldapConflictField
{
    None,
    Username,
    Email,
    Other,
}

/// <summary>
/// Único tipo de erro da biblioteca. A mensagem é fixa e segura para log: nunca contém texto do servidor, senha, token, URL com credencial
/// nem dados do usuário. O detalhe bruto do LLDAP não é exposto.
/// </summary>
public sealed class LldapException : Exception
{
    internal LldapException(LldapErrorKind kind, string operation, WriteOutcome outcome, LldapConflictField field = LldapConflictField.None, Exception? inner = null)
        : base($"LLDAP {operation}: {Describe(kind)}", inner)
    {
        Kind = kind;
        Operation = operation;
        WriteOutcome = outcome;
        ConflictField = field;
    }

    public LldapErrorKind Kind { get; }

    /// <summary>Nome lógico da operação (por exemplo <c>CreateUser</c>).</summary>
    public string Operation { get; }

    public WriteOutcome WriteOutcome { get; }

    public LldapConflictField ConflictField { get; }

    /// <summary>Repetir é seguro e pode ajudar: indisponibilidade ou timeout com a garantia de que nada foi aplicado.</summary>
    public bool IsRetryableSafely => Kind is LldapErrorKind.Unavailable or LldapErrorKind.Timeout && WriteOutcome != WriteOutcome.Unknown;

    private static string Describe(LldapErrorKind kind) => kind switch
    {
        LldapErrorKind.NotFound => "recurso não encontrado.",
        LldapErrorKind.Conflict => "valor já em uso.",
        LldapErrorKind.PermissionDenied => "permissão insuficiente da conta técnica.",
        LldapErrorKind.InvalidCredentials => "credencial recusada.",
        LldapErrorKind.Unavailable => "serviço indisponível.",
        LldapErrorKind.Timeout => "tempo esgotado antes do envio.",
        LldapErrorKind.Rejected => "operação rejeitada.",
        _ => "resultado desconhecido após falha de comunicação.",
    };
}
