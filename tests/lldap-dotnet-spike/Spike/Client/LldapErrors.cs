namespace LldapDotnetSpike.Client;

/// <summary>Falhas do LLDAP classificadas para o chamador. As mensagens nunca incluem senha, token nem corpo da requisição.</summary>
public enum LldapErrorKind
{
    Unavailable,     // conexão recusada, DNS, timeout
    Unauthenticated, // credencial recusada (HTTP 401 / LDAP 49)
    Forbidden,       // autenticado, sem permissão para a operação
    NotFound,
    Conflict,        // violação de unicidade (username, e-mail, associação já existente)
    Invalid,         // entrada recusada pelo LLDAP (nome de atributo, tipo, senha curta...)
    Unknown,
}

public sealed class LldapException(LldapErrorKind kind, string message, Exception? inner = null) : Exception(message, inner)
{
    public LldapErrorKind Kind { get; } = kind;

    /// <summary>Retentar sem efeito colateral só faz sentido para indisponibilidade; o resto precisa de decisão do chamador.</summary>
    public bool IsTransient => Kind == LldapErrorKind.Unavailable;

    /// <summary>Classifica a mensagem de erro do GraphQL do LLDAP 0.6.3 (observada no laboratório; não há código de erro estruturado).</summary>
    public static LldapErrorKind ClassifyGraphQl(string message)
    {
        if (message.Contains("UNIQUE constraint failed", StringComparison.Ordinal)) return LldapErrorKind.Conflict;
        if (message.StartsWith("Entity not found", StringComparison.Ordinal)
            || message.Contains("None of the records are updated", StringComparison.Ordinal)) return LldapErrorKind.NotFound;
        if (message.Contains("Unauthorized", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Insufficient", StringComparison.OrdinalIgnoreCase)
            || message.Contains("not allowed", StringComparison.OrdinalIgnoreCase)) return LldapErrorKind.Forbidden;
        if (message.Contains("Bad request", StringComparison.OrdinalIgnoreCase)
            || message.Contains("deserializing", StringComparison.OrdinalIgnoreCase)
            || message.Contains("Invalid", StringComparison.OrdinalIgnoreCase)
            || message.Contains("is not defined in the schema", StringComparison.Ordinal)
            || message.Contains("Unknown field", StringComparison.Ordinal)) return LldapErrorKind.Invalid;
        return LldapErrorKind.Unknown;
    }
}
