namespace AccessGateway.Lldap.Graph;

/// <summary>Tradução dos erros do LLDAP 0.6.3 (só texto) para <see cref="LldapException"/>. O texto bruto é descartado aqui.</summary>
internal static class Failures
{
    public static WriteOutcome NotApplied(bool isWrite) => isWrite ? WriteOutcome.NotApplied : WriteOutcome.NotApplicable;

    public static LldapException Simple(LldapErrorKind kind, string operation, bool isWrite, Exception? inner = null)
        => new(kind, operation, NotApplied(isWrite), inner: inner);

    /// <summary>Erro de transporte antes de qualquer resposta. <paramref name="provenNotSent"/>: a falha ocorreu antes de a escrita sair.</summary>
    public static LldapException Transport(string operation, bool isWrite, bool provenNotSent, Exception inner)
        => isWrite && !provenNotSent
            ? new(LldapErrorKind.OutcomeUnknown, operation, WriteOutcome.Unknown, inner: inner)
            : new(LldapErrorKind.Unavailable, operation, NotApplied(isWrite), inner: inner);

    public static LldapException Timeout(string operation, bool isWrite, bool requestMayHaveBeenSent)
        => isWrite && requestMayHaveBeenSent
            ? new(LldapErrorKind.OutcomeUnknown, operation, WriteOutcome.Unknown)
            : new(LldapErrorKind.Timeout, operation, NotApplied(isWrite));

    public static bool IsConnectFailure(HttpRequestException e)
        => e.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError
            or HttpRequestError.SecureConnectionError or HttpRequestError.ProxyTunnelError;

    /// <summary>Classifica a primeira mensagem de erro do GraphQL. O servidor respondeu: nada foi aplicado.</summary>
    public static LldapException FromGraphQl(string operation, bool isWrite, string message)
    {
        var kind = LldapErrorKind.Rejected;
        var field = LldapConflictField.None;
        if (message.Contains("UNIQUE constraint failed", StringComparison.Ordinal))
        {
            kind = LldapErrorKind.Conflict;
            field = message.Contains("users.user_id", StringComparison.Ordinal) ? LldapConflictField.Username
                : message.Contains("users.lowercase_email", StringComparison.Ordinal) ? LldapConflictField.Email
                : LldapConflictField.Other;
        }
        else if (message.StartsWith("Entity not found", StringComparison.Ordinal)
                 || message.Contains("None of the records are updated", StringComparison.Ordinal))
        {
            kind = LldapErrorKind.NotFound;
        }
        else if (message.StartsWith("Unauthorized", StringComparison.OrdinalIgnoreCase)
                 || message.Contains("Insufficient", StringComparison.OrdinalIgnoreCase))
        {
            kind = LldapErrorKind.PermissionDenied;
        }

        return new LldapException(kind, operation, NotApplied(isWrite), field);
    }
}
