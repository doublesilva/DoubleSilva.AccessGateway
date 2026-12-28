using System.Net.Http;
using AccessGateway.Lldap;
using Npgsql;

namespace AccessGateway.Identity.Worker;

/// <summary>Soma de um ciclo (somente contagens).</summary>
public sealed record ProcessingTally(int Processed = 0, int Succeeded = 0, int RetryScheduled = 0, int Failed = 0, int RetriesExhausted = 0, int ReconciliationRequired = 0,
    int LeaseLost = 0, int Reconciled = 0, int AwaitingDecision = 0, int StillRequired = 0, bool ReconcileRan = false);

/// <summary>Traduz exceções de infraestrutura em categorias sanitizadas. O texto da exceção nunca é usado nem registrado.</summary>
public static class FailureClassifier
{
    public static FailureKind Classify(Exception e)
    {
        switch (e)
        {
            case LldapException { Kind: LldapErrorKind.InvalidCredentials or LldapErrorKind.PermissionDenied }:
                return FailureKind.LldapAuth;
            case LldapException l when IsTls(l):
                return FailureKind.LldapTls;
            case LldapException:
                return FailureKind.LldapConnection;
            case PostgresException { SqlState: PostgresErrorCodes.InvalidPassword or PostgresErrorCodes.InvalidAuthorizationSpecification }:
                return FailureKind.DbAuth;
            case PostgresException { SqlState: PostgresErrorCodes.InsufficientPrivilege }:
                return FailureKind.DbPrivilege;
            case NpgsqlException:
                return FailureKind.DbConnection;
            default:
                return e.InnerException is not null && e.InnerException != e ? Classify(e.InnerException) : FailureKind.Unexpected;
        }
    }

    private static bool IsTls(Exception e)
    {
        for (var x = e; x is not null; x = x.InnerException!)
        {
            if (x is HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError }) return true;
            if (x is System.Security.Authentication.AuthenticationException) return true;
            if (x.InnerException is null) break;
        }

        return false;
    }
}
