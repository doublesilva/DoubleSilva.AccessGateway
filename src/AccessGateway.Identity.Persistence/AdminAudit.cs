using System.Text.RegularExpressions;
using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>Operações administrativas auditáveis (valores estáveis gravados no banco).</summary>
public enum AdminAuditOperation
{
    CreateUser,
    UpdateUser,
    ActivateUser,
    DisableUser,

    /// <summary>T09.7.1 — emissão de convite administrativo.</summary>
    CreateInvitation,

    /// <summary>T09.7.2 — aceitação de convite (evento de SISTEMA: origem explícita, sem ator administrativo).</summary>
    AcceptInvitation,

    /// <summary>T09.7.3 — senha inicial definida no diretório (evento de SISTEMA; nunca a senha nem o token).</summary>
    SetPassword,

    /// <summary>T09.7.5 — revogação administrativa de convite (o convite vai em <c>invitation_id</c>).</summary>
    RevokeInvitation,

    /// <summary>T09.9.1 — catálogo de aplicações (o identificador da aplicação vai em <c>application_id</c>).</summary>
    CreateApplication,

    UpdateApplication,

    /// <summary>T09.9.1 — primeiro vínculo de acesso identidade × aplicação.</summary>
    GrantApplicationAccess,

    /// <summary>T09.9.1 — troca de nível (User ⇄ Admin) de um vínculo existente.</summary>
    ChangeApplicationAccess,

    RevokeApplicationAccess,

    /// <summary>T09.9.2 — vínculo explícito entre uma identidade OIDC (emissor + subject) e um PersonId. O subject NÃO vai para a auditoria.</summary>
    LinkOidcIdentity,

    UnlinkOidcIdentity,
}

/// <summary>
/// Resultado registrado. <see cref="Succeeded"/> só existe em evento de ALTERAÇÃO CONFIRMADA (gravado na mesma transação da identidade e da outbox);
/// os demais são registros de TENTATIVA, independentes da transação da alteração.
/// </summary>
public enum AdminAuditResult
{
    Succeeded,
    NoChanges,
    ValidationRejected,
    Conflict,
    VersionConflict,
    NotFound,
    Failed,
    OutcomeUnknown,
}

/// <summary>
/// Quem fez e em que requisição: o administrador é identificado por <c>issuer</c> + <c>sub</c> do JWT validado (nunca username, e-mail ou o token) e a
/// requisição por um identificador de correlação gerado pelo servidor. Sem dados pessoais.
/// </summary>
public sealed record AdminAuditEntry
{
    public const int MaxLength = 256;

    private static readonly Regex Safe = new("^[\\x21-\\x7E]{1,256}\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant); // ASCII imprimível, sem espaço nem controle

    private AdminAuditEntry(string actorIssuer, string actorSubject, AdminAuditOperation operation, string correlationId)
    {
        ActorIssuer = actorIssuer;
        ActorSubject = actorSubject;
        Operation = operation;
        CorrelationId = correlationId;
    }

    public string ActorIssuer { get; }

    public string ActorSubject { get; }

    public AdminAuditOperation Operation { get; }

    public string CorrelationId { get; }

    /// <summary><c>null</c> se algum dado for ausente, longo demais ou com caracteres fora de ASCII imprimível (o chamador então não executa o comando).</summary>
    public static AdminAuditEntry? TryCreate(string? actorIssuer, string? actorSubject, AdminAuditOperation operation, string? correlationId)
        => Enum.IsDefined(operation) && actorIssuer is not null && actorSubject is not null && correlationId is not null
           && Safe.IsMatch(actorIssuer) && Safe.IsMatch(actorSubject) && Safe.IsMatch(correlationId)
            ? new AdminAuditEntry(actorIssuer, actorSubject, operation, correlationId)
            : null;

    /// <summary>Sem o identificador do administrador.</summary>
    public override string ToString() => $"AdminAuditEntry({Operation})";
}

/// <summary>Escrita de eventos de auditoria. O papel da API só tem INSERT na tabela (sem SELECT, UPDATE ou DELETE).</summary>
public sealed class AdminAuditWriter(NpgsqlDataSource dataSource)
{
    private static readonly Regex ErrorCode = new("^[A-Za-z][A-Za-z0-9_.-]{0,63}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private const string InsertSql =
        "INSERT INTO identity.admin_audit_events (event_id, actor_issuer, actor_subject, person_id, operation, result, correlation_id, error_code, confirmed_change, invitation_id, application_id) "
        + "VALUES (@id, @iss, @sub, @person, @op, @res, @corr, @err, @confirmed, @inv, @app)";

    /// <summary>
    /// Evento de ALTERAÇÃO CONFIRMADA: executado dentro da transação já aberta da identidade e da outbox (mesma conexão). Qualquer falha propaga e a
    /// transação inteira é desfeita.
    /// </summary>
    internal static async Task InsertConfirmedAsync(NpgsqlTransaction transaction, AdminAuditEntry entry, Guid? personId, CancellationToken ct, Guid? invitationId = null, Guid? applicationId = null)
    {
        await using var cmd = new NpgsqlCommand(InsertSql, transaction.Connection, transaction);
        Bind(cmd, entry, personId, AdminAuditResult.Succeeded, null, confirmed: true, invitationId, applicationId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    /// <summary>
    /// Registro de TENTATIVA, em transação própria e independente da alteração. Devolve <c>false</c> (sem lançar) se não foi possível gravar: o chamador
    /// registra o fato em log e NÃO muda a resposta da operação, nem a transforma em confirmação ou negação.
    /// </summary>
    public async Task<bool> RecordAttemptAsync(AdminAuditEntry entry, AdminAuditResult result, Guid? personId, string? errorCode, CancellationToken ct = default, Guid? invitationId = null, Guid? applicationId = null)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (result == AdminAuditResult.Succeeded) throw new ArgumentException("'Succeeded' só é gravado junto da alteração confirmada.", nameof(result));
        try
        {
            await using var cmd = dataSource.CreateCommand(InsertSql);
            Bind(cmd, entry, personId, result, errorCode, confirmed: false, invitationId, applicationId);
            await cmd.ExecuteNonQueryAsync(ct);
            return true;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return false;
        }
    }

    private static void Bind(NpgsqlCommand cmd, AdminAuditEntry entry, Guid? personId, AdminAuditResult result, string? errorCode, bool confirmed, Guid? invitationId = null, Guid? applicationId = null)
    {
        cmd.Parameters.Add(new NpgsqlParameter("app", NpgsqlTypes.NpgsqlDbType.Uuid) { Value = (object?)applicationId ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter("inv", NpgsqlTypes.NpgsqlDbType.Uuid) { Value = (object?)invitationId ?? DBNull.Value });
        cmd.Parameters.AddWithValue("id", Guid.NewGuid());
        cmd.Parameters.AddWithValue("iss", entry.ActorIssuer);
        cmd.Parameters.AddWithValue("sub", entry.ActorSubject);
        cmd.Parameters.AddWithValue("person", (object?)personId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("op", entry.Operation.ToString());
        cmd.Parameters.AddWithValue("res", result.ToString());
        cmd.Parameters.AddWithValue("corr", entry.CorrelationId);
        cmd.Parameters.AddWithValue("err", errorCode is not null && ErrorCode.IsMatch(errorCode) ? errorCode : DBNull.Value); // só códigos curtos; nunca texto livre
        cmd.Parameters.AddWithValue("confirmed", confirmed);
    }
}
