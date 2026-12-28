namespace AccessGateway.Identity.Application.Provisioning;

/// <summary>
/// Nomes dos atributos e do grupo que representam o vínculo e as evidências no diretório (T09.5.10: o LLDAP 0.6.3 só aceita letras, dígitos e hífen em nomes de atributo e os grava em minúsculas; sublinhado é recusado, por isso o prefixo é "gateway-").
/// <list type="bullet">
/// <item><c>gateway-person-id</c>: o <c>PersonId</c> (uuid em texto, formato "D", minúsculo). Imutável depois de gravado. É o vínculo; o username não é.</item>
/// <item><c>gateway-profile-version</c> / <c>gateway-access-version</c>: maior versão da identidade EFETIVAMENTE aplicada ao perfil / ao acesso (concluída, não intencionada).</item>
/// <item><c>gateway-profile-applying</c> / <c>gateway-access-applying</c>: marca de intenção gravada ANTES da mudança. Se for maior que a versão aplicada, a escrita ficou no meio.</item>
/// <item>grupo <c>gateway-disabled</c>: acesso bloqueado. Que ele bloqueie o login ainda será validado na integração.</item>
/// </list>
/// Dois marcadores separados (perfil e acesso) evitam que uma escrita de perfil seja lida como prova de uma mudança de acesso.
/// </summary>
public static class DirectoryEvidence
{
    public const string PersonId = "gateway-person-id";
    public const string ProfileVersion = "gateway-profile-version";
    public const string AccessVersion = "gateway-access-version";
    public const string ProfileApplying = "gateway-profile-applying";
    public const string AccessApplying = "gateway-access-applying";
    public const string BlockedGroup = "gateway-disabled";
}

/// <summary>Perfil escrito no diretório. Sem CPF, senha, token ou segredo.</summary>
public sealed record DirectoryProfile(string Username, string FullName, string Email, string? Phone)
{
    public override string ToString() => "DirectoryProfile(***)";
}

/// <summary>Cria a conta SEMPRE bloqueada e sem senha (não há parâmetro de acesso: criar nunca libera). <see cref="AppliedVersion"/> é a versão dos dados que estão sendo escritos.</summary>
public sealed record CreateDirectoryUser(Guid PersonId, DirectoryProfile Profile, long AppliedVersion)
{
    public override string ToString() => $"CreateDirectoryUser({PersonId}, v{AppliedVersion})";
}

public sealed record UpdateDirectoryUser(Guid PersonId, DirectoryProfile Profile, long AppliedVersion)
{
    public override string ToString() => $"UpdateDirectoryUser({PersonId}, v{AppliedVersion})";
}

public sealed record SetDirectoryAccess(Guid PersonId, AccessState Access, long AppliedVersion)
{
    public override string ToString() => $"SetDirectoryAccess({PersonId}, {Access}, v{AppliedVersion})";
}

/// <summary>
/// Resultado de uma escrita. O diretório não oferece transação entre atributos, grupos e contas, então o contrato admite resultados parciais e
/// desconhecidos explicitamente; <see cref="Applied"/> só é devolvido depois que a EVIDÊNCIA final foi gravada e confirmada.
/// </summary>
public enum DirectoryWriteStatus
{
    /// <summary>Todas as etapas e a evidência final foram gravadas e confirmadas por esta chamada.</summary>
    Applied,

    /// <summary>O diretório já estava no estado pedido (mesmo vínculo, mesma versão): nada foi escrito.</summary>
    AlreadyApplied,

    /// <summary>O diretório já reflete uma versão MAIS NOVA: a escrita foi recusada para não regredir.</summary>
    AlreadyNewer,

    /// <summary>Username de outra identidade ou de conta técnica, vínculo existente com outro username, ou conta incompleta: nada foi escrito.</summary>
    Conflict,

    /// <summary>Não há conta ligada a esta pessoa (para Update/SetAccess): nada foi escrito.</summary>
    NotFound,

    /// <summary>Falha COMPROVADA antes de qualquer escrita (ex.: não conectou).</summary>
    NotExecuted,

    /// <summary>Algumas etapas foram escritas e outra falhou: a evidência final NÃO existe. Não é provisionamento concluído.</summary>
    Partial,

    /// <summary>Não se sabe se ou até onde a escrita ocorreu (timeout, resposta perdida).</summary>
    Unknown,
}

public sealed record DirectoryWriteResult(DirectoryWriteStatus Status, string Code)
{
    public static DirectoryWriteResult Of(DirectoryWriteStatus status, string? code = null) => new(status, code ?? status.ToString());
}

/// <summary>
/// Escritas idempotentes no diretório, uma por tipo de operação. Regras do contrato:
/// <list type="bullet">
/// <item>o vínculo é o <c>PersonId</c>; username de outra pessoa/conta técnica é <c>Conflict</c>; o vínculo nunca é substituído;</item>
/// <item>a evidência de versão é gravada POR ÚLTIMO e só com a versão efetivamente aplicada; uma marca de intenção vem antes;</item>
/// <item>versão menor que a já aplicada não sobrescreve (<c>AlreadyNewer</c>);</item>
/// <item>repetir a mesma escrita não duplica nem regride (<c>AlreadyApplied</c>) e retoma uma escrita parcial.</item>
/// </list>
/// </summary>
public interface IDirectoryWriter
{
    Task<DirectoryWriteResult> CreateUserAsync(CreateDirectoryUser request, CancellationToken cancellationToken);

    Task<DirectoryWriteResult> UpdateUserAsync(UpdateDirectoryUser request, CancellationToken cancellationToken);

    Task<DirectoryWriteResult> SetAccessStateAsync(SetDirectoryAccess request, CancellationToken cancellationToken);
}

/// <summary>
/// Executor que traduz a operação da outbox em escrita no diretório e o resultado da escrita em desfecho de execução. A versão escrita é a da
/// identidade LIDA agora (<c>work.Identity.Version</c>), nunca uma versão futura; o acesso vem do tipo/estado (CreateUser sempre bloqueado).
/// </summary>
public sealed class DirectoryProvisioningExecutor(IDirectoryWriter writer) : IProvisioningExecutor
{
    public async Task<ProvisioningExecutionResult> ExecuteAsync(ProvisioningWork work, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(work);
        var identity = work.Identity;
        var profile = new DirectoryProfile(identity.Username, identity.FullName, identity.Email, identity.Phone);
        var version = identity.Version;
        var result = work.Kind switch
        {
            AccessGateway.Identity.Persistence.ProvisioningKind.CreateUser => await writer.CreateUserAsync(new CreateDirectoryUser(work.PersonId, profile, version), cancellationToken),
            AccessGateway.Identity.Persistence.ProvisioningKind.UpdateUser => await writer.UpdateUserAsync(new UpdateDirectoryUser(work.PersonId, profile, version), cancellationToken),
            AccessGateway.Identity.Persistence.ProvisioningKind.SetAccessState => await writer.SetAccessStateAsync(new SetDirectoryAccess(work.PersonId, work.DesiredAccess ?? AccessState.Blocked, version), cancellationToken),
            _ => throw new InvalidOperationException("Tipo de operação desconhecido."),
        };
        return Map(result);
    }

    internal static ProvisioningExecutionResult Map(DirectoryWriteResult r) => r.Status switch
    {
        DirectoryWriteStatus.Applied or DirectoryWriteStatus.AlreadyApplied or DirectoryWriteStatus.AlreadyNewer => ProvisioningExecutionResult.ConfirmedSuccess(),
        DirectoryWriteStatus.Conflict => ProvisioningExecutionResult.ConfirmedFailure(r.Code),
        DirectoryWriteStatus.NotFound => ProvisioningExecutionResult.ConfirmedFailure("AccountMissing"),
        DirectoryWriteStatus.NotExecuted => ProvisioningExecutionResult.TransientFailure(r.Code),
        DirectoryWriteStatus.Partial => ProvisioningExecutionResult.OutcomeUnknown("PartialWrite"),
        _ => ProvisioningExecutionResult.OutcomeUnknown("WriteUnknown"),
    };
}
