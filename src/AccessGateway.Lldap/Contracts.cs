namespace AccessGateway.Lldap;

/// <summary>
/// Diretório de usuários, grupos e atributos (GraphQL do LLDAP). Todas as falhas são <see cref="LldapException"/>; cancelamento é
/// <see cref="OperationCanceledException"/> (uma escrita cancelada depois de enviada pode ter sido aplicada).
/// Não há exclusão de usuário, renomeação de username nem criação de atributos no esquema (fora do escopo).
/// </summary>
public interface ILldapDirectory
{
    /// <exception cref="LldapException">NotFound se não existir.</exception>
    Task<LldapUser> GetUserAsync(string userId, CancellationToken cancellationToken = default);

    /// <summary>Lista usuários; com <paramref name="groupName"/>, só os membros do grupo.</summary>
    Task<IReadOnlyList<LldapUser>> ListUsersAsync(string? groupName = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Cria o usuário SEM senha (o GraphQL não aceita; use <see cref="ILdapPasswordService"/>). Username/e-mail repetidos: Conflict com
    /// <see cref="LldapException.ConflictField"/>. O LLDAP garante a unicidade mesmo sob concorrência.
    /// </summary>
    Task<LldapUser> CreateUserAsync(NewLldapUser user, CancellationToken cancellationToken = default);

    /// <summary>Atualiza nome e/ou e-mail. O username e o uuid não mudam.</summary>
    Task UpdateUserAsync(string userId, LldapUserUpdate update, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<LldapGroup>> GetGroupsAsync(CancellationToken cancellationToken = default);

    /// <summary>Repetir devolve <see cref="ChangeResult.AlreadyInState"/>. Grupo inexistente: NotFound.</summary>
    Task<ChangeResult> AddUserToGroupAsync(string userId, string groupName, CancellationToken cancellationToken = default);

    /// <summary>Repetir (não era membro) devolve <see cref="ChangeResult.AlreadyInState"/>.</summary>
    Task<ChangeResult> RemoveUserFromGroupAsync(string userId, string groupName, CancellationToken cancellationToken = default);

    /// <summary>
    /// Substitui TODOS os valores de cada atributo personalizado informado (atributos de lista incluídos). O atributo precisa existir no esquema
    /// (senão Rejected). Sem controle de versão no LLDAP: dois escritores simultâneos na mesma lista → o último vence; serialize no chamador.
    /// </summary>
    Task SetAttributesAsync(string userId, IReadOnlyDictionary<string, IReadOnlyList<string>> attributes, CancellationToken cancellationToken = default);

    /// <summary>Remove os atributos por inteiro. Atributo já ausente é aceito.</summary>
    Task RemoveAttributesAsync(string userId, IReadOnlyCollection<string> attributeNames, CancellationToken cancellationToken = default);

    /// <summary>
    /// Remove valores de um atributo de lista (lê, subtrai e regrava; apaga o atributo se sobrar nada). NÃO é atômico: mesma ressalva de
    /// <see cref="SetAttributesAsync"/>. Nenhum valor presente → <see cref="ChangeResult.AlreadyInState"/>.
    /// </summary>
    Task<ChangeResult> RemoveAttributeValuesAsync(string userId, string attributeName, IReadOnlyCollection<string> values, CancellationToken cancellationToken = default);
}

/// <summary>Senhas via LDAP Password Modify (RFC 3062). Credencial LDAP separada da do GraphQL.</summary>
public interface ILdapPasswordService
{
    /// <summary>
    /// Define ou redefine a senha. O servidor NÃO impõe tamanho mínimo nem exige a senha antiga: a política é de quem chama. A senha só existe em
    /// memória durante a chamada. Timeout depois do envio → OutcomeUnknown (use <see cref="VerifyPasswordAsync"/> ou repita: é idempotente).
    /// </summary>
    Task SetPasswordAsync(string userId, string newPassword, CancellationToken cancellationToken = default);

    /// <summary>Confere a senha por bind do próprio usuário. <c>false</c> só para credencial recusada; indisponibilidade lança.</summary>
    Task<bool> VerifyPasswordAsync(string userId, string password, CancellationToken cancellationToken = default);
}
