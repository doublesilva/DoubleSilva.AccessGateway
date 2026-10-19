namespace AccessGateway.Identity;

/// <summary>Chaves que precisam ser únicas entre identidades humanas.</summary>
public sealed record UniqueIdentityKeys(Username Username, EmailAddress Email, Cpf Cpf)
{
    public static UniqueIdentityKeys Of(HumanIdentity identity) => new(identity.Username, identity.Email, identity.Cpf);

    public override string ToString() => $"UniqueIdentityKeys(username={Username})";
}

/// <summary>
/// Contrato da verificação de unicidade (implementado fora do domínio; nenhum armazenamento aqui).
/// <list type="bullet">
/// <item><b>Username</b>: único e case-insensitive, contando também usernames já usados e liberados (tombstones), porque reutilizar um
/// username herda o <c>sub</c> OIDC de outra pessoa (T09.3.9b.1).</item>
/// <item><b>E-mail</b>: único sem diferenciar caixa (já normalizado em minúsculas).</item>
/// <item><b>CPF</b>: único; a implementação decide como compará-lo SEM guardá-lo em texto claro (ex.: índice sobre HMAC — fora desta tarefa).</item>
/// </list>
/// A verificação é <b>consultiva</b> (melhora a mensagem ao usuário); a garantia final contra corrida é a restrição única do armazenamento
/// (PostgreSQL e, para username/e-mail, o próprio LLDAP).
/// </summary>
public interface IIdentityUniquenessChecker
{
    /// <param name="keys">valores a verificar.</param>
    /// <param name="excludingPersonId">a própria identidade, numa edição (os valores dela não contam como conflito).</param>
    /// <returns>os campos em conflito (vazio = nenhum).</returns>
    Task<IReadOnlyCollection<IdentityField>> FindConflictsAsync(UniqueIdentityKeys keys, Guid? excludingPersonId, CancellationToken cancellationToken = default);
}

/// <summary>Validação completa de um cadastro: formato dos cinco campos e, se válidos, unicidade pelo contrato.</summary>
public static class HumanIdentityRegistration
{
    /// <summary>
    /// Devolve a identidade nova (<see cref="IdentityStatus.Pending"/>) ou os erros: primeiro os de formato (sem consultar a unicidade),
    /// depois um <see cref="IdentityErrorCode.AlreadyInUse"/> por campo em conflito. Não grava nada.
    /// </summary>
    public static async Task<Result<HumanIdentity>> ValidateNewAsync(Guid personId, HumanIdentityInput input, IIdentityUniquenessChecker checker,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(checker);
        var identity = HumanIdentity.Register(personId, input);
        if (!identity.IsSuccess) return identity;
        var conflicts = await checker.FindConflictsAsync(UniqueIdentityKeys.Of(identity.Value), null, cancellationToken);
        return conflicts.Count == 0
            ? identity
            : Result<HumanIdentity>.Fail(conflicts.Distinct().Order().Select(f => new IdentityError(f, IdentityErrorCode.AlreadyInUse)).ToList());
    }
}
