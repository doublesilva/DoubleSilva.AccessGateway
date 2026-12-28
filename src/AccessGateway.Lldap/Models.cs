namespace AccessGateway.Lldap;

public sealed record LldapUser(
    string UserId,
    string Email,
    string DisplayName,
    Guid Uuid,
    DateTimeOffset CreatedAt,
    IReadOnlyDictionary<string, IReadOnlyList<string>> Attributes,
    IReadOnlyList<string> Groups);

public sealed record LldapGroup(int Id, string Name, IReadOnlyList<string> Members);

/// <summary>Dados de criação. O LLDAP não valida formato de username nem de e-mail: isso é responsabilidade de quem chama.</summary>
public sealed record NewLldapUser(
    string UserId,
    string Email,
    string DisplayName,
    IReadOnlyDictionary<string, IReadOnlyList<string>>? Attributes = null);

/// <summary>Atualização parcial: só o que não for nulo muda.</summary>
public sealed record LldapUserUpdate(string? Email = null, string? DisplayName = null);

public enum ChangeResult
{
    /// <summary>A alteração foi feita agora.</summary>
    Applied,

    /// <summary>O estado pedido já existia (operação repetida); nada mudou.</summary>
    AlreadyInState,
}
