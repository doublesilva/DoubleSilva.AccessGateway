using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

using AccessGateway.Lldap.Graph;

namespace AccessGateway.Lldap;

/// <summary>
/// <see cref="ILldapDirectory"/> sobre o GraphQL administrativo do LLDAP 0.6.3. Sem biblioteca GraphQL: consultas fixas com variáveis
/// (nenhuma entrada é concatenada). O <see cref="HttpClient"/> é do chamador (ciclo de vida e handler); use <c>Timeout = Timeout.InfiniteTimeSpan</c>.
/// </summary>
public sealed partial class LldapDirectory : ILldapDirectory, IDisposable
{
    private const string UserFields = "id email displayName uuid creationDate attributes{name value} groups{displayName}";

    private static readonly HashSet<string> NativeAttributes = new(StringComparer.OrdinalIgnoreCase)
    {
        "avatar", "creation_date", "display_name", "first_name", "last_name", "mail", "modified_date", "password_modified_date", "user_id", "uuid",
    };

    private readonly AdminSession _session;
    private readonly GraphQlTransport _transport;

    public LldapDirectory(HttpClient httpClient, LldapGraphQlOptions options, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _session = new AdminSession(httpClient, options, timeProvider ?? TimeProvider.System);
        _transport = new GraphQlTransport(httpClient, options, _session);
    }

    /// <summary>Logins feitos até agora (diagnóstico).</summary>
    internal int LoginCount => _session.LoginCount;

    public async Task<LldapUser> GetUserAsync(string userId, CancellationToken cancellationToken = default)
    {
        Require(userId, nameof(userId));
        var data = await _transport.ExecuteAsync("GetUser", false, $"query($id:String!){{user(userId:$id){{{UserFields}}}}}", new { id = userId }, cancellationToken);
        return ParseUser(data.GetProperty("user"));
    }

    public async Task<IReadOnlyList<LldapUser>> ListUsersAsync(string? groupName = null, CancellationToken cancellationToken = default)
    {
        var filter = groupName is null ? null : new { memberOf = groupName };
        var data = await _transport.ExecuteAsync("ListUsers", false, $"query($f:RequestFilter){{users(filters:$f){{{UserFields}}}}}", new { f = filter }, cancellationToken);
        return data.GetProperty("users").EnumerateArray().Select(ParseUser).ToList();
    }

    public async Task<LldapUser> CreateUserAsync(NewLldapUser user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        Require(user.UserId, nameof(user.UserId));
        Require(user.Email, nameof(user.Email));
        var attributes = user.Attributes is null ? null : ToAttributeInput(user.Attributes);
        var data = await _transport.ExecuteAsync("CreateUser", true,
            $"mutation($u:CreateUserInput!){{createUser(user:$u){{{UserFields}}}}}",
            new { u = new { id = user.UserId, email = user.Email, displayName = user.DisplayName, attributes } }, cancellationToken);
        return ParseUser(data.GetProperty("createUser"));
    }

    public async Task UpdateUserAsync(string userId, LldapUserUpdate update, CancellationToken cancellationToken = default)
    {
        Require(userId, nameof(userId));
        ArgumentNullException.ThrowIfNull(update);
        if (update.Email is null && update.DisplayName is null) throw new ArgumentException("Informe e-mail e/ou nome.", nameof(update));
        await _transport.ExecuteAsync("UpdateUser", true, "mutation($u:UpdateUserInput!){updateUser(user:$u){ok}}",
            new { u = new { id = userId, email = update.Email, displayName = update.DisplayName } }, cancellationToken);
    }

    public async Task<IReadOnlyList<LldapGroup>> GetGroupsAsync(CancellationToken cancellationToken = default)
    {
        var data = await _transport.ExecuteAsync("GetGroups", false, "{groups{id displayName users{id}}}", null, cancellationToken);
        return data.GetProperty("groups").EnumerateArray()
            .Select(g => new LldapGroup(g.GetProperty("id").GetInt32(), g.GetProperty("displayName").GetString()!,
                g.GetProperty("users").EnumerateArray().Select(u => u.GetProperty("id").GetString()!).ToList()))
            .ToList();
    }

    public async Task<ChangeResult> AddUserToGroupAsync(string userId, string groupName, CancellationToken cancellationToken = default)
    {
        Require(userId, nameof(userId));
        var groupId = await ResolveGroupAsync("AddUserToGroup", groupName, cancellationToken);
        try
        {
            await _transport.ExecuteAsync("AddUserToGroup", true, "mutation($u:String!,$g:Int!){addUserToGroup(userId:$u,groupId:$g){ok}}",
                new { u = userId, g = groupId }, cancellationToken);
            return ChangeResult.Applied;
        }
        catch (LldapException e) when (e.Kind == LldapErrorKind.Conflict)
        {
            return ChangeResult.AlreadyInState; // associação já existente
        }
    }

    public async Task<ChangeResult> RemoveUserFromGroupAsync(string userId, string groupName, CancellationToken cancellationToken = default)
    {
        Require(userId, nameof(userId));
        var groupId = await ResolveGroupAsync("RemoveUserFromGroup", groupName, cancellationToken);
        try
        {
            await _transport.ExecuteAsync("RemoveUserFromGroup", true, "mutation($u:String!,$g:Int!){removeUserFromGroup(userId:$u,groupId:$g){ok}}",
                new { u = userId, g = groupId }, cancellationToken);
            return ChangeResult.Applied;
        }
        catch (LldapException e) when (e.Kind == LldapErrorKind.NotFound)
        {
            // O LLDAP usa a mesma mensagem para "não é membro" e "usuário inexistente": desambigua lendo o usuário (lança NotFound se não existir).
            await GetUserAsync(userId, cancellationToken);
            return ChangeResult.AlreadyInState;
        }
    }

    public async Task SetAttributesAsync(string userId, IReadOnlyDictionary<string, IReadOnlyList<string>> attributes, CancellationToken cancellationToken = default)
    {
        Require(userId, nameof(userId));
        ArgumentNullException.ThrowIfNull(attributes);
        if (attributes.Count == 0) throw new ArgumentException("Nenhum atributo informado.", nameof(attributes));
        await UpdateAttributesAsync("SetAttributes", userId, ToAttributeInput(attributes), null, cancellationToken);
    }

    public async Task RemoveAttributesAsync(string userId, IReadOnlyCollection<string> attributeNames, CancellationToken cancellationToken = default)
    {
        Require(userId, nameof(userId));
        ArgumentNullException.ThrowIfNull(attributeNames);
        if (attributeNames.Count == 0) throw new ArgumentException("Nenhum atributo informado.", nameof(attributeNames));
        foreach (var name in attributeNames) ValidateAttributeName(name);
        await UpdateAttributesAsync("RemoveAttributes", userId, null, attributeNames.ToArray(), cancellationToken);
    }

    public async Task<ChangeResult> RemoveAttributeValuesAsync(string userId, string attributeName, IReadOnlyCollection<string> values, CancellationToken cancellationToken = default)
    {
        Require(userId, nameof(userId));
        ValidateAttributeName(attributeName);
        ArgumentNullException.ThrowIfNull(values);
        var current = (await GetUserAsync(userId, cancellationToken)).Attributes.GetValueOrDefault(attributeName);
        if (current is null) return ChangeResult.AlreadyInState;
        var remaining = current.Where(v => !values.Contains(v, StringComparer.Ordinal)).ToList();
        if (remaining.Count == current.Count) return ChangeResult.AlreadyInState;
        if (remaining.Count == 0) await RemoveAttributesAsync(userId, [attributeName], cancellationToken);
        else await SetAttributesAsync(userId, new Dictionary<string, IReadOnlyList<string>> { [attributeName] = remaining }, cancellationToken);
        return ChangeResult.Applied;
    }

    public void Dispose() => _session.Dispose();

    private async Task UpdateAttributesAsync(string operation, string userId, object[]? insert, string[]? remove, CancellationToken ct)
        => await _transport.ExecuteAsync(operation, true, "mutation($u:UpdateUserInput!){updateUser(user:$u){ok}}",
            new { u = new { id = userId, insertAttributes = insert, removeAttributes = remove } }, ct);

    private async Task<int> ResolveGroupAsync(string operation, string groupName, CancellationToken ct)
    {
        Require(groupName, nameof(groupName));
        var data = await _transport.ExecuteAsync(operation, false, "{groups{id displayName}}", null, ct);
        foreach (var g in data.GetProperty("groups").EnumerateArray())
        {
            if (string.Equals(g.GetProperty("displayName").GetString(), groupName, StringComparison.OrdinalIgnoreCase)) return g.GetProperty("id").GetInt32();
        }

        throw new LldapException(LldapErrorKind.NotFound, operation, WriteOutcome.NotApplied);
    }

    private static object[] ToAttributeInput(IReadOnlyDictionary<string, IReadOnlyList<string>> attributes)
    {
        var list = new List<object>();
        foreach (var (name, values) in attributes)
        {
            ValidateAttributeName(name);
            if (values is null || values.Count == 0 || values.Any(v => v is null))
                throw new ArgumentException($"O atributo '{name}' precisa de ao menos um valor (para apagar, use RemoveAttributesAsync).", nameof(attributes));
            list.Add(new { name, value = values.ToArray() });
        }

        return [.. list];
    }

    private static void ValidateAttributeName(string name)
    {
        if (string.IsNullOrEmpty(name) || !AttributeNamePattern().IsMatch(name))
            throw new ArgumentException("Nome de atributo inválido (apenas letras, dígitos e hífen).", nameof(name));
        if (NativeAttributes.Contains(name))
            throw new ArgumentException("Atributos nativos do LLDAP não são alterados por esta API; use UpdateUserAsync para nome e e-mail.", nameof(name));
    }

    private static void Require(string value, string name)
    {
        if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException("Valor obrigatório.", name);
    }

    private static LldapUser ParseUser(JsonElement u)
    {
        var attributes = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach (var a in u.GetProperty("attributes").EnumerateArray())
        {
            var name = a.GetProperty("name").GetString()!;
            if (NativeAttributes.Contains(name)) continue;
            attributes[name] = a.GetProperty("value").EnumerateArray().Select(v => v.GetString()!).ToList();
        }

        return new LldapUser(
            u.GetProperty("id").GetString()!, u.GetProperty("email").GetString()!, u.GetProperty("displayName").GetString()!,
            Guid.Parse(u.GetProperty("uuid").GetString()!),
            DateTimeOffset.Parse(u.GetProperty("creationDate").GetString()!, CultureInfo.InvariantCulture),
            attributes, u.GetProperty("groups").EnumerateArray().Select(g => g.GetProperty("displayName").GetString()!).ToList());
    }

    [GeneratedRegex("^[A-Za-z0-9-]{1,64}$")]
    private static partial Regex AttributeNamePattern();
}
