using System.Text.Json;

namespace LldapDotnetSpike.Client;

public sealed record LldapUser(string Id, string Email, string DisplayName, string Uuid, string CreationDate,
    IReadOnlyDictionary<string, string[]> Attributes, IReadOnlyList<LldapGroupRef> Groups);

public sealed record LldapGroupRef(int Id, string DisplayName);

public sealed record LldapAttributeDefinition(string Name, string Type, bool IsList, bool IsEditable);

/// <summary>Operações de diretório sobre o GraphQL. Todas passam variáveis; nenhum valor de entrada é concatenado na consulta.</summary>
public sealed class LldapDirectory(LldapGraphQlClient gql)
{
    private const string UserFields = "id email displayName uuid creationDate attributes{name value} groups{id displayName}";

    public async Task<IReadOnlyList<LldapUser>> ListUsersAsync(object? filter = null, CancellationToken ct = default)
    {
        var data = await gql.ExecuteAsync($"query($f:RequestFilter){{users(filters:$f){{{UserFields}}}}}", new { f = filter }, ct);
        return data.GetProperty("users").EnumerateArray().Select(Parse).ToList();
    }

    public async Task<LldapUser> GetUserAsync(string id, CancellationToken ct = default)
    {
        var data = await gql.ExecuteAsync($"query($id:String!){{user(userId:$id){{{UserFields}}}}}", new { id }, ct);
        return Parse(data.GetProperty("user"));
    }

    public async Task<IReadOnlyList<LldapGroupRef>> ListGroupsAsync(CancellationToken ct = default)
    {
        var data = await gql.ExecuteAsync("{groups{id displayName}}", null, ct);
        return data.GetProperty("groups").EnumerateArray().Select(g => new LldapGroupRef(g.GetProperty("id").GetInt32(), g.GetProperty("displayName").GetString()!)).ToList();
    }

    public async Task<IReadOnlyList<LldapAttributeDefinition>> GetUserSchemaAsync(CancellationToken ct = default)
    {
        var data = await gql.ExecuteAsync("{schema{userSchema{attributes{name attributeType isList isEditable}}}}", null, ct);
        return data.GetProperty("schema").GetProperty("userSchema").GetProperty("attributes").EnumerateArray()
            .Select(a => new LldapAttributeDefinition(a.GetProperty("name").GetString()!, a.GetProperty("attributeType").GetString()!,
                a.GetProperty("isList").GetBoolean(), a.GetProperty("isEditable").GetBoolean())).ToList();
    }

    /// <summary>Cria o usuário SEM senha: o GraphQL do 0.6.3 não aceita senha. A senha inicial vem do LDAP Password Modify.</summary>
    public async Task<string> CreateUserAsync(string id, string email, string displayName, IDictionary<string, string[]>? attributes = null, CancellationToken ct = default)
    {
        var attrs = attributes?.Select(a => new { name = a.Key, value = a.Value }).ToArray();
        var data = await gql.ExecuteAsync("mutation($u:CreateUserInput!){createUser(user:$u){uuid}}",
            new { u = new { id, email, displayName, attributes = attrs } }, ct);
        return data.GetProperty("createUser").GetProperty("uuid").GetString()!;
    }

    /// <summary>Atualização PARCIAL: só o que for informado muda. Não há pré-condição de versão (ver relatório).</summary>
    public Task UpdateUserAsync(string id, string? email = null, string? displayName = null,
        IDictionary<string, string[]>? insertAttributes = null, IEnumerable<string>? removeAttributes = null, CancellationToken ct = default)
    {
        var insert = insertAttributes?.Select(a => new { name = a.Key, value = a.Value }).ToArray();
        return gql.ExecuteAsync("mutation($u:UpdateUserInput!){updateUser(user:$u){ok}}",
            new { u = new { id, email, displayName, insertAttributes = insert, removeAttributes = removeAttributes?.ToArray() } }, ct);
    }

    public Task AddToGroupAsync(string userId, int groupId, CancellationToken ct = default)
        => gql.ExecuteAsync("mutation($u:String!,$g:Int!){addUserToGroup(userId:$u,groupId:$g){ok}}", new { u = userId, g = groupId }, ct);

    public Task RemoveFromGroupAsync(string userId, int groupId, CancellationToken ct = default)
        => gql.ExecuteAsync("mutation($u:String!,$g:Int!){removeUserFromGroup(userId:$u,groupId:$g){ok}}", new { u = userId, g = groupId }, ct);

    public async Task<int> CreateGroupAsync(string name, CancellationToken ct = default)
    {
        var data = await gql.ExecuteAsync("mutation($n:String!){createGroup(name:$n){id}}", new { n = name }, ct);
        return data.GetProperty("createGroup").GetProperty("id").GetInt32();
    }

    public Task DeleteGroupAsync(int id, CancellationToken ct = default)
        => gql.ExecuteAsync("mutation($g:Int!){deleteGroup(groupId:$g){ok}}", new { g = id }, ct);

    public Task DeleteUserAsync(string id, CancellationToken ct = default)
        => gql.ExecuteAsync("mutation($u:String!){deleteUser(userId:$u){ok}}", new { u = id }, ct);

    public Task AddUserAttributeAsync(string name, string type, bool isList, CancellationToken ct = default)
        => gql.ExecuteAsync("mutation($n:String!,$t:AttributeType!,$l:Boolean!){addUserAttribute(name:$n,attributeType:$t,isList:$l,isVisible:true,isEditable:true){ok}}",
            new { n = name, t = type, l = isList }, ct);

    private static LldapUser Parse(JsonElement u)
    {
        var attrs = u.GetProperty("attributes").EnumerateArray()
            .ToDictionary(a => a.GetProperty("name").GetString()!, a => a.GetProperty("value").EnumerateArray().Select(v => v.GetString()!).ToArray());
        var groups = u.GetProperty("groups").EnumerateArray().Select(g => new LldapGroupRef(g.GetProperty("id").GetInt32(), g.GetProperty("displayName").GetString()!)).ToList();
        return new LldapUser(u.GetProperty("id").GetString()!, u.GetProperty("email").GetString()!, u.GetProperty("displayName").GetString()!,
            u.GetProperty("uuid").GetString()!, u.GetProperty("creationDate").GetString()!, attrs, groups);
    }
}
