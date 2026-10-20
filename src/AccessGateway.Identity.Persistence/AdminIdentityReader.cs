using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>O que a consulta administrativa enxerga de uma identidade: o PERFIL e a versão. Nunca CPF, texto cifrado, HMAC ou id de chave.</summary>
public sealed record AdminIdentity(Guid PersonId, string Username, string FullName, string Email, string? Phone, IdentityStatus Status, long Version)
{
    /// <summary>Só identificadores: sem nome, e-mail, telefone ou username.</summary>
    public override string ToString() => $"AdminIdentity({PersonId}, {Status}, v{Version})";
}

public enum AdminReadOutcome
{
    Found,
    NotFound,

    /// <summary>Username que o domínio não aceita.</summary>
    Invalid,

    /// <summary>Falha de armazenamento (nunca confundida com inexistência).</summary>
    Unavailable,
}

public readonly record struct AdminReadResult(AdminReadOutcome Outcome, AdminIdentity? Identity);

/// <summary>Contrato de leitura administrativa, independente do serviço de identidades e do provisionamento.</summary>
public interface IAdminIdentityReader
{
    Task<AdminReadResult> GetByIdAsync(Guid personId, CancellationToken cancellationToken = default);

    Task<AdminReadResult> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default);

    /// <summary>Listagem paginada/filtrada/ordenada, feita no PostgreSQL pela visão sem CPF (T09.6.6).</summary>
    Task<AdminListResult> ListAsync(AdminListQuery query, CancellationToken cancellationToken = default);

    /// <summary>Estado de provisionamento derivado da outbox (T09.6.7), por uma única instrução SQL.</summary>
    Task<AdminProvisioningResult> GetProvisioningAsync(Guid personId, CancellationToken cancellationToken = default);
}

/// <summary>
/// Leitura SOMENTE pela visão <c>identity.identities_for_admin_read</c> (migration <c>AdminReadView</c>). O papel <c>agw_api_ro</c> só tem SELECT nela:
/// não lê a tabela <c>identities</c>, nem coluna alguma de CPF, nem a outbox, e não grava nada. Não usa protetor de CPF.
/// </summary>
public sealed partial class AdminIdentityReader(NpgsqlDataSource dataSource) : IAdminIdentityReader
{
    private const string Select = "SELECT id, username, full_name, email, phone, status, version FROM identity.identities_for_admin_read WHERE ";

    public Task<AdminReadResult> GetByIdAsync(Guid personId, CancellationToken cancellationToken = default)
        => QueryAsync("id = @p", personId, cancellationToken);

    public Task<AdminReadResult> GetByUsernameAsync(string? username, CancellationToken cancellationToken = default)
    {
        var parsed = Username.Create(username); // mesma normalização/validação do domínio
        return parsed.IsSuccess ? QueryAsync("username = @p", parsed.Value.Value, cancellationToken) : Task.FromResult(new AdminReadResult(AdminReadOutcome.Invalid, null));
    }


    public async Task<AdminListResult> ListAsync(AdminListQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (query.Page < 1 || query.Page > AdminListQuery.MaxPage || query.PageSize is < 1 or > AdminListQuery.MaxPageSize || !Enum.IsDefined(query.SortBy)
            || (query.Status is { } st && !Enum.IsDefined(st)) || (query.Search is { Length: > AdminListQuery.MaxSearchLength }))
            return new AdminListResult(AdminReadOutcome.Invalid, [], 0);

        // Nomes de coluna vêm SOMENTE desta lista fechada (nunca do cliente); valores vão por parâmetro. A visão não tem CPF nem dado criptográfico.
        var column = query.SortBy switch { AdminSortField.Username => "username", AdminSortField.FullName => "full_name", _ => "email" };
        var direction = query.Descending ? "DESC" : "ASC";
        var where = new List<string>();
        if (!string.IsNullOrWhiteSpace(query.Search)) where.Add("(username ILIKE @search ESCAPE '\\' OR full_name ILIKE @search ESCAPE '\\' OR email ILIKE @search ESCAPE '\\')");
        if (query.Status is not null) where.Add("status = @status");
        var clause = where.Count == 0 ? "" : " WHERE " + string.Join(" AND ", where);
        try
        {
            await using var conn = await dataSource.OpenConnectionAsync(cancellationToken);
            long total;
            await using (var count = new NpgsqlCommand("SELECT count(*) FROM identity.identities_for_admin_read" + clause, conn))
            {
                Bind(count);
                total = (long)(await count.ExecuteScalarAsync(cancellationToken))!;
            }

            var items = new List<AdminIdentity>();
            // desempate determinístico: valor (sem caixa) e, por fim, o identificador estável (sempre crescente)
            await using (var page = new NpgsqlCommand(
                             "SELECT id, username, full_name, email, phone, status, version FROM identity.identities_for_admin_read" + clause
                             + $" ORDER BY lower({column}) {direction}, {column} {direction}, id ASC LIMIT @limit OFFSET @offset", conn))
            {
                Bind(page);
                page.Parameters.AddWithValue("limit", query.PageSize);
                page.Parameters.AddWithValue("offset", (query.Page - 1) * query.PageSize);
                await using var r = await page.ExecuteReaderAsync(cancellationToken);
                while (await r.ReadAsync(cancellationToken))
                    items.Add(new AdminIdentity(r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.IsDBNull(4) ? null : r.GetString(4), Enum.Parse<IdentityStatus>(r.GetString(5)), r.GetInt64(6)));
            }

            return new AdminListResult(AdminReadOutcome.Found, items, total);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return new AdminListResult(AdminReadOutcome.Unavailable, [], 0);
        }

        void Bind(NpgsqlCommand cmd)
        {
            if (!string.IsNullOrWhiteSpace(query.Search)) cmd.Parameters.AddWithValue("search", "%" + EscapeLike(query.Search.Trim()) + "%");
            if (query.Status is not null) cmd.Parameters.AddWithValue("status", query.Status.Value.ToString());
        }
    }

    /// <summary>Torna <c>\</c>, <c>%</c> e <c>_</c> literais (o termo do cliente nunca vira curinga).</summary>
    internal static string EscapeLike(string s) => s.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal);
    private async Task<AdminReadResult> QueryAsync(string where, object value, CancellationToken ct)
    {
        try
        {
            await using var cmd = dataSource.CreateCommand(Select + where);
            cmd.Parameters.AddWithValue("p", value);
            await using var r = await cmd.ExecuteReaderAsync(ct);
            if (!await r.ReadAsync(ct)) return new AdminReadResult(AdminReadOutcome.NotFound, null);
            return new AdminReadResult(AdminReadOutcome.Found, new AdminIdentity(r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetString(3), r.IsDBNull(4) ? null : r.GetString(4),
                Enum.Parse<IdentityStatus>(r.GetString(5)), r.GetInt64(6)));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return new AdminReadResult(AdminReadOutcome.Unavailable, null);
        }
    }
}

/// <summary>Campos de ordenação autorizados (lista fechada; o cliente nunca escolhe nome de coluna).</summary>
public enum AdminSortField
{
    Username,
    FullName,
    Email,
}

/// <summary>Consulta de listagem já validada pela borda: <c>Search</c> é texto literal (curingas SQL não têm efeito).</summary>
public sealed record AdminListQuery(string? Search, IdentityStatus? Status, int Page, int PageSize, AdminSortField SortBy, bool Descending)
{
    public const int MaxPageSize = 100;

    public const int MaxPage = 100_000;

    public const int MaxSearchLength = 100;

    /// <summary>Sem o termo pesquisado (pode ser dado pessoal).</summary>
    public override string ToString() => $"AdminListQuery(page {Page}, size {PageSize}, {SortBy}{(Descending ? " desc" : "")})";
}

public sealed record AdminListResult(AdminReadOutcome Outcome, IReadOnlyList<AdminIdentity> Items, long TotalCount);
