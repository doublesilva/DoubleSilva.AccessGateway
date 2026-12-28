using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Protection;
using Npgsql;

namespace AccessGateway.Identity.Application.Tests;

public sealed class PgFactAttribute : FactAttribute
{
    public PgFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("IDENTITY_PG_HOST") is null) Skip = "Sem PostgreSQL descartável (IDENTITY_PG_HOST ausente).";
    }
}

/// <summary>Um banco novo por teste (CREATE DATABASE) e o serviço de aplicação montado sobre ele, com chaves FICTÍCIAS de laboratório.</summary>
public sealed class Lab : IAsyncDisposable
{
    private readonly string _admin;
    private readonly string _name;

    private Lab(string admin, string name, NpgsqlDataSource ds)
    {
        _admin = admin;
        _name = name;
        DataSource = ds;
        Store = new IdentityStore(ds);
        Protector = new CpfProtector(Keyring("k2026a"));
        Service = new IdentityService(Store, Protector);
        Reader = new StoreProvisioningIdentityReader(new ProvisioningIdentityStore(ds));
    }

    public NpgsqlDataSource DataSource { get; }

    public string ConnectionString { get; private set; } = "";

    public IdentityStore Store { get; }

    public CpfProtector Protector { get; }

    public IdentityService Service { get; }

    /// <summary>Leitor do provisionamento (visão sem CPF), sobre o banco do teste.</summary>
    public StoreProvisioningIdentityReader Reader { get; }

    public static CpfKeyring Keyring(string active, params string[] ids)
    {
        var all = ids.Length == 0 ? [active] : ids;
        var keys = all.ToDictionary(i => i, i => Enumerable.Range(0, 32).Select(n => (byte)(n * 5 + i.Sum(c => c) + 1)).ToArray());
        return CpfKeyring.Create(keys, active, Enumerable.Range(0, 32).Select(n => (byte)(n * 11 + 3)).ToArray());
    }

    public static async Task<Lab> CreateAsync()
    {
        var host = Environment.GetEnvironmentVariable("IDENTITY_PG_HOST")!;
        var password = (await File.ReadAllTextAsync(Environment.GetEnvironmentVariable("IDENTITY_PG_PASSWORD_FILE")!)).Trim();
        var admin = new NpgsqlConnectionStringBuilder { Host = host, Username = "postgres", Password = password, Database = "postgres", Pooling = false }.ConnectionString;
        var name = "app_" + Guid.NewGuid().ToString("N")[..12];
        await using (var c = new NpgsqlConnection(admin))
        {
            await c.OpenAsync();
            await using var cmd = new NpgsqlCommand($"CREATE DATABASE {name}", c);
            await cmd.ExecuteNonQueryAsync();
        }

        var ds = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(admin) { Database = name, Pooling = true, MaxPoolSize = 64 }.ConnectionString);
        await IdentityDatabase.MigrateAsync(ds);
        return new Lab(admin, name, ds) { ConnectionString = new NpgsqlConnectionStringBuilder(admin) { Database = name, Pooling = true }.ConnectionString };
    }

    /// <summary>Mesmo serviço sobre o mesmo banco, com outro protetor/gerador.</summary>
    public IdentityService ServiceWith(ICpfProtector protector, Func<Guid>? ids = null) => new(Store, protector, null, ids);

    public async Task<T> ScalarAsync<T>(string sql, params (string, object?)[] args)
    {
        await using var cmd = DataSource.CreateCommand(sql);
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        var r = await cmd.ExecuteScalarAsync();
        return r is null or DBNull ? default! : (T)r;
    }

    public async Task ExecAsync(string sql)
    {
        await using var cmd = DataSource.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<(long Identities, long Reservations)> CountsAsync()
        => (await ScalarAsync<long>("SELECT count(*) FROM identity.identities"), await ScalarAsync<long>("SELECT count(*) FROM identity.username_reservations"));

    public async ValueTask DisposeAsync()
    {
        await DataSource.DisposeAsync();
        await using var c = new NpgsqlConnection(_admin);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand($"DROP DATABASE IF EXISTS {_name} WITH (FORCE)", c);
        await cmd.ExecuteNonQueryAsync();
    }
}

internal static class Data
{
    private static int _seq;

    /// <summary>CPF válido FICTÍCIO (algoritmo, sem relação com pessoas).</summary>
    public static string Cpf(int seed)
    {
        var rng = new Random(seed);
        var d = new char[11];
        for (var i = 0; i < 9; i++) d[i] = (char)('0' + rng.Next(10));
        if (d[..9].Distinct().Count() == 1) d[8] = (char)(d[8] == '9' ? '0' : d[8] + 1);
        d[9] = (char)('0' + Digit(d.AsSpan(0, 9)));
        d[10] = (char)('0' + Digit(d.AsSpan(0, 10)));
        return new string(d);

        static int Digit(ReadOnlySpan<char> p)
        {
            var sum = 0;
            for (var i = 0; i < p.Length; i++) sum += (p[i] - '0') * (p.Length + 1 - i);
            var r = sum % 11;
            return r < 2 ? 0 : 11 - r;
        }
    }

    private static string Letters(int n) => string.Concat(n.ToString().Select(d => (char)('a' + (d - '0'))));

    public static CreateIdentityCommand Command(string? username = null, string? email = null, string? cpf = null, string? phone = "(51) 99999-0001")
    {
        var n = Interlocked.Increment(ref _seq);
        return new CreateIdentityCommand("Pessoa Ficticia " + Letters(n).ToUpperInvariant(), username ?? $"pessoa{n}", email ?? $"pessoa{n}@example.test", cpf ?? Cpf(2000 + n), phone);
    }
}

internal static class ViewExtensions
{
    /// <summary>O mesmo perfil como o provisionamento o enxerga (sem datas): só para os testes.</summary>
    public static Persistence.ProvisioningIdentity ToProvisioning(this IdentityView v) => new(v.PersonId, v.Username, v.FullName, v.Email, v.Phone, v.Status, v.Version);
}
