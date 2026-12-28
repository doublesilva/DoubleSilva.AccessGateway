using System.Security.Cryptography;
using Npgsql;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>Teste de banco: só roda quando IDENTITY_PG_HOST aponta para o PostgreSQL descartável (run.sh).</summary>
public sealed class PgFactAttribute : FactAttribute
{
    public PgFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("IDENTITY_PG_HOST") is null) Skip = "Sem PostgreSQL descartável (IDENTITY_PG_HOST ausente).";
    }
}

public sealed class PgTheoryAttribute : TheoryAttribute
{
    public PgTheoryAttribute()
    {
        if (Environment.GetEnvironmentVariable("IDENTITY_PG_HOST") is null) Skip = "Sem PostgreSQL descartável (IDENTITY_PG_HOST ausente).";
    }
}

/// <summary>Um banco novo por teste (CREATE DATABASE) para isolamento total; é apagado ao final. A senha vem de ARQUIVO.</summary>
public sealed class TestDatabase : IAsyncDisposable
{
    private readonly string _admin;
    private readonly string _name;

    private TestDatabase(string admin, string name, NpgsqlDataSource dataSource)
    {
        _admin = admin;
        _name = name;
        DataSource = dataSource;
    }

    public NpgsqlDataSource DataSource { get; }

    /// <summary>Cadeia do banco de teste (com a senha de laboratório) para simular a reabertura do processo.</summary>
    public string ConnectionString { get; private set; } = "";

    public IdentityStore Store => new(DataSource);

    public static async Task<TestDatabase> CreateAsync(bool migrate = true)
    {
        var host = Environment.GetEnvironmentVariable("IDENTITY_PG_HOST")!;
        var password = (await File.ReadAllTextAsync(Environment.GetEnvironmentVariable("IDENTITY_PG_PASSWORD_FILE")!)).Trim();
        var admin = new NpgsqlConnectionStringBuilder { Host = host, Username = "postgres", Password = password, Database = "postgres", Pooling = false }.ConnectionString;
        var name = "ident_" + Guid.NewGuid().ToString("N")[..12];
        await using (var c = new NpgsqlConnection(admin))
        {
            await c.OpenAsync();
            await using var cmd = new NpgsqlCommand($"CREATE DATABASE {name}", c);
            await cmd.ExecuteNonQueryAsync();
        }

        var conn = new NpgsqlConnectionStringBuilder(admin) { Database = name, Pooling = true, MaxPoolSize = 64 }.ConnectionString;
        var db = new TestDatabase(admin, name, NpgsqlDataSource.Create(conn)) { ConnectionString = conn };
        if (migrate) await IdentityDatabase.MigrateAsync(db.DataSource);
        return db;
    }

    public async Task<T> ScalarAsync<T>(string sql, params (string, object?)[] args)
    {
        await using var cmd = DataSource.CreateCommand(sql);
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        var r = await cmd.ExecuteScalarAsync();
        return r is null or DBNull ? default! : (T)r;
    }

    public async Task<int> ExecAsync(string sql, params (string, object?)[] args)
    {
        await using var cmd = DataSource.CreateCommand(sql);
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        return await cmd.ExecuteNonQueryAsync();
    }

    /// <summary>Executa SQL e devolve o SQLSTATE do erro (ou null se não houve).</summary>
    public async Task<string?> ErrorOfAsync(string sql, params (string, object?)[] args)
    {
        try
        {
            await ExecAsync(sql, args);
            return null;
        }
        catch (PostgresException e)
        {
            return e.SqlState;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await DataSource.DisposeAsync();
        await using var c = new NpgsqlConnection(_admin);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand($"DROP DATABASE IF EXISTS {_name} WITH (FORCE)", c);
        await cmd.ExecuteNonQueryAsync();
    }
}

internal static class Fake
{
    private static int _seq;

    /// <summary>CPF válido e FICTÍCIO (gerado pelo algoritmo, não pertence a ninguém conhecido).</summary>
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

    /// <summary>Identidade fictícia com username/e-mail/CPF únicos por padrão.</summary>
    public static HumanIdentity Identity(string? username = null, string? email = null, string? cpf = null, string? phone = "(51) 99999-0001", Guid? id = null)
    {
        var n = Interlocked.Increment(ref _seq);
        var input = new HumanIdentityInput("Pessoa Ficticia " + string.Concat(n.ToString().Select(d => (char)('A' + (d - '0')))), username ?? $"user{n}", email ?? $"user{n}@example.test", cpf ?? Cpf(1000 + n), phone);
        return HumanIdentity.Register(id ?? Guid.NewGuid(), input).Value;
    }

    /// <summary>Material "protegido" FICTÍCIO: bytes aleatórios no lugar da cifra e do HMAC (a criptografia real não existe nesta tarefa).</summary>
    public static ProtectedCpf Protected(byte[]? hmac = null, string keyId = "k-test-1", int cipherLength = 48)
        => new(RandomNumberGenerator.GetBytes(cipherLength), keyId, hmac ?? RandomNumberGenerator.GetBytes(32));
}

internal static class MigrationNameExtensions
{
    /// <summary>A migration imediatamente anterior à de nome <paramref name="name"/> (reverter até ela remove a <paramref name="name"/> e as posteriores).</summary>
    public static string BeforeMigration(this List<string> all, string name) => all[all.FindIndex(n => n.EndsWith("_" + name, StringComparison.Ordinal)) - 1];
}
