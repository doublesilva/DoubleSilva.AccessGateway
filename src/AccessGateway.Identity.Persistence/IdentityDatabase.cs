using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>Criação do contexto e aplicação/reversão das migrations do módulo (histórico próprio em <c>identity.__ef_migrations_history</c>).</summary>
public static class IdentityDatabase
{
    internal static DbContextOptions<IdentityDbContext> Options(NpgsqlDataSource dataSource)
        => new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql(dataSource, o => o.MigrationsHistoryTable("__ef_migrations_history", IdentityDbContext.Schema))
            .Options;

    internal static IdentityDbContext CreateContext(NpgsqlDataSource dataSource) => new(Options(dataSource));

    /// <summary>Aplica todas as migrations pendentes do módulo de identidade. Não toca em tabelas de outros módulos.</summary>
    public static async Task MigrateAsync(NpgsqlDataSource dataSource, CancellationToken cancellationToken = default)
    {
        await using var db = CreateContext(dataSource);
        await db.Database.MigrateAsync(cancellationToken);
    }


    /// <summary>Leva o módulo exatamente até <paramref name="targetMigration"/> (para cima ou para baixo). Operação de manutenção/teste.</summary>
    public static async Task MigrateToAsync(NpgsqlDataSource dataSource, string targetMigration, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetMigration);
        await using var db = CreateContext(dataSource);
        await db.GetService<IMigrator>().MigrateAsync(targetMigration, cancellationToken);
    }
    /// <summary>Reverte o módulo até <paramref name="targetMigration"/> (<c>"0"</c> = tudo). Operação de manutenção, nunca de runtime.</summary>
    public static async Task RevertAsync(NpgsqlDataSource dataSource, string targetMigration, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetMigration);
        await using var db = CreateContext(dataSource);
        await db.GetService<IMigrator>().MigrateAsync(targetMigration, cancellationToken);
    }

    /// <summary>Nomes das migrations do módulo, em ordem.</summary>
    public static IReadOnlyList<string> MigrationNames()
    {
        using var db = new IdentityDbContext(new DbContextOptionsBuilder<IdentityDbContext>().UseNpgsql("Host=unused").Options);
        return [.. db.GetService<IMigrationsAssembly>().Migrations.Keys.Order()];
    }
}

/// <summary>Fábrica de design-time para <c>dotnet ef</c>. Nunca conecta (a conexão só é usada para gerar SQL com <c>--idempotent</c>/script).</summary>
internal sealed class IdentityDbContextFactory : IDesignTimeDbContextFactory<IdentityDbContext>
{
    public IdentityDbContext CreateDbContext(string[] args)
        => new(new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql("Host=design-time.invalid;Database=design", o => o.MigrationsHistoryTable("__ef_migrations_history", IdentityDbContext.Schema))
            .Options);
}
