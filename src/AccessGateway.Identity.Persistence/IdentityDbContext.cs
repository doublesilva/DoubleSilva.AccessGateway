using Microsoft.EntityFrameworkCore;

namespace AccessGateway.Identity.Persistence;

/// <summary>Linha de <c>identity.identities</c>. Interna: o resto do sistema só enxerga <see cref="StoredIdentity"/> e o <see cref="IdentityStore"/>.</summary>
internal sealed class IdentityRecord
{
    public Guid Id { get; set; }

    public string Username { get; set; } = "";

    public string FullName { get; set; } = "";

    public string Email { get; set; } = "";

    public string? Phone { get; set; }

    public IdentityStatus Status { get; set; }

    /// <summary>CPF CIFRADO (bytes opacos). A cifra é de outra camada; o banco só exige que exista.</summary>
    public byte[] CpfCiphertext { get; set; } = [];

    public string CpfKeyId { get; set; } = "";

    /// <summary>HMAC-SHA256 do CPF normalizado (32 bytes): a chave da unicidade do CPF.</summary>
    public byte[] CpfHmac { get; set; } = [];

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Concorrência otimista: começa em 1 e é incrementada pelo banco (gatilho) a cada UPDATE.</summary>
    public long Version { get; set; }
}

/// <summary>Reserva PERMANENTE de username (linha de <c>identity.username_reservations</c>): nunca é apagada nem alterada.</summary>
internal sealed class UsernameReservation
{
    public string Username { get; set; } = "";

    public Guid PersonId { get; set; }

    public DateTimeOffset ReservedAt { get; set; }
}

/// <summary>Linha de <c>identity.provisioning_operations</c>: intenção durável de sincronizar uma identidade com o diretório. Sem dados pessoais nem segredos.</summary>
internal sealed class ProvisioningOperationRecord
{
    public Guid OperationId { get; set; }

    public Guid PersonId { get; set; }

    public string Kind { get; set; } = "";

    public string State { get; set; } = "";

    public long Sequence { get; set; }

    public int Attempts { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public DateTimeOffset NextAttemptAt { get; set; }

    public Guid? LeaseToken { get; set; }

    public DateTimeOffset? LeaseExpiresAt { get; set; }

    public string? LastErrorCode { get; set; }

    /// <summary>Versão da identidade logo após a mudança que originou a intenção (a versão que o worker deve considerar "esta").</summary>
    public long IdentityVersion { get; set; }

    public long Version { get; set; }
}

internal sealed class IdentityDbContext(DbContextOptions<IdentityDbContext> options) : DbContext(options)
{
    public const string Schema = "identity";

    public DbSet<IdentityRecord> Identities => Set<IdentityRecord>();

    public DbSet<UsernameReservation> UsernameReservations => Set<UsernameReservation>();

    public DbSet<ProvisioningOperationRecord> ProvisioningOperations => Set<ProvisioningOperationRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.HasDefaultSchema(Schema);

        modelBuilder.Entity<ProvisioningOperationRecord>(e =>
        {
            e.ToTable("provisioning_operations", t =>
            {
                t.HasCheckConstraint("ck_prov_ops_kind", "kind IN ('CreateUser', 'UpdateUser', 'SetAccessState')");
                t.HasCheckConstraint("ck_prov_ops_state", "state IN ('Pending', 'Processing', 'Succeeded', 'Failed', 'ReconciliationRequired')");
                t.HasCheckConstraint("ck_prov_ops_attempts", "attempts >= 0");
                t.HasCheckConstraint("ck_prov_ops_version", "version >= 1");
                t.HasCheckConstraint("ck_prov_ops_identity_version", "identity_version >= 1");
                // Concessão (lease) só existe enquanto Processing; o erro é um CÓDIGO curto, nunca texto livre (sem espaço para dado pessoal ou segredo).
                t.HasCheckConstraint("ck_prov_ops_lease", "(state = 'Processing') = (lease_token IS NOT NULL) AND (lease_token IS NULL) = (lease_expires_at IS NULL)");
                t.HasCheckConstraint("ck_prov_ops_error_code", "last_error_code IS NULL OR last_error_code ~ '^[A-Za-z][A-Za-z0-9_.-]{0,63}$'");
            });
            e.HasKey(x => x.OperationId).HasName("pk_provisioning_operations");
            e.Property(x => x.OperationId).HasColumnName("operation_id").ValueGeneratedNever();
            e.Property(x => x.PersonId).HasColumnName("person_id").IsRequired();
            e.Property(x => x.Kind).HasColumnName("kind").HasMaxLength(16).IsRequired();
            e.Property(x => x.State).HasColumnName("state").HasMaxLength(24).IsRequired();
            e.Property(x => x.Sequence).HasColumnName("sequence").UseIdentityAlwaysColumn().ValueGeneratedOnAdd();
            e.Property(x => x.Attempts).HasColumnName("attempts").HasDefaultValue(0);
            e.Property(x => x.CreatedAt).HasColumnName("created_at").HasDefaultValueSql("now()").ValueGeneratedOnAdd();
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at").HasDefaultValueSql("now()").ValueGeneratedOnAddOrUpdate();
            e.Property(x => x.NextAttemptAt).HasColumnName("next_attempt_at").HasDefaultValueSql("now()");
            e.Property(x => x.LeaseToken).HasColumnName("lease_token");
            e.Property(x => x.LeaseExpiresAt).HasColumnName("lease_expires_at");
            e.Property(x => x.LastErrorCode).HasColumnName("last_error_code").HasMaxLength(64);
            e.Property(x => x.IdentityVersion).HasColumnName("identity_version");
            e.Property(x => x.Version).HasColumnName("version").HasDefaultValue(1L).ValueGeneratedOnAddOrUpdate().IsConcurrencyToken();
            e.HasIndex(x => x.Sequence).IsUnique().HasDatabaseName("ux_prov_ops_sequence");
            e.HasIndex(x => new { x.PersonId, x.Sequence }).HasDatabaseName("ix_prov_ops_person_sequence");
            e.HasIndex(x => new { x.State, x.NextAttemptAt }).HasDatabaseName("ix_prov_ops_state_next");
            e.HasOne<IdentityRecord>().WithMany().HasForeignKey(x => x.PersonId).OnDelete(DeleteBehavior.Restrict).HasConstraintName("fk_prov_ops_identity");
        });

        modelBuilder.Entity<UsernameReservation>(e =>
        {
            e.ToTable("username_reservations", t => t.HasCheckConstraint("ck_username_reservations_username", "username ~ '^[a-z][a-z0-9._-]{1,31}$'"));
            e.HasKey(x => x.Username).HasName("pk_username_reservations");
            e.Property(x => x.Username).HasColumnName("username").HasMaxLength(32).IsRequired();
            e.Property(x => x.PersonId).HasColumnName("person_id").IsRequired();
            e.Property(x => x.ReservedAt).HasColumnName("reserved_at").HasDefaultValueSql("now()").ValueGeneratedOnAdd();
            e.HasIndex(x => x.PersonId).IsUnique().HasDatabaseName("ux_username_reservations_person_id");
            e.HasAlternateKey(x => new { x.Username, x.PersonId }).HasName("uq_username_reservations_username_person");
        });

        modelBuilder.Entity<IdentityRecord>(e =>
        {
            e.ToTable("identities", t =>
            {
                t.HasCheckConstraint("ck_identities_username", "username ~ '^[a-z][a-z0-9._-]{1,31}$'");
                t.HasCheckConstraint("ck_identities_full_name", "char_length(full_name) BETWEEN 1 AND 100 AND full_name = btrim(full_name)");
                t.HasCheckConstraint("ck_identities_email", "email = lower(email) AND char_length(email) BETWEEN 3 AND 254 AND position('@' in email) > 1");
                t.HasCheckConstraint("ck_identities_phone", "phone IS NULL OR phone ~ '^\\+[1-9][0-9]{7,14}$'");
                t.HasCheckConstraint("ck_identities_status", "status IN ('Pending', 'Active', 'Disabled')");
                t.HasCheckConstraint("ck_identities_cpf_ciphertext", "octet_length(cpf_ciphertext) BETWEEN 1 AND 1024");
                t.HasCheckConstraint("ck_identities_cpf_key_id", "cpf_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'");
                t.HasCheckConstraint("ck_identities_cpf_hmac", "octet_length(cpf_hmac) = 32");
                t.HasCheckConstraint("ck_identities_version", "version >= 1");
            });
            e.HasKey(x => x.Id).HasName("pk_identities");
            e.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            e.Property(x => x.Username).HasColumnName("username").HasMaxLength(32).IsRequired();
            e.Property(x => x.FullName).HasColumnName("full_name").HasMaxLength(100).IsRequired();
            e.Property(x => x.Email).HasColumnName("email").HasMaxLength(254).IsRequired();
            e.Property(x => x.Phone).HasColumnName("phone").HasMaxLength(16);
            e.Property(x => x.Status).HasColumnName("status").HasConversion<string>().HasMaxLength(16).IsRequired();
            e.Property(x => x.CpfCiphertext).HasColumnName("cpf_ciphertext").IsRequired();
            e.Property(x => x.CpfKeyId).HasColumnName("cpf_key_id").HasMaxLength(64).IsRequired();
            e.Property(x => x.CpfHmac).HasColumnName("cpf_hmac").IsRequired();
            e.Property(x => x.CreatedAt).HasColumnName("created_at").HasDefaultValueSql("now()").ValueGeneratedOnAdd();
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at").HasDefaultValueSql("now()").ValueGeneratedOnAddOrUpdate();
            e.Property(x => x.Version).HasColumnName("version").HasDefaultValue(1L).ValueGeneratedOnAddOrUpdate().IsConcurrencyToken();

            // Unicidade: vale para TODAS as linhas, inclusive Disabled (índices simples, sem filtro parcial).
            e.HasIndex(x => x.Username).IsUnique().HasDatabaseName("ux_identities_username");
            e.HasIndex(x => x.Email).IsUnique().HasDatabaseName("ux_identities_email");
            e.HasIndex(x => x.CpfHmac).IsUnique().HasDatabaseName("ux_identities_cpf_hmac");
            // O username de toda identidade precisa estar reservado de forma permanente, PARA A MESMA PESSOA (chave composta username + id).
            e.HasOne<UsernameReservation>().WithOne().HasForeignKey<IdentityRecord>(x => new { x.Username, x.Id })
                .HasPrincipalKey<UsernameReservation>(x => new { x.Username, x.PersonId })
                .OnDelete(DeleteBehavior.Restrict).HasConstraintName("fk_identities_username_reservation");
        });
    }
}
