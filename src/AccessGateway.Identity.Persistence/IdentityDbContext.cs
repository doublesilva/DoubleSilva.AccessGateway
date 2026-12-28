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

/// <summary>Convite administrativo (T09.7.1). Só o HASH do token; nunca o token, CPF, senha ou dados da pessoa além do e-mail de destino.</summary>
internal sealed class InvitationRecord
{
    public Guid InvitationId { get; set; }

    public string Email { get; set; } = "";

    public byte[] TokenHash { get; set; } = [];

    public string InviterIssuer { get; set; } = "";

    public string InviterSubject { get; set; } = "";

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset? ConsumedAt { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }

    public Guid? ConsumedPersonId { get; set; }
}
/// <summary>Autorização de definição da senha inicial (T09.7.3). Só o HASH do token; nunca o token, a senha, hash de senha ou material do LLDAP.</summary>
internal sealed class PasswordSetupRecord
{
    public Guid SetupId { get; set; }

    public Guid PersonId { get; set; }

    public byte[] TokenHash { get; set; } = [];

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public string State { get; set; } = "";

    public DateTimeOffset? ClaimedAt { get; set; }

    public DateTimeOffset? ConfiguredAt { get; set; }

    public DateTimeOffset? ReconciliationAt { get; set; }

    public int Attempts { get; set; }

    public string? LastCode { get; set; }
}


/// <summary>Resultado confirmado de um cadastro idempotente (T09.6.11). Só valores não reversíveis; nenhum dado pessoal.</summary>
internal sealed class AdminIdempotencyRecord
{
    public byte[] KeyId { get; set; } = [];

    public byte[] RequestFingerprint { get; set; } = [];

    public byte[] ActorId { get; set; } = [];

    public Guid PersonId { get; set; }

    public string Operation { get; set; } = "";

    public string State { get; set; } = "";

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset CompletedAt { get; set; }
}

/// <summary>Evento de auditoria administrativa (T09.6.8). Sem CPF, dados pessoais, corpo da requisição, token nem mensagem de exceção.</summary>
internal sealed class AdminAuditEventRecord
{
    public Guid EventId { get; set; }

    public DateTimeOffset OccurredAt { get; set; }

    public string ActorIssuer { get; set; } = "";

    public string ActorSubject { get; set; } = "";

    public Guid? PersonId { get; set; }

    public string Operation { get; set; } = "";

    public string Result { get; set; } = "";

    public string CorrelationId { get; set; } = "";

    public string? ErrorCode { get; set; }

    public bool ConfirmedChange { get; set; }

    public Guid? InvitationId { get; set; }

    public Guid? ApplicationId { get; set; }
}

/// <summary>Aplicação do catálogo (T09.9.1). Registro de AUTORIZAÇÃO: sem cliente OIDC, segredo, redirecionamento nem grupo do diretório.</summary>
internal sealed class ApplicationRecord
{
    public Guid Id { get; set; }

    public string Key { get; set; } = "";

    public string Name { get; set; } = "";

    public string? Description { get; set; }

    public bool IsEnabled { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public long Version { get; set; }
}

/// <summary>Vínculo EXPLÍCITO entre uma identidade do provedor OIDC (<c>iss</c> + <c>sub</c> validados) e um PersonId (T09.9.2). Nunca criado por e-mail, username ou CPF.</summary>
internal sealed class OidcIdentityLinkRecord
{
    public Guid Id { get; set; }

    public string Issuer { get; set; } = "";

    public string Subject { get; set; } = "";

    public Guid PersonId { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>Perfil do usuário autenticado, chaveado por <c>iss</c> + <c>sub</c> do provedor OIDC (T09.10.8). Hoje guarda só o CPF protegido (mesmo formato da identidade: AES-GCM + HMAC).</summary>
internal sealed class UserProfileRecord
{
    public string Issuer { get; set; } = "";

    public string Subject { get; set; } = "";

    public byte[] CpfCiphertext { get; set; } = [];

    public string CpfKeyId { get; set; } = "";

    public byte[] CpfHmac { get; set; } = [];

    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>Vínculo identidade × aplicação (T09.9.1). A ausência da linha é a ausência de permissão.</summary>
internal sealed class ApplicationAccessRecord
{
    public Guid Id { get; set; }

    public Guid PersonId { get; set; }

    public Guid ApplicationId { get; set; }

    public string AccessLevel { get; set; } = "";

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public long Version { get; set; }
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
    public DbSet<AdminAuditEventRecord> AdminAuditEvents => Set<AdminAuditEventRecord>();

    public DbSet<AdminIdempotencyRecord> AdminIdempotencyKeys => Set<AdminIdempotencyRecord>();

    public DbSet<InvitationRecord> Invitations => Set<InvitationRecord>();

    public DbSet<OidcIdentityLinkRecord> OidcIdentityLinks => Set<OidcIdentityLinkRecord>();

    internal DbSet<UserProfileRecord> UserProfiles => Set<UserProfileRecord>();

    public DbSet<ApplicationRecord> Applications => Set<ApplicationRecord>();

    public DbSet<ApplicationAccessRecord> ApplicationAccesses => Set<ApplicationAccessRecord>();

    public DbSet<PasswordSetupRecord> PasswordSetups => Set<PasswordSetupRecord>();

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

        modelBuilder.Entity<AdminAuditEventRecord>(e =>
        {
            // Sem chave estrangeira: o evento de uma tentativa pode se referir a identidade inexistente, e a auditoria não pode depender da linha auditada.
            e.ToTable("admin_audit_events", t =>
            {
                t.HasCheckConstraint("ck_admin_audit_operation", "operation IN ('CreateUser', 'UpdateUser', 'ActivateUser', 'DisableUser', 'CreateInvitation', 'AcceptInvitation', 'SetPassword', 'RevokeInvitation', 'CreateApplication', 'UpdateApplication', 'GrantApplicationAccess', 'ChangeApplicationAccess', 'RevokeApplicationAccess', 'LinkOidcIdentity', 'UnlinkOidcIdentity')");
                t.HasCheckConstraint("ck_admin_audit_result", "result IN ('Succeeded', 'NoChanges', 'ValidationRejected', 'Conflict', 'VersionConflict', 'NotFound', 'Failed', 'OutcomeUnknown')");
                t.HasCheckConstraint("ck_admin_audit_confirmed", "(result = 'Succeeded') = confirmed_change"); // Succeeded só junto da alteração confirmada; tentativas nunca
                t.HasCheckConstraint("ck_admin_audit_actor", "actor_issuer ~ '^[\x21-\x7E]+$' AND actor_subject ~ '^[\x21-\x7E]+$' AND correlation_id ~ '^[\x21-\x7E]+$'");
                t.HasCheckConstraint("ck_admin_audit_error_code", "error_code IS NULL OR error_code ~ '^[A-Za-z][A-Za-z0-9_.-]{0,63}$'");
            });
            e.HasKey(x => x.EventId).HasName("pk_admin_audit_events");
            e.Property(x => x.EventId).HasColumnName("event_id").ValueGeneratedNever();
            e.Property(x => x.OccurredAt).HasColumnName("occurred_at").HasDefaultValueSql("now()").ValueGeneratedOnAdd();
            e.Property(x => x.ActorIssuer).HasColumnName("actor_issuer").HasMaxLength(256).IsRequired();
            e.Property(x => x.ActorSubject).HasColumnName("actor_subject").HasMaxLength(256).IsRequired();
            e.Property(x => x.PersonId).HasColumnName("person_id");
            e.Property(x => x.Operation).HasColumnName("operation").HasMaxLength(32).IsRequired();
            e.Property(x => x.Result).HasColumnName("result").HasMaxLength(24).IsRequired();
            e.Property(x => x.CorrelationId).HasColumnName("correlation_id").HasMaxLength(256).IsRequired();
            e.Property(x => x.ErrorCode).HasColumnName("error_code").HasMaxLength(64);
            e.Property(x => x.ConfirmedChange).HasColumnName("confirmed_change");
            e.Property(x => x.InvitationId).HasColumnName("invitation_id");
            e.Property(x => x.ApplicationId).HasColumnName("application_id");
            e.HasIndex(x => x.ApplicationId).HasDatabaseName("ix_admin_audit_application");
            e.HasIndex(x => x.InvitationId).HasDatabaseName("ix_admin_audit_invitation");
            e.HasIndex(x => new { x.PersonId, x.OccurredAt }).HasDatabaseName("ix_admin_audit_person_time");
            e.HasIndex(x => new { x.ActorIssuer, x.ActorSubject, x.OccurredAt }).HasDatabaseName("ix_admin_audit_actor_time");
            e.HasIndex(x => x.CorrelationId).HasDatabaseName("ix_admin_audit_correlation");
        });

        modelBuilder.Entity<AdminIdempotencyRecord>(e =>
        {
            e.ToTable("admin_idempotency_keys", t =>
            {
                t.HasCheckConstraint("ck_admin_idem_key_id", "octet_length(key_id) = 32");
                t.HasCheckConstraint("ck_admin_idem_fingerprint", "octet_length(request_fingerprint) = 32");
                t.HasCheckConstraint("ck_admin_idem_actor", "octet_length(actor_id) = 32");
                t.HasCheckConstraint("ck_admin_idem_operation", "operation IN ('CreateUser')");
                t.HasCheckConstraint("ck_admin_idem_state", "state IN ('Completed')");
            });
            e.HasKey(x => x.KeyId).HasName("pk_admin_idempotency_keys");
            e.Property(x => x.KeyId).HasColumnName("key_id");
            e.Property(x => x.RequestFingerprint).HasColumnName("request_fingerprint").IsRequired();
            e.Property(x => x.ActorId).HasColumnName("actor_id").IsRequired();
            e.Property(x => x.PersonId).HasColumnName("person_id").IsRequired();
            e.Property(x => x.Operation).HasColumnName("operation").HasMaxLength(16).IsRequired();
            e.Property(x => x.State).HasColumnName("state").HasMaxLength(16).IsRequired();
            e.Property(x => x.CreatedAt).HasColumnName("created_at").HasDefaultValueSql("now()");
            e.Property(x => x.CompletedAt).HasColumnName("completed_at").HasDefaultValueSql("now()");
            e.HasIndex(x => x.PersonId).IsUnique().HasDatabaseName("ux_admin_idem_person_id");
            e.HasIndex(x => x.ActorId).HasDatabaseName("ix_admin_idem_actor");
            e.HasOne<IdentityRecord>().WithMany().HasForeignKey(x => x.PersonId).OnDelete(DeleteBehavior.Restrict).HasConstraintName("fk_admin_idem_identity");
        });

        modelBuilder.Entity<OidcIdentityLinkRecord>(e =>
        {
            e.ToTable("oidc_identity_links", t =>
            {
                t.HasCheckConstraint("ck_oidc_links_issuer", "issuer ~ '^[\x21-\x7E]+$' AND issuer ~ '^https?://'");
                t.HasCheckConstraint("ck_oidc_links_subject", "subject ~ '^[\x21-\x7E]+$'");
            });
            e.HasKey(x => x.Id).HasName("pk_oidc_identity_links");
            e.Property(x => x.Id).HasColumnName("link_id").ValueGeneratedNever();
            e.Property(x => x.Issuer).HasColumnName("issuer").HasMaxLength(256).IsRequired();
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(256).IsRequired();
            e.Property(x => x.PersonId).HasColumnName("person_id").IsRequired();
            e.Property(x => x.CreatedAt).HasColumnName("created_at").HasDefaultValueSql("now()");
            e.HasIndex(x => new { x.Issuer, x.Subject }).IsUnique().HasDatabaseName("ux_oidc_links_issuer_subject");
            e.HasIndex(x => new { x.PersonId, x.Issuer }).IsUnique().HasDatabaseName("ux_oidc_links_person_issuer");
            e.HasOne<IdentityRecord>().WithMany().HasForeignKey(x => x.PersonId).OnDelete(DeleteBehavior.Restrict).HasConstraintName("fk_oidc_links_identity");
        });

        modelBuilder.Entity<UserProfileRecord>(e =>
        {
            e.ToTable("user_profiles", t =>
            {
                t.HasCheckConstraint("ck_user_profiles_issuer", "issuer ~ '^[\x21-\x7E]+$' AND issuer ~ '^https?://'");
                t.HasCheckConstraint("ck_user_profiles_subject", "subject ~ '^[\x21-\x7E]+$'");
                t.HasCheckConstraint("ck_user_profiles_cpf_ciphertext", "octet_length(cpf_ciphertext) BETWEEN 1 AND 1024");
                t.HasCheckConstraint("ck_user_profiles_cpf_hmac", "octet_length(cpf_hmac) = 32");
                t.HasCheckConstraint("ck_user_profiles_cpf_key_id", "cpf_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'");
            });
            e.HasKey(x => new { x.Issuer, x.Subject }).HasName("pk_user_profiles");
            e.Property(x => x.Issuer).HasColumnName("issuer").HasMaxLength(256).IsRequired();
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(256).IsRequired();
            e.Property(x => x.CpfCiphertext).HasColumnName("cpf_ciphertext").IsRequired();
            e.Property(x => x.CpfKeyId).HasColumnName("cpf_key_id").HasMaxLength(64).IsRequired();
            e.Property(x => x.CpfHmac).HasColumnName("cpf_hmac").IsRequired();
            e.Property(x => x.CreatedAt).HasColumnName("created_at").HasDefaultValueSql("now()");
            e.HasIndex(x => x.CpfHmac).IsUnique().HasDatabaseName("ux_user_profiles_cpf_hmac");
        });

        modelBuilder.Entity<ApplicationRecord>(e =>
        {
            e.ToTable("applications", t =>
            {
                t.HasCheckConstraint("ck_applications_key", "key ~ '^[a-z][a-z0-9-]{1,31}$' AND key !~ '(--|-$)'");
                t.HasCheckConstraint("ck_applications_name", "char_length(name) BETWEEN 1 AND 100 AND name = btrim(name)");
                t.HasCheckConstraint("ck_applications_description", "description IS NULL OR (char_length(description) BETWEEN 1 AND 500 AND description = btrim(description))");
                t.HasCheckConstraint("ck_applications_version", "version >= 1");
            });
            e.HasKey(x => x.Id).HasName("pk_applications");
            e.Property(x => x.Id).HasColumnName("application_id").ValueGeneratedNever();
            e.Property(x => x.Key).HasColumnName("key").HasMaxLength(32).IsRequired();
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(100).IsRequired();
            e.Property(x => x.Description).HasColumnName("description").HasMaxLength(500);
            e.Property(x => x.IsEnabled).HasColumnName("is_enabled");
            e.Property(x => x.CreatedAt).HasColumnName("created_at").HasDefaultValueSql("now()");
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at").HasDefaultValueSql("now()");
            e.Property(x => x.Version).HasColumnName("version").HasDefaultValue(1L);
            e.HasIndex(x => x.Key).IsUnique().HasDatabaseName("ux_applications_key");
        });

        modelBuilder.Entity<ApplicationAccessRecord>(e =>
        {
            e.ToTable("application_accesses", t =>
            {
                t.HasCheckConstraint("ck_application_accesses_level", "access_level IN ('User', 'Admin')");
                t.HasCheckConstraint("ck_application_accesses_version", "version >= 1");
            });
            e.HasKey(x => x.Id).HasName("pk_application_accesses");
            e.Property(x => x.Id).HasColumnName("access_id").ValueGeneratedNever();
            e.Property(x => x.PersonId).HasColumnName("person_id").IsRequired();
            e.Property(x => x.ApplicationId).HasColumnName("application_id").IsRequired();
            e.Property(x => x.AccessLevel).HasColumnName("access_level").HasMaxLength(8).IsRequired();
            e.Property(x => x.CreatedAt).HasColumnName("created_at").HasDefaultValueSql("now()");
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at").HasDefaultValueSql("now()");
            e.Property(x => x.Version).HasColumnName("version").HasDefaultValue(1L);
            e.HasIndex(x => new { x.PersonId, x.ApplicationId }).IsUnique().HasDatabaseName("ux_application_accesses_person_application");
            e.HasIndex(x => x.ApplicationId).HasDatabaseName("ix_application_accesses_application");
            e.HasOne<IdentityRecord>().WithMany().HasForeignKey(x => x.PersonId).OnDelete(DeleteBehavior.Restrict).HasConstraintName("fk_application_accesses_identity");
            e.HasOne<ApplicationRecord>().WithMany().HasForeignKey(x => x.ApplicationId).OnDelete(DeleteBehavior.Restrict).HasConstraintName("fk_application_accesses_application");
        });

        modelBuilder.Entity<PasswordSetupRecord>(e =>
        {
            e.ToTable("password_setups", t =>
            {
                t.HasCheckConstraint("ck_password_setups_token_hash", "octet_length(token_hash) = 32");
                t.HasCheckConstraint("ck_password_setups_window", "expires_at > created_at");
                t.HasCheckConstraint("ck_password_setups_state", "state IN ('Pending', 'Applying', 'PasswordConfigured', 'ReconciliationRequired')");
                t.HasCheckConstraint("ck_password_setups_claimed", "(state = 'Applying') = (claimed_at IS NOT NULL)");
                t.HasCheckConstraint("ck_password_setups_configured", "(state = 'PasswordConfigured') = (configured_at IS NOT NULL)");
                t.HasCheckConstraint("ck_password_setups_reconciliation", "(state = 'ReconciliationRequired') = (reconciliation_at IS NOT NULL)");
                t.HasCheckConstraint("ck_password_setups_attempts", "attempts >= 0");
                t.HasCheckConstraint("ck_password_setups_code", "last_code IS NULL OR last_code ~ '^[A-Za-z][A-Za-z0-9_.-]{0,63}$'");
            });
            e.HasKey(x => x.SetupId).HasName("pk_password_setups");
            e.Property(x => x.SetupId).HasColumnName("setup_id").ValueGeneratedNever();
            e.Property(x => x.PersonId).HasColumnName("person_id").IsRequired();
            e.Property(x => x.TokenHash).HasColumnName("token_hash").IsRequired();
            e.Property(x => x.CreatedAt).HasColumnName("created_at").HasDefaultValueSql("now()");
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.Property(x => x.State).HasColumnName("state").HasMaxLength(24).IsRequired().HasDefaultValue("Pending");
            e.Property(x => x.ClaimedAt).HasColumnName("claimed_at");
            e.Property(x => x.ConfiguredAt).HasColumnName("configured_at");
            e.Property(x => x.ReconciliationAt).HasColumnName("reconciliation_at");
            e.Property(x => x.Attempts).HasColumnName("attempts").HasDefaultValue(0);
            e.Property(x => x.LastCode).HasColumnName("last_code").HasMaxLength(64);
            e.HasIndex(x => x.TokenHash).IsUnique().HasDatabaseName("ux_password_setups_token_hash");
            e.HasIndex(x => x.PersonId).IsUnique().HasDatabaseName("ux_password_setups_person");
            e.HasOne<IdentityRecord>().WithMany().HasForeignKey(x => x.PersonId).OnDelete(DeleteBehavior.Restrict).HasConstraintName("fk_password_setups_identity");
        });

        modelBuilder.Entity<InvitationRecord>(e =>
        {
            e.ToTable("invitations", t =>
            {
                t.HasCheckConstraint("ck_invitations_token_hash", "octet_length(token_hash) = 32");
                t.HasCheckConstraint("ck_invitations_window", "expires_at > created_at");
                t.HasCheckConstraint("ck_invitations_final_state", "NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL)");
                t.HasCheckConstraint("ck_invitations_email", "email = lower(email) AND char_length(email) BETWEEN 3 AND 254");
                t.HasCheckConstraint("ck_invitations_actor", "inviter_issuer ~ '^[\x21-\x7E]+$' AND inviter_subject ~ '^[\x21-\x7E]+$'");
            });
            e.HasKey(x => x.InvitationId).HasName("pk_invitations");
            e.Property(x => x.InvitationId).HasColumnName("invitation_id").ValueGeneratedNever();
            e.Property(x => x.Email).HasColumnName("email").HasMaxLength(254).IsRequired();
            e.Property(x => x.TokenHash).HasColumnName("token_hash").IsRequired();
            e.Property(x => x.InviterIssuer).HasColumnName("inviter_issuer").HasMaxLength(256).IsRequired();
            e.Property(x => x.InviterSubject).HasColumnName("inviter_subject").HasMaxLength(256).IsRequired();
            e.Property(x => x.CreatedAt).HasColumnName("created_at").HasDefaultValueSql("now()");
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.Property(x => x.ConsumedAt).HasColumnName("consumed_at");
            e.Property(x => x.RevokedAt).HasColumnName("revoked_at");
            e.Property(x => x.ConsumedPersonId).HasColumnName("consumed_person_id");
            e.HasIndex(x => x.ConsumedPersonId).IsUnique().HasDatabaseName("ux_invitations_consumed_person");
            e.HasOne<IdentityRecord>().WithMany().HasForeignKey(x => x.ConsumedPersonId).OnDelete(DeleteBehavior.Restrict).HasConstraintName("fk_invitations_consumed_person");
            e.HasIndex(x => x.TokenHash).IsUnique().HasDatabaseName("ux_invitations_token_hash");
            e.HasIndex(x => new { x.Email, x.CreatedAt }).HasDatabaseName("ix_invitations_email_created");
            e.HasIndex(x => new { x.CreatedAt, x.InvitationId }).HasDatabaseName("ix_invitations_created");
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
