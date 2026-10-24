using AccessGateway.Identity;
using Npgsql;

namespace AccessGateway.Identity.Persistence;

/// <summary>CPF protegido de um perfil, como está gravado (mesmo formato da identidade: AES-GCM + HMAC de unicidade). Nunca contém o CPF em claro.</summary>
public sealed record StoredProfileCpf(byte[] Ciphertext, string KeyId, byte[] UniquenessHmac)
{
    public override string ToString() => "StoredProfileCpf(***)";
}

public enum ProfileCpfOutcome
{
    /// <summary>CPF gravado agora.</summary>
    Registered,

    /// <summary>Este perfil já tinha exatamente este CPF: nada mudou (idempotente).</summary>
    Unchanged,

    /// <summary>Este perfil já tem OUTRO CPF: a alteração não é feita pela própria pessoa.</summary>
    AlreadyRegistered,

    /// <summary>O CPF pertence a outro perfil ou a outra identidade cadastrada.</summary>
    InUse,
}

/// <summary>
/// Perfil do usuário autenticado (T09.10.8), chaveado por <c>iss</c> + <c>sub</c> do provedor OIDC — o mesmo modelo de identidade dos aplicativos consumidores (ex.: Saldo360).
/// Escrita pelo papel da API (SELECT e INSERT; sem UPDATE/DELETE: o CPF registrado não é alterado pela aplicação). O CPF nunca entra em log, mensagem de erro ou ToString.
/// </summary>
public sealed class UserProfileStore(NpgsqlDataSource dataSource)
{
    public async Task<StoredProfileCpf?> GetCpfAsync(string issuer, string subject, CancellationToken ct = default)
    {
        if (OidcRules.ValidateIssuer(issuer) is not null || OidcRules.ValidateSubject(subject) is not null) return null;
        await using var cmd = dataSource.CreateCommand("SELECT cpf_ciphertext, cpf_key_id, cpf_hmac FROM identity.user_profiles WHERE issuer = @i AND subject = @s");
        cmd.Parameters.AddWithValue("i", issuer);
        cmd.Parameters.AddWithValue("s", subject);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        return await r.ReadAsync(ct) ? new StoredProfileCpf(r.GetFieldValue<byte[]>(0), r.GetString(1), r.GetFieldValue<byte[]>(2)) : null;
    }

    /// <summary>
    /// Registra o CPF do perfil se ainda não houver. Uma única instrução atômica: a unicidade do CPF entre perfis é do índice único; contra as identidades cadastradas pelo
    /// administrativo, o CPF só é aceito se a identidade que o tem for a vinculada (OIDC) a ESTE mesmo emissor+subject. Os resultados não distinguem "de quem" é o CPF em uso.
    /// </summary>
    public async Task<ProfileCpfOutcome> RegisterCpfAsync(string issuer, string subject, StoredProfileCpf cpf, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(cpf);
        if (OidcRules.ValidateIssuer(issuer) is not null || OidcRules.ValidateSubject(subject) is not null) throw new ArgumentException("Identidade OIDC inválida.", nameof(issuer));
        await using var cmd = dataSource.CreateCommand(
            """
            INSERT INTO identity.user_profiles (issuer, subject, cpf_ciphertext, cpf_key_id, cpf_hmac)
            SELECT @i, @s, @c, @k, @h
             WHERE NOT EXISTS (
                   SELECT 1 FROM identity.identities p
                    WHERE p.cpf_hmac = @h
                      AND NOT EXISTS (SELECT 1 FROM identity.oidc_identity_links l WHERE l.person_id = p.id AND l.issuer = @i AND l.subject = @s))
            ON CONFLICT DO NOTHING
            """);
        cmd.Parameters.AddWithValue("i", issuer);
        cmd.Parameters.AddWithValue("s", subject);
        cmd.Parameters.AddWithValue("c", cpf.Ciphertext);
        cmd.Parameters.AddWithValue("k", cpf.KeyId);
        cmd.Parameters.AddWithValue("h", cpf.UniquenessHmac);
        if (await cmd.ExecuteNonQueryAsync(ct) == 1) return ProfileCpfOutcome.Registered;

        // nada inserido: o perfil já existe (mesmo CPF ⇒ idempotente; outro ⇒ já registrado) ou o CPF é de outro titular
        var existing = await GetCpfAsync(issuer, subject, ct);
        if (existing is null) return ProfileCpfOutcome.InUse;
        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(existing.UniquenessHmac, cpf.UniquenessHmac) ? ProfileCpfOutcome.Unchanged : ProfileCpfOutcome.AlreadyRegistered;
    }
}
