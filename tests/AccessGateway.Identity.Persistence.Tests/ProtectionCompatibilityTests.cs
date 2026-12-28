using AccessGateway.Identity.Protection;

namespace AccessGateway.Identity.Persistence.Tests;

/// <summary>T09.5.3: o resultado de CpfProtector cabe, sem alterar o banco, nas colunas e restrições de identity.identities.</summary>
public class ProtectionCompatibilityTests
{
    private static CpfProtector Protector(string active = "k2026a", params string[] ids)
    {
        var all = ids.Length == 0 ? [active] : ids;
        var keys = all.ToDictionary(i => i, i => Enumerable.Range(0, 32).Select(n => (byte)(n * 5 + i.Sum(c => c) + 1)).ToArray());
        return new CpfProtector(CpfKeyring.Create(keys, active, Enumerable.Range(0, 32).Select(n => (byte)(n * 11 + 3)).ToArray()));
    }

    [PgFact]
    public async Task Resultado_criptografico_e_gravado_nas_colunas_existentes_lido_decifrado_e_rotacionado()
    {
        await using var db = await TestDatabase.CreateAsync();
        var p = Protector("k2026a");
        var identity = Fake.Identity(cpf: "529.982.247-25");
        var v = p.Protect(identity.Cpf, identity.PersonId);

        var added = await db.Store.AddAsync(identity, new ProtectedCpf(v.Ciphertext, v.KeyId, v.UniquenessHmac));
        Assert.True(added.Succeeded);
        Assert.Equal(40, await db.ScalarAsync<int>("SELECT octet_length(cpf_ciphertext) FROM identity.identities"));
        Assert.Equal("k2026a", await db.ScalarAsync<string>("SELECT cpf_key_id FROM identity.identities"));

        var stored = (await db.Store.GetAsync(identity.PersonId))!;
        Assert.Equal(identity.Cpf, p.Recover(stored.Cpf.Ciphertext, stored.Cpf.KeyId, stored.PersonId));

        // unicidade pelo HMAC do mesmo CPF vindo do componente: outra pessoa com o mesmo CPF é conflito
        var other = Fake.Identity(cpf: "529.982.247-25");
        var ov = p.Protect(other.Cpf, other.PersonId);
        var clash = await db.Store.AddAsync(other, new ProtectedCpf(ov.Ciphertext, ov.KeyId, ov.UniquenessHmac));
        Assert.Equal([IdentityField.Cpf], clash.ConflictFields);

        // rotação da chave de cifra: recifra, grava com a versão esperada; o HMAC (e portanto a unicidade) não muda
        var rotated = Protector("k2027a", "k2026a", "k2027a");
        Assert.True(rotated.NeedsReencryption(stored.Cpf.KeyId));
        var moved = rotated.Reencrypt(stored.Cpf.Ciphertext, stored.Cpf.KeyId, stored.PersonId);
        var updated = await db.Store.UpdateProfileAsync(identity.PersonId, stored.Version, new ProfileChanges(Cpf: new ProtectedCpf(moved.Ciphertext, moved.KeyId, moved.UniquenessHmac)));
        Assert.True(updated.Succeeded);
        Assert.Equal("k2027a", updated.Value.Cpf.KeyId);
        Assert.Equal(stored.Cpf.Hmac.ToArray(), updated.Value.Cpf.Hmac.ToArray());
        Assert.Equal(identity.Cpf, rotated.Recover(updated.Value.Cpf.Ciphertext, updated.Value.Cpf.KeyId, identity.PersonId));

        // o CPF em claro não está na linha
        var row = await db.ScalarAsync<string>("SELECT row_to_json(i)::text FROM identity.identities i WHERE id = @id", ("id", identity.PersonId));
        Assert.DoesNotContain("52998224725", row);
    }
}
