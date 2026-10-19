using System.Security.Cryptography;
using System.Text;

namespace AccessGateway.Identity.Protection.Tests;

internal static class Lab
{
    /// <summary>CPFs FICTÍCIOS válidos (gerados por algoritmo), usados só nos testes.</summary>
    public static readonly Cpf Cpf1 = Cpf.Create("529.982.247-25").Value;
    public static readonly Cpf Cpf2 = Cpf.Create("111.444.777-35").Value;
    public static readonly Guid Person = Guid.Parse("0f8fad5b-d9cb-469f-a165-70867728950e");

    /// <summary>Chave de LABORATÓRIO determinística (nunca é uma chave real).</summary>
    public static byte[] Key(byte seed) => Enumerable.Range(0, 32).Select(i => (byte)(seed * 7 + i * 3 + 1)).ToArray();

    public static CpfKeyring Ring(string active = "k1", params string[] ids)
    {
        var all = (ids.Length == 0 ? [active] : ids).Distinct().ToArray();
        var keys = all.ToDictionary(id => id, id => Key((byte)id[^1])); // a chave de cada id é sempre a mesma, em qualquer chaveiro
        return CpfKeyring.Create(keys, active, Key(99));
    }

    public static CpfProtector Protector(string active = "k1", params string[] ids) => new(Ring(active, ids));
}

public class ProtectRecoverTests
{
    [Fact]
    public void Cifra_e_recupera_o_cpf()
    {
        var p = Lab.Protector();
        var v = p.Protect(Lab.Cpf1, Lab.Person);

        Assert.Equal(Lab.Cpf1, p.Recover(v.Ciphertext, v.KeyId, Lab.Person));
        Assert.Equal("k1", v.KeyId);
        Assert.Equal(CpfProtector.Version1Length, v.Ciphertext.Length);
        Assert.Equal(32, v.UniquenessHmac.Length);
    }

    [Fact]
    public void Duas_cifragens_do_mesmo_cpf_sao_diferentes_e_os_nonces_nunca_se_repetem()
    {
        var p = Lab.Protector();
        var nonces = new HashSet<string>();
        var texts = new HashSet<string>();
        for (var i = 0; i < 5000; i++)
        {
            var c = p.Protect(Lab.Cpf1, Lab.Person).Ciphertext.ToArray();
            Assert.True(nonces.Add(Convert.ToHexString(c, 1, 12)), "nonce repetido");
            Assert.True(texts.Add(Convert.ToHexString(c)), "cifragem repetida");
        }
    }

    [Fact]
    public void Formato_v1_documentado_e_verificado_por_decifragem_independente()
    {
        var p = Lab.Protector();
        var c = p.Protect(Lab.Cpf1, Lab.Person).Ciphertext.ToArray();

        Assert.Equal(40, c.Length);
        Assert.Equal(1, c[0]);
        // reconstrói o AAD "à mão" (versão ‖ PersonId big-endian ‖ keyId) e decifra com AesGcm direto: o formato é o descrito
        var aad = new byte[] { 1 }.Concat(Convert.FromHexString("0f8fad5bd9cb469fa16570867728950e")).Concat(Encoding.UTF8.GetBytes("k1")).ToArray();
        var plain = new byte[11];
        using var aes = new AesGcm(Lab.Key((byte)'1'), 16);
        aes.Decrypt(c.AsSpan(1, 12), c.AsSpan(13, 11), c.AsSpan(24, 16), plain, aad);
        Assert.Equal("52998224725", Encoding.ASCII.GetString(plain));
    }

    [Fact]
    public void Vetor_conhecido_com_nonce_fixo_e_estavel()
    {
        var p = Lab.Protector();
        var a = p.EncryptWithNonceForTests(Lab.Cpf1, Lab.Person, new byte[12]);
        var b = p.EncryptWithNonceForTests(Lab.Cpf1, Lab.Person, new byte[12]);
        Assert.Equal(a, b); // determinismo só quando o nonce é imposto (o que a produção nunca faz)
        Assert.Equal(new byte[12], a[1..13]);
    }

    [Fact]
    public void Protecao_exige_PersonId_valido()
    {
        var p = Lab.Protector();
        Assert.Equal(CpfProtectionErrorCode.InvalidInput, Assert.Throws<CpfProtectionException>(() => p.Protect(Lab.Cpf1, Guid.Empty)).Code);
        Assert.Throws<ArgumentNullException>(() => p.Protect(null!, Lab.Person));
    }
}

public class UniquenessTests
{
    [Fact]
    public void Mesmo_cpf_e_mesma_chave_geram_o_mesmo_identificador_e_cpfs_diferentes_geram_outros()
    {
        var p = Lab.Protector();
        var a = p.ComputeUniquenessId(Lab.Cpf1);
        Assert.Equal(a, p.ComputeUniquenessId(Cpf.Create("52998224725").Value)); // mesma pessoa, outra grafia de entrada
        Assert.Equal(a, p.Protect(Lab.Cpf1, Lab.Person).UniquenessHmac.ToArray());
        Assert.Equal(a, p.Protect(Lab.Cpf1, Guid.NewGuid()).UniquenessHmac.ToArray()); // não depende da pessoa
        Assert.NotEqual(a, p.ComputeUniquenessId(Lab.Cpf2));

        var ids = new HashSet<string>();
        var rng = new Random(5);
        for (var i = 0; i < 2000; i++) ids.Add(Convert.ToHexString(p.ComputeUniquenessId(Cpf.Create(Generate(rng)).Value)));
        Assert.True(ids.Count > 1990); // cada CPF distinto, um identificador distinto (a coleta tem CPFs repetidos por acaso)
    }

    [Fact]
    public void Vetores_conhecidos_do_HMAC_conferem_com_o_OpenSSL()
    {
        // openssl dgst -sha256 -mac HMAC -macopt hexkey:<01..20> sobre os 11 dígitos ASCII
        var ring = CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = Lab.Key(1) }, "k1", Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());
        var p = new CpfProtector(ring);
        Assert.Equal("3c6f00a86c7d773cebbb4cf9692c800e49d9a97fe8ccf7b67be250923733344d", Convert.ToHexString(p.ComputeUniquenessId(Lab.Cpf1)).ToLowerInvariant());
        Assert.Equal("c806782e56e7fccdcb81fb4c5a1c114de7c39d5c465c0348c5d408c8f0d6c701", Convert.ToHexString(p.ComputeUniquenessId(Lab.Cpf2)).ToLowerInvariant());
    }

    [Fact]
    public void Nao_e_SHA256_simples_e_depende_da_chave()
    {
        var p = Lab.Protector();
        var plain = SHA256.HashData(Encoding.ASCII.GetBytes(Lab.Cpf1.Digits));
        Assert.NotEqual(plain, p.ComputeUniquenessId(Lab.Cpf1));
        var other = new CpfProtector(CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = Lab.Key(10) }, "k1", Lab.Key(98)));
        Assert.NotEqual(p.ComputeUniquenessId(Lab.Cpf1), other.ComputeUniquenessId(Lab.Cpf1));
    }

    [Fact]
    public void Chaves_de_cifra_e_de_HMAC_sao_independentes()
    {
        var enc = Lab.Key(10);
        var p1 = new CpfProtector(CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = enc }, "k1", Lab.Key(50)));
        var p2 = new CpfProtector(CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = enc }, "k1", Lab.Key(51)));
        var v1 = p1.Protect(Lab.Cpf1, Lab.Person);

        Assert.NotEqual(p1.ComputeUniquenessId(Lab.Cpf1), p2.ComputeUniquenessId(Lab.Cpf1)); // trocar a chave HMAC muda o identificador...
        Assert.Equal(Lab.Cpf1, p2.Recover(v1.Ciphertext, "k1", Lab.Person)); // ...mas não afeta a decifragem

        var h = Lab.Key(50);
        var p3 = new CpfProtector(CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = Lab.Key(60) }, "k1", h));
        Assert.Equal(p1.ComputeUniquenessId(Lab.Cpf1), p3.ComputeUniquenessId(Lab.Cpf1)); // trocar a chave de cifra não muda o identificador
    }

    private static string Generate(Random rng)
    {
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
}

public class TamperingTests
{
    private static (CpfProtector P, byte[] C) Sample()
    {
        var p = Lab.Protector();
        return (p, p.Protect(Lab.Cpf1, Lab.Person).Ciphertext.ToArray());
    }

    private static CpfProtectionErrorCode Fails(CpfProtector p, byte[] data, string keyId = "k1", Guid? person = null)
        => Assert.Throws<CpfProtectionException>(() => p.Recover(data, keyId, person ?? Lab.Person)).Code;

    [Theory]
    [InlineData(1, "nonce")]
    [InlineData(12, "nonce")]
    [InlineData(13, "texto cifrado")]
    [InlineData(23, "texto cifrado")]
    [InlineData(24, "tag")]
    [InlineData(39, "tag")]
    public void Qualquer_byte_alterado_de_nonce_texto_cifrado_ou_tag_e_rejeitado(int index, string region)
    {
        var (p, c) = Sample();
        for (var bit = 0; bit < 8; bit++)
        {
            var t = (byte[])c.Clone();
            t[index] ^= (byte)(1 << bit);
            Assert.Equal(CpfProtectionErrorCode.AuthenticationFailed, Fails(p, t));
        }

        Assert.NotEmpty(region);
    }

    [Fact]
    public void Todos_os_bytes_alterados_um_a_um_sao_rejeitados_exceto_a_versao_que_tem_codigo_proprio()
    {
        var (p, c) = Sample();
        for (var i = 1; i < c.Length; i++)
        {
            var t = (byte[])c.Clone();
            t[i] ^= 0xFF;
            Assert.Equal(CpfProtectionErrorCode.AuthenticationFailed, Fails(p, t));
        }
    }

    [Fact]
    public void Truncado_estendido_vazio_e_versao_desconhecida()
    {
        var (p, c) = Sample();
        Assert.Equal(CpfProtectionErrorCode.MalformedData, Fails(p, []));
        for (var n = 1; n < c.Length; n++) Assert.Equal(CpfProtectionErrorCode.MalformedData, Fails(p, c[..n]));
        Assert.Equal(CpfProtectionErrorCode.MalformedData, Fails(p, [.. c, 0]));
        Assert.Equal(CpfProtectionErrorCode.MalformedData, Fails(p, [.. c, .. c]));
        foreach (var v in new byte[] { 0, 2, 3, 0x80, 0xFF })
        {
            var t = (byte[])c.Clone();
            t[0] = v;
            Assert.Equal(CpfProtectionErrorCode.UnsupportedVersion, Fails(p, t));
        }
    }

    [Fact]
    public void Registro_copiado_para_outra_pessoa_ou_com_outro_keyId_e_rejeitado()
    {
        var (p, c) = Sample();
        Assert.Equal(CpfProtectionErrorCode.AuthenticationFailed, Fails(p, c, person: Guid.NewGuid()));
        var two = Lab.Protector("k1", "k1", "k2"); // mesmas chaves k1/k2 do laboratório
        Assert.Equal(CpfProtectionErrorCode.AuthenticationFailed, Fails(two, c, "k2")); // chave certa para k2, mas o registro é de k1
    }

    [Fact]
    public void Chave_incorreta_ou_ausente()
    {
        var (_, c) = Sample();
        var wrong = new CpfProtector(CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = Lab.Key(77) }, "k1", Lab.Key(99)));
        Assert.Equal(CpfProtectionErrorCode.AuthenticationFailed, Fails(wrong, c)); // mesmo id, material diferente
        Assert.Equal(CpfProtectionErrorCode.UnknownKeyId, Fails(Lab.Protector(), c, "k9")); // id sem chave
        Assert.Equal(CpfProtectionErrorCode.InvalidInput, Fails(Lab.Protector(), c, "id inválido!"));
        Assert.Equal(CpfProtectionErrorCode.InvalidInput, Fails(Lab.Protector(), c, person: Guid.Empty));
    }

    [Fact]
    public void Nunca_ha_fallback_que_devolva_o_valor_original()
    {
        var (p, c) = Sample();
        var t = (byte[])c.Clone();
        t[20] ^= 1;
        var ex = Assert.Throws<CpfProtectionException>(() => p.Recover(t, "k1", Lab.Person));
        Assert.Equal(CpfProtectionErrorCode.AuthenticationFailed, ex.Code);
        Assert.Null(ex.InnerException);
    }
}

public class RotationTests
{
    [Fact]
    public void Chave_antiga_continua_decifrando_e_a_ativa_e_usada_nas_novas_cifragens()
    {
        var oldP = Lab.Protector("k1", "k1");
        var old = oldP.Protect(Lab.Cpf1, Lab.Person);
        var rotated = Lab.Protector("k2", "k1", "k2"); // k2 ativa; k1 mantida só para decifrar

        Assert.Equal(Lab.Cpf1, rotated.Recover(old.Ciphertext, old.KeyId, Lab.Person));
        Assert.Equal("k2", rotated.ActiveKeyId);
        Assert.Equal("k2", rotated.Protect(Lab.Cpf2, Lab.Person).KeyId);
        Assert.True(rotated.NeedsReencryption("k1"));
        Assert.False(rotated.NeedsReencryption("k2"));
    }

    [Fact]
    public void Rotacao_da_chave_de_cifra_nao_altera_o_hmac()
    {
        // O chaveiro de teste usa a mesma chave HMAC (Key(99)) antes e depois; só a de cifra ativa muda.
        var before = Lab.Protector("k1", "k1");
        var after = Lab.Protector("k2", "k1", "k2");
        var old = before.Protect(Lab.Cpf1, Lab.Person);

        var moved = ((ICpfKeyRotation)after).Reencrypt(old.Ciphertext, old.KeyId, Lab.Person);

        Assert.Equal("k2", moved.KeyId);
        Assert.NotEqual(old.Ciphertext.ToArray(), moved.Ciphertext.ToArray());
        Assert.Equal(old.UniquenessHmac.ToArray(), moved.UniquenessHmac.ToArray()); // unicidade preservada
        Assert.Equal(Lab.Cpf1, after.Recover(moved.Ciphertext, moved.KeyId, Lab.Person));
        // depois de recifrar, a chave antiga pode ser aposentada
        var retired = Lab.Protector("k2", "k2");
        Assert.Equal(Lab.Cpf1, retired.Recover(moved.Ciphertext, "k2", Lab.Person));
        Assert.Equal(CpfProtectionErrorCode.UnknownKeyId, Assert.Throws<CpfProtectionException>(() => retired.Recover(old.Ciphertext, "k1", Lab.Person)).Code);
    }

    [Fact]
    public void Reencrypt_de_registro_adulterado_falha()
    {
        var p = Lab.Protector("k2", "k1", "k2");
        var old = Lab.Protector("k1", "k1").Protect(Lab.Cpf1, Lab.Person).Ciphertext.ToArray();
        old[30] ^= 1;
        Assert.Equal(CpfProtectionErrorCode.AuthenticationFailed, Assert.Throws<CpfProtectionException>(() => ((ICpfKeyRotation)p).Reencrypt(old, "k1", Lab.Person)).Code);
    }

    [Fact]
    public void Recuperacao_e_um_contrato_separado_da_protecao()
    {
        Assert.DoesNotContain(typeof(ICpfProtector).GetMethods(), m => m.Name.Contains("Recover", StringComparison.Ordinal) || m.Name.Contains("Decrypt", StringComparison.Ordinal));
        Assert.Equal(["Recover"], typeof(ICpfRecoverer).GetMethods().Select(m => m.Name));
    }
}
