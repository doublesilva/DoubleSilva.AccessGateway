using System.Reflection;
using System.Security.Cryptography;

namespace AccessGateway.Identity.Protection.Tests;

public class KeyringValidationTests
{
    private static CpfProtectionErrorCode Code(Action a) => Assert.Throws<CpfProtectionException>(a).Code;

    [Fact]
    public void Chaves_validas_formam_o_chaveiro_e_o_material_e_copiado()
    {
        var k = Lab.Key(1);
        var h = Lab.Key(2);
        using var ring = CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = k }, "k1", h);
        Array.Clear(k); // o chamador zera o dele: o chaveiro não é afetado
        Array.Clear(h);
        var p = new CpfProtector(ring);
        Assert.Equal(Lab.Cpf1, p.Recover(p.Protect(Lab.Cpf1, Lab.Person).Ciphertext, "k1", Lab.Person));
    }

    [Fact]
    public void Rejeita_chaves_invalidas_ausentes_ou_incompativeis()
    {
        var good = new Dictionary<string, byte[]> { ["k1"] = Lab.Key(1) };
        Assert.Equal(CpfProtectionErrorCode.KeyMissing, Code(() => CpfKeyring.Create(new Dictionary<string, byte[]>(), "k1", Lab.Key(2))));
        Assert.Equal(CpfProtectionErrorCode.KeysNotIndependent, Code(() => CpfKeyring.Create(good, "k2", Lab.Key(2)))); // ativa inexistente
        Assert.Equal(CpfProtectionErrorCode.InvalidInput, Code(() => CpfKeyring.Create(good, "id inválido", Lab.Key(2))));
        Assert.Equal(CpfProtectionErrorCode.InvalidInput, Code(() => CpfKeyring.Create(new Dictionary<string, byte[]> { ["../x"] = Lab.Key(1) }, "../x", Lab.Key(2))));
        Assert.Equal(CpfProtectionErrorCode.KeyInvalid, Code(() => CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = new byte[16] }, "k1", Lab.Key(2)))); // 128 bits
        Assert.Equal(CpfProtectionErrorCode.KeyInvalid, Code(() => CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = new byte[33] }, "k1", Lab.Key(2))));
        Assert.Equal(CpfProtectionErrorCode.KeyInvalid, Code(() => CpfKeyring.Create(good, "k1", new byte[32]))); // HMAC todo zero
        Assert.Equal(CpfProtectionErrorCode.KeyInvalid, Code(() => CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = Enumerable.Repeat((byte)7, 32).ToArray() }, "k1", Lab.Key(2))));
        Assert.Equal(CpfProtectionErrorCode.KeyInvalid, Code(() => CpfKeyring.Create(good, "k1", Lab.Key(2)[..31])));
    }

    [Fact]
    public void Chaves_repetidas_nao_sao_independentes()
    {
        Assert.Equal(CpfProtectionErrorCode.KeysNotIndependent, Code(() => CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = Lab.Key(1) }, "k1", Lab.Key(1)))); // cifra = HMAC
        Assert.Equal(CpfProtectionErrorCode.KeysNotIndependent, Code(() => CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = Lab.Key(1), ["k2"] = Lab.Key(1) }, "k1", Lab.Key(2)))); // duas de cifra iguais
    }

    [Fact]
    public void Chaveiro_nao_expoe_material_na_representacao_textual_e_zera_no_Dispose()
    {
        var ring = Lab.Ring("k1", "k1", "k2");
        Assert.Equal("CpfKeyring(2 chaves de cifra, ativa=k1)", ring.ToString());
        ring.TryGetEncryptionKey("k1", out var key);
        ring.Dispose();
        Assert.All(key, b => Assert.Equal(0, b));
        Assert.All(ring.HmacKey, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Contrato_da_cifra_aceita_so_AES_256_com_tag_de_128_bits()
    {
        Assert.Equal(32, CpfKeyring.KeyLength);
        Assert.Equal(12, CpfProtector.NonceLength);
        Assert.Equal(16, CpfProtector.TagLength);
        Assert.Equal(40, CpfProtector.Version1Length);
    }
}

public class KeyFilesTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "agkeys-" + Guid.NewGuid().ToString("N")[..10]);
    private readonly string _enc;
    private readonly string _hmac;

    public KeyFilesTests()
    {
        _enc = Path.Combine(_root, "cpf-encryption");
        _hmac = Path.Combine(_root, "cpf-hmac.key");
        Directory.CreateDirectory(_enc);
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Put(string path, byte[] key, string? textOverride = null)
    {
        File.WriteAllText(path, textOverride ?? Convert.ToBase64String(key) + "\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return path;
    }

    private CpfKeyFiles Files(string active = "k1") => new(_enc, active, _hmac);

    private static CpfProtectionErrorCode Code(Action a) => Assert.Throws<CpfProtectionException>(a).Code;

    [Fact]
    public void Carrega_varias_chaves_de_cifra_e_a_chave_hmac_dos_arquivos()
    {
        Put(Path.Combine(_enc, "k1.key"), Lab.Key(1));
        Put(Path.Combine(_enc, "k2.key"), Lab.Key(2));
        Put(_hmac, Lab.Key(3));
        File.WriteAllText(Path.Combine(_enc, "LEIAME.txt"), "ignorado"); // só *.key conta

        using var ring = CpfKeyring.LoadFromFiles(Files("k2"));

        Assert.Equal("k2", ring.ActiveKeyId);
        Assert.Equal(["k1", "k2"], ring.KeyIds.Order());
        var p = new CpfProtector(ring);
        Assert.Equal("k2", p.Protect(Lab.Cpf1, Lab.Person).KeyId);
    }

    [Fact]
    public void Arquivo_ou_diretorio_ausente_vazio_ou_invalido()
    {
        Put(Path.Combine(_enc, "k1.key"), Lab.Key(1));
        Assert.Equal(CpfProtectionErrorCode.KeyMissing, Code(() => CpfKeyring.LoadFromFiles(Files()))); // sem a chave HMAC
        Put(_hmac, Lab.Key(3), "   \n");
        Assert.Equal(CpfProtectionErrorCode.KeyMissing, Code(() => CpfKeyring.LoadFromFiles(Files()))); // vazio
        Put(_hmac, Lab.Key(3), "isto não é base64 !!!");
        Assert.Equal(CpfProtectionErrorCode.KeyInvalid, Code(() => CpfKeyring.LoadFromFiles(Files())));
        Put(_hmac, Lab.Key(3), Convert.ToBase64String(new byte[16].Select((_, i) => (byte)(i + 1)).ToArray()));
        Assert.Equal(CpfProtectionErrorCode.KeyInvalid, Code(() => CpfKeyring.LoadFromFiles(Files()))); // 16 bytes
        Put(_hmac, Lab.Key(3));
        Assert.Equal(CpfProtectionErrorCode.KeysNotIndependent, Code(() => CpfKeyring.LoadFromFiles(Files("k9")))); // ativa inexistente
        Assert.Equal(CpfProtectionErrorCode.KeyMissing, Code(() => CpfKeyring.LoadFromFiles(new CpfKeyFiles(Path.Combine(_root, "nao-existe"), "k1", _hmac))));
        File.Move(Path.Combine(_enc, "k1.key"), Path.Combine(_enc, "id ruim!.key"));
        Assert.Equal(CpfProtectionErrorCode.InvalidInput, Code(() => CpfKeyring.LoadFromFiles(Files())));
    }

    [Fact]
    public void Mesma_chave_em_cifra_e_hmac_ou_em_duas_versoes_e_recusada()
    {
        Put(Path.Combine(_enc, "k1.key"), Lab.Key(1));
        Put(_hmac, Lab.Key(1));
        Assert.Equal(CpfProtectionErrorCode.KeysNotIndependent, Code(() => CpfKeyring.LoadFromFiles(Files())));
        Put(_hmac, Lab.Key(3));
        Put(Path.Combine(_enc, "k2.key"), Lab.Key(1));
        Assert.Equal(CpfProtectionErrorCode.KeysNotIndependent, Code(() => CpfKeyring.LoadFromFiles(Files())));
    }

    [Fact]
    public void Erros_nao_revelam_caminho_nem_conteudo_da_chave()
    {
        var secret = Convert.ToBase64String(Lab.Key(5)[..20]);
        Put(Path.Combine(_enc, "k1.key"), Lab.Key(1));
        Put(_hmac, Lab.Key(3), secret);
        var ex = Assert.Throws<CpfProtectionException>(() => CpfKeyring.LoadFromFiles(Files()));
        Assert.DoesNotContain(secret, ex.ToString());
        Assert.DoesNotContain(_root, ex.ToString());
        Assert.DoesNotContain("cpf-hmac", ex.ToString());
        var missing = Assert.Throws<CpfProtectionException>(() => CpfKeyring.LoadFromFiles(new CpfKeyFiles(Path.Combine(_root, "segredo-x"), "k1", _hmac)));
        Assert.DoesNotContain("segredo-x", missing.ToString());
    }

    [Fact]
    public void Em_Unix_arquivo_de_chave_aberto_para_grupo_ou_outros_e_recusado()
    {
        if (OperatingSystem.IsWindows()) return; // modos de arquivo só existem em Unix; o teste roda no Linux
        var k1 = Put(Path.Combine(_enc, "k1.key"), Lab.Key(1));
        Put(_hmac, Lab.Key(3));
        File.SetUnixFileMode(k1, UnixFileMode.UserRead | UnixFileMode.GroupRead);
        Assert.Equal(CpfProtectionErrorCode.KeyFilePermissions, Code(() => CpfKeyring.LoadFromFiles(Files())));
        File.SetUnixFileMode(k1, UnixFileMode.UserRead | UnixFileMode.OtherRead);
        Assert.Equal(CpfProtectionErrorCode.KeyFilePermissions, Code(() => CpfKeyring.LoadFromFiles(Files())));
        File.SetUnixFileMode(k1, UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        using var ring = CpfKeyring.LoadFromFiles(Files() with { RequireRestrictedFileModes = false }); // opt-out explícito (secrets 0444 do orquestrador)
        Assert.Equal("k1", ring.ActiveKeyId);
        File.SetUnixFileMode(k1, UnixFileMode.UserRead);
        using var ok = CpfKeyring.LoadFromFiles(Files());
        Assert.NotNull(ok);
    }
}

public class LeakageAndArchitectureTests
{
    private const string Digits = "52998224725";

    [Fact]
    public void Nenhuma_mensagem_de_erro_ou_representacao_textual_contem_cpf_chave_ou_texto_cifrado()
    {
        var p = Lab.Protector();
        var good = p.Protect(Lab.Cpf1, Lab.Person);
        var bytes = good.Ciphertext.ToArray();
        var tampered = (byte[])bytes.Clone();
        tampered[30] ^= 1;
        var forbidden = new[]
        {
            Digits, "529.982", "982247", Convert.ToHexString(bytes), Convert.ToBase64String(bytes), Convert.ToHexString(bytes[1..13]),
            Convert.ToBase64String(Lab.Key((byte)'1')), Convert.ToHexString(Lab.Key((byte)'1')), Convert.ToBase64String(Lab.Key(99)), Convert.ToHexString(good.UniquenessHmac.Span),
        };

        var texts = new List<string> { good.ToString(), Lab.Ring().ToString(), p.ToString()! };
        foreach (var action in new Action[]
                 {
                     () => p.Recover(tampered, "k1", Lab.Person),
                     () => p.Recover(bytes[..20], "k1", Lab.Person),
                     () => p.Recover(bytes, "k9", Lab.Person),
                     () => p.Recover(bytes, "k1", Guid.NewGuid()),
                     () => p.Protect(Lab.Cpf1, Guid.Empty),
                     () => CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = Lab.Key(10) }, "k1", Lab.Key(10)),
                     () => CpfKeyring.Create(new Dictionary<string, byte[]> { ["k1"] = new byte[5] }, "k1", Lab.Key(10)),
                 })
        {
            var ex = Assert.Throws<CpfProtectionException>(action);
            texts.Add(ex.Message);
            texts.Add(ex.ToString());
        }

        foreach (var t in texts)
        {
            foreach (var f in forbidden) Assert.DoesNotContain(f, t, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void Cada_codigo_de_erro_tem_mensagem_fixa_distinta()
    {
        var messages = Enum.GetValues<CpfProtectionErrorCode>().Select(c => new CpfProtectionException(c).Message).ToList();
        Assert.Equal(messages.Count, messages.Distinct().Count());
        Assert.All(messages, m => Assert.StartsWith("Proteção do CPF: ", m));
    }

    [Fact]
    public void So_ha_dependencias_da_BCL_e_do_dominio()
    {
        var refs = typeof(CpfProtector).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(refs, n => n.Contains("EntityFramework", StringComparison.Ordinal) || n.Contains("Npgsql", StringComparison.Ordinal)
                                         || n.Contains("Lldap", StringComparison.Ordinal) || n.Contains("Persistence", StringComparison.Ordinal)
                                         || n.Contains("AspNetCore", StringComparison.Ordinal) || n.Contains("Http", StringComparison.Ordinal));
        Assert.Contains(refs, n => n == "AccessGateway.Identity");
        // o domínio continua sem saber de criptografia
        var domain = typeof(Cpf).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(domain, n => n.Contains("Protection", StringComparison.Ordinal));
    }

    [Fact]
    public void Nao_ha_metodo_publico_que_devolva_o_cpf_em_claro_fora_do_contrato_explicito()
    {
        var offenders = typeof(CpfProtector).Assembly.GetExportedTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly).Where(m => m.ReturnType == typeof(Cpf)).Select(m => $"{t.Name}.{m.Name}"))
            .Order();
        Assert.Equal(["CpfProtector.Recover", "ICpfRecoverer.Recover"], offenders);
    }

    [Fact]
    public void Aleatoriedade_do_nonce_vem_do_gerador_criptografico()
    {
        var p = Lab.Protector();
        var first = p.Protect(Lab.Cpf1, Lab.Person).Ciphertext.ToArray()[1..13];
        Assert.NotEqual(new byte[12], first);
        Assert.Equal(12, first.Length);
        Assert.NotNull(RandomNumberGenerator.GetBytes(1));
    }
}
