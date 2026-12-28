namespace AccessGateway.Identity.Tests;

public class PersonNameTests
{
    [Theory]
    [InlineData("  Ana   Maria  da Silva ", "Ana Maria da Silva")]
    [InlineData("João O'Neil-Souza Jr.", "João O'Neil-Souza Jr.")]
    [InlineData("josé DA silva", "josé DA silva")] // a caixa é preservada
    [InlineData("Ана Иванова", "Ана Иванова")]
    [InlineData("山田 太郎", "山田 太郎")]
    public void Normaliza_espacos_e_preserva_o_texto(string input, string expected)
        => Assert.Equal(expected, PersonName.Create(input).Value.Value);

    [Fact]
    public void Normaliza_para_NFC()
    {
        var decomposed = "Jose" + (char)0x0301; // "José" com acento combinante
        var name = PersonName.Create(decomposed).Value;
        Assert.Equal("Jos" + (char)0x00E9, name.Value);
        Assert.Equal(PersonName.Create("Jos" + (char)0x00E9).Value, name);
    }

    [Theory]
    [InlineData(null, IdentityErrorCode.Required)]
    [InlineData("", IdentityErrorCode.Required)]
    [InlineData("   ", IdentityErrorCode.Required)]
    [InlineData("Ana\nSilva", IdentityErrorCode.InvalidCharacters)]
    [InlineData("Ana\tSilva", IdentityErrorCode.InvalidCharacters)]
    [InlineData("Ana Silva 2", IdentityErrorCode.InvalidCharacters)]
    [InlineData("Ana <b>", IdentityErrorCode.InvalidCharacters)]
    [InlineData("Ana@Silva", IdentityErrorCode.InvalidCharacters)]
    [InlineData("Ana 😀", IdentityErrorCode.InvalidCharacters)]
    [InlineData(". - '", IdentityErrorCode.InvalidFormat)]
    public void Recusa_nomes_invalidos(string? input, IdentityErrorCode code)
    {
        var r = PersonName.Create(input);
        Assert.False(r.IsSuccess);
        Assert.Equal(new IdentityError(IdentityField.FullName, code), Assert.Single(r.Errors));
    }

    [Fact]
    public void Recusa_caracteres_invisiveis_e_separadores_de_linha()
    {
        foreach (var c in new[] { (char)0x200B, (char)0x200D, (char)0x2028, (char)0x2029, (char)0x0000, (char)0x0085 })
            Assert.False(PersonName.Create("Ana" + c + "Silva").IsSuccess, $"U+{(int)c:X4}");
    }

    [Fact]
    public void Limite_de_100_caracteres_apos_normalizar()
    {
        Assert.True(PersonName.Create(new string('a', 100)).IsSuccess);
        Assert.Equal(IdentityErrorCode.TooLong, PersonName.Create(new string('a', 101)).Errors[0].Code);
        Assert.True(PersonName.Create("  " + new string('a', 50) + "      " + new string('b', 49) + "  ").IsSuccess); // 100 após colapsar
    }
}

public class UsernameTests
{
    [Theory]
    [InlineData("  Alice.Silva ", "alice.silva")]
    [InlineData("MARIA_2", "maria_2")]
    [InlineData("jo", "jo")]
    [InlineData("a-b.c_d9", "a-b.c_d9")]
    public void Normaliza_para_minusculas(string input, string expected) => Assert.Equal(expected, Username.Create(input).Value.Value);

    [Theory]
    [InlineData(null, IdentityErrorCode.Required)]
    [InlineData(" ", IdentityErrorCode.Required)]
    [InlineData("a", IdentityErrorCode.TooShort)]
    [InlineData("1abc", IdentityErrorCode.InvalidFormat)]
    [InlineData("_abc", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana silva", IdentityErrorCode.InvalidFormat)]
    [InlineData("joão", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana@x", IdentityErrorCode.InvalidFormat)]
    [InlineData("abcdefghijabcdefghijabcdefghijabc", IdentityErrorCode.TooLong)]
    public void Recusa_formatos_invalidos(string? input, IdentityErrorCode code)
        => Assert.Equal(code, Assert.Single(Username.Create(input).Errors).Code);

    [Theory]
    [InlineData("admin")]
    [InlineData("Authelia")]
    [InlineData("gateway-api")]
    [InlineData("gateway-pw")]
    [InlineData("gateway-futura")]
    [InlineData("svc-backup")]
    [InlineData("lldap")]
    [InlineData("root")]
    public void Recusa_nomes_de_contas_tecnicas(string input)
        => Assert.Equal(IdentityErrorCode.Reserved, Assert.Single(Username.Create(input).Errors).Code);

    [Fact]
    public void Limite_de_32_caracteres() => Assert.True(Username.Create("a" + new string('b', 31)).IsSuccess);

    [Fact]
    public void Nao_tem_operacao_de_renomear()
    {
        Assert.Null(typeof(Username).GetProperty(nameof(Username.Value))!.SetMethod);
        Assert.Null(typeof(HumanIdentity).GetProperty(nameof(HumanIdentity.Username))!.SetMethod);
        Assert.DoesNotContain(typeof(HumanIdentity).GetMethods().Where(m => !m.IsSpecialName), m => m.Name.Contains("Username", StringComparison.OrdinalIgnoreCase)
                                                                        || m.Name.Contains("Rename", StringComparison.OrdinalIgnoreCase));
    }
}

public class EmailAddressTests
{
    [Theory]
    [InlineData("  Ana.Silva@Example.COM ", "ana.silva@example.com")]
    [InlineData("ana+tag@sub.example.com.br", "ana+tag@sub.example.com.br")]
    [InlineData("a_b-c%d@x-y.io", "a_b-c%d@x-y.io")]
    public void Normaliza_para_minusculas(string input, string expected) => Assert.Equal(expected, EmailAddress.Create(input).Value.Value);

    [Theory]
    [InlineData(null, IdentityErrorCode.Required)]
    [InlineData("", IdentityErrorCode.Required)]
    [InlineData("ana.example.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana@@example.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("a@b@example.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("@example.com", IdentityErrorCode.InvalidFormat)]
    [InlineData(".ana@example.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana.@example.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("an..a@example.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana@example", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana@-example.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana@example-.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana@example.c0m", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana@exa_mple.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("\"ana\"@example.com", IdentityErrorCode.InvalidFormat)]
    [InlineData("ana silva@example.com", IdentityErrorCode.InvalidCharacters)]
    [InlineData("joão@example.com", IdentityErrorCode.InvalidCharacters)]
    [InlineData("ana@exämple.com", IdentityErrorCode.InvalidCharacters)]
    public void Recusa_formatos_invalidos(string? input, IdentityErrorCode code)
        => Assert.Equal(code, Assert.Single(EmailAddress.Create(input).Errors).Code);

    [Fact]
    public void Limites_de_tamanho()
    {
        Assert.True(EmailAddress.Create(new string('a', 64) + "@example.com").IsSuccess);
        Assert.Equal(IdentityErrorCode.TooLong, EmailAddress.Create(new string('a', 65) + "@example.com").Errors[0].Code);
        var domain = string.Join('.', Enumerable.Repeat(new string('d', 60), 5)) + ".com"; // > 254 no total
        Assert.Equal(IdentityErrorCode.TooLong, EmailAddress.Create("a@" + domain).Errors[0].Code);
    }

    [Fact]
    public void Igualdade_sem_caixa_pela_normalizacao()
        => Assert.Equal(EmailAddress.Create("ANA@EXAMPLE.COM").Value, EmailAddress.Create("ana@example.com").Value);
}

public class CpfTests
{
    [Theory]
    [InlineData("529.982.247-25", "52998224725")]
    [InlineData("52998224725", "52998224725")]
    [InlineData(" 111 444 777 35 ", "11144477735")]
    [InlineData("111.444.777-35", "11144477735")]
    public void Normaliza_para_11_digitos(string input, string expected) => Assert.Equal(expected, Cpf.Create(input).Value.Digits);

    [Theory]
    [InlineData(null, IdentityErrorCode.Required)]
    [InlineData("  ", IdentityErrorCode.Required)]
    [InlineData("529.982.247-24", IdentityErrorCode.InvalidCheckDigits)]
    [InlineData("529.982.247-15", IdentityErrorCode.InvalidCheckDigits)]
    [InlineData("52998224a25", IdentityErrorCode.InvalidCharacters)]
    [InlineData("529/982/247-25", IdentityErrorCode.InvalidCharacters)]
    [InlineData("5299822472", IdentityErrorCode.TooShort)]
    [InlineData("529982247250", IdentityErrorCode.TooLong)]
    public void Recusa_cpfs_invalidos(string? input, IdentityErrorCode code)
        => Assert.Equal(code, Assert.Single(Cpf.Create(input).Errors).Code);

    [Theory]
    [InlineData('0')]
    [InlineData('1')]
    [InlineData('2')]
    [InlineData('3')]
    [InlineData('4')]
    [InlineData('5')]
    [InlineData('6')]
    [InlineData('7')]
    [InlineData('8')]
    [InlineData('9')]
    public void Recusa_sequencias_repetidas(char d)
        => Assert.Equal(IdentityErrorCode.RepeatedDigits, Assert.Single(Cpf.Create(new string(d, 11)).Errors).Code);

    [Fact]
    public void Aceita_cpfs_gerados_e_recusa_digito_verificador_alterado()
    {
        var rng = new Random(20261019);
        for (var n = 0; n < 2000; n++)
        {
            var cpf = Generate(rng);
            if (cpf.Distinct().Count() == 1) continue;
            Assert.True(Cpf.Create(cpf).IsSuccess, cpf);
            // Só os verificadores: no CPF, restos 0 e 1 geram o mesmo dígito (0), então trocar um dígito da BASE pode, raramente, dar
            // outro CPF válido (propriedade do algoritmo oficial, não defeito). Já um verificador alterado é sempre inválido.
            var pos = 9 + rng.Next(2);
            var changed = cpf[..pos] + (char)('0' + ((cpf[pos] - '0' + 1 + rng.Next(9)) % 10)) + cpf[(pos + 1)..];
            Assert.False(Cpf.Create(changed).IsSuccess, $"{cpf} -> {changed}");
        }
    }

    internal static string Generate(Random rng)
    {
        var d = new char[11];
        for (var i = 0; i < 9; i++) d[i] = (char)('0' + rng.Next(10));
        d[9] = (char)('0' + Cpf.CheckDigit(d.AsSpan(0, 9)));
        d[10] = (char)('0' + Cpf.CheckDigit(d.AsSpan(0, 10)));
        return new string(d);
    }
}

public class PhoneNumberTests
{
    [Theory]
    [InlineData("(51) 99999-0001", "+5551999990001")]
    [InlineData("51999990001", "+5551999990001")]
    [InlineData("+55 51 99999-0001", "+5551999990001")]
    [InlineData("+55 (51) 3333-4444", "+555133334444")]
    [InlineData("51 3333.4444", "+555133334444")]
    [InlineData("11 2345 6789", "+551123456789")]
    [InlineData("+1 202 555 0123", "+12025550123")]
    [InlineData("+351 912 345 678", "+351912345678")]
    public void Normaliza_para_E164(string input, string expected) => Assert.Equal(expected, PhoneNumber.Create(input).Value.E164);

    [Theory]
    [InlineData(null, IdentityErrorCode.Required)]
    [InlineData(" ", IdentityErrorCode.Required)]
    [InlineData("+", IdentityErrorCode.Required)]
    [InlineData("051 99999-0001", IdentityErrorCode.InvalidFormat)]       // prefixo 0 (operadora/longa distância)
    [InlineData("0055 51 99999-0001", IdentityErrorCode.InvalidFormat)]   // 00 internacional sem '+'
    [InlineData("(20) 99999-0001", IdentityErrorCode.InvalidArea)]        // DDD inexistente
    [InlineData("+55 10 99999-0001", IdentityErrorCode.InvalidArea)]
    [InlineData("(51) 89999-0001", IdentityErrorCode.InvalidFormat)]      // celular de 9 dígitos sem o 9
    [InlineData("(51) 6333-4444", IdentityErrorCode.InvalidFormat)]       // fixo fora de 2–5
    [InlineData("9999-0001", IdentityErrorCode.TooShort)]
    [InlineData("(51) 99999-00011", IdentityErrorCode.TooLong)]
    [InlineData("+55 51 9999", IdentityErrorCode.TooShort)]
    [InlineData("+0 123 456 789", IdentityErrorCode.InvalidArea)]
    [InlineData("+1234567890123456", IdentityErrorCode.TooLong)]
    [InlineData("+1 234", IdentityErrorCode.TooShort)]
    [InlineData("51 9999O-0001", IdentityErrorCode.InvalidCharacters)]
    [InlineData("+55 51 99999-0001 ramal 2", IdentityErrorCode.InvalidCharacters)]
    public void Recusa_telefones_invalidos(string? input, IdentityErrorCode code)
        => Assert.Equal(code, Assert.Single(PhoneNumber.Create(input).Errors).Code);
}
