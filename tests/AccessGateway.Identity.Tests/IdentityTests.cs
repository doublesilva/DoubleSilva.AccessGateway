using System.Reflection;

namespace AccessGateway.Identity.Tests;

public class HumanIdentityTests
{
    internal static HumanIdentityInput Valid(string username = "ana.silva", string email = "Ana.Silva@Example.com", string cpf = "529.982.247-25")
        => new("  Ana  Silva ", username, email, cpf, "(51) 99999-0001");

    [Fact]
    public void Cadastro_normaliza_os_cinco_campos_e_nasce_pendente()
    {
        var id = Guid.NewGuid();
        var identity = HumanIdentity.Register(id, Valid()).Value;

        Assert.Equal(id, identity.PersonId);
        Assert.Equal("Ana Silva", identity.FullName.Value);
        Assert.Equal("ana.silva", identity.Username.Value);
        Assert.Equal("ana.silva@example.com", identity.Email.Value);
        Assert.Equal("52998224725", identity.Cpf.Digits);
        Assert.Equal("+5551999990001", identity.Phone!.E164);
        Assert.Equal(IdentityStatus.Pending, identity.Status);
    }

    [Fact]
    public void Os_quatro_campos_obrigatorios_devolvem_todos_os_erros_e_o_telefone_vazio_nao_e_erro()
    {
        var r = HumanIdentity.Register(Guid.NewGuid(), new HumanIdentityInput(null, "", "  ", null, "  "));

        Assert.False(r.IsSuccess);
        Assert.Equal(
            [IdentityField.FullName, IdentityField.Username, IdentityField.Email, IdentityField.Cpf],
            r.Errors.Select(e => e.Field));
        Assert.All(r.Errors, e => Assert.Equal(IdentityErrorCode.Required, e.Code));
        Assert.Throws<IdentityValidationException>(() => r.Value);
    }

    [Theory]
    [InlineData(IdentityField.FullName)]
    [InlineData(IdentityField.Username)]
    [InlineData(IdentityField.Email)]
    [InlineData(IdentityField.Cpf)]
    public void Cada_campo_obrigatorio_ausente_impede_o_cadastro_sem_excecao(IdentityField missing)
    {
        var v = Valid();
        var input = missing switch
        {
            IdentityField.FullName => v with { FullName = null },
            IdentityField.Username => v with { Username = null },
            IdentityField.Email => v with { Email = null },
            _ => v with { Cpf = null },
        };
        Assert.Equal(new IdentityError(missing, IdentityErrorCode.Required), Assert.Single(HumanIdentity.Register(Guid.NewGuid(), input).Errors));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Criacao_sem_telefone_e_valida_e_nao_guarda_string_vazia(string? phone)
    {
        var identity = HumanIdentity.Register(Guid.NewGuid(), Valid() with { Phone = phone }).Value;
        Assert.Null(identity.Phone);
        Assert.Equal(IdentityStatus.Pending, identity.Status);
        Assert.Null(HumanIdentityFields.Validate(Valid() with { Phone = phone }).Value.Phone);
    }

    [Fact]
    public void Telefone_informado_invalido_continua_sendo_erro_mesmo_sendo_opcional()
    {
        foreach (var (phone, code) in new[] { ("(20) 99999-0001", IdentityErrorCode.InvalidArea), ("9999-0001", IdentityErrorCode.TooShort), ("51 9999O-0001", IdentityErrorCode.InvalidCharacters) })
            Assert.Equal(new IdentityError(IdentityField.Phone, code), Assert.Single(HumanIdentity.Register(Guid.NewGuid(), Valid() with { Phone = phone }).Errors));
    }

    [Fact]
    public void Adicionar_substituir_e_remover_telefone()
    {
        var identity = HumanIdentity.Register(Guid.NewGuid(), Valid() with { Phone = null }).Value;
        Assert.Null(identity.Phone);

        identity.ChangePhone(PhoneNumber.Create("(51) 99999-0001").Value); // adiciona
        Assert.Equal("+5551999990001", identity.Phone!.E164);
        identity.ChangePhone(PhoneNumber.Create("+351 912 345 678").Value); // substitui
        Assert.Equal("+351912345678", identity.Phone!.E164);
        identity.RemovePhone();
        Assert.Null(identity.Phone);
        identity.RemovePhone(); // idempotente
        Assert.Null(identity.Phone);
        Assert.Throws<ArgumentNullException>(() => identity.ChangePhone(null!)); // remover é explícito
    }

    [Fact]
    public void Remover_telefone_nao_afeta_os_demais_campos()
    {
        var identity = HumanIdentity.Register(Guid.NewGuid(), Valid()).Value;
        var (id, user, name, mail, cpf) = (identity.PersonId, identity.Username, identity.FullName, identity.Email, identity.Cpf);
        identity.Activate();
        identity.RemovePhone();
        Assert.Equal((id, user, name, mail, cpf, IdentityStatus.Active), (identity.PersonId, identity.Username, identity.FullName, identity.Email, identity.Cpf, identity.Status));
    }

    [Fact]
    public void Restore_aceita_identidade_sem_telefone()
    {
        var fields = HumanIdentityFields.Validate(Valid() with { Phone = null }).Value;
        Assert.Null(HumanIdentity.Restore(Guid.NewGuid(), fields, IdentityStatus.Active).Phone);
    }

    [Fact]
    public void Conta_tecnica_nao_e_cadastravel_como_pessoa()
        => Assert.Equal(new IdentityError(IdentityField.Username, IdentityErrorCode.Reserved),
            Assert.Single(HumanIdentity.Register(Guid.NewGuid(), Valid(username: "gateway-api")).Errors));

    [Fact]
    public void PersonId_vazio_e_recusado()
        => Assert.Throws<ArgumentException>(() => HumanIdentity.Register(Guid.Empty, Valid()));

    [Fact]
    public void Edicao_muda_os_campos_editaveis_e_preserva_PersonId_e_username()
    {
        var identity = HumanIdentity.Register(Guid.NewGuid(), Valid()).Value;
        var (id, username) = (identity.PersonId, identity.Username);

        identity.ChangeFullName(PersonName.Create("Ana Maria Silva").Value);
        identity.ChangeEmail(EmailAddress.Create("ana@novo.example").Value);
        identity.ChangeCpf(Cpf.Create("111.444.777-35").Value);
        identity.ChangePhone(PhoneNumber.Create("(11) 2345-6789").Value);

        Assert.Equal(id, identity.PersonId);
        Assert.Equal(username, identity.Username);
        Assert.Equal("Ana Maria Silva", identity.FullName.Value);
        Assert.Equal("ana@novo.example", identity.Email.Value);
        Assert.Equal("11144477735", identity.Cpf.Digits);
        Assert.Equal("+551123456789", identity.Phone!.E164);
        Assert.Throws<ArgumentNullException>(() => identity.ChangeEmail(null!));
    }

    [Theory]
    [InlineData(IdentityStatus.Pending, IdentityStatus.Pending, true)]
    [InlineData(IdentityStatus.Pending, IdentityStatus.Active, true)]
    [InlineData(IdentityStatus.Pending, IdentityStatus.Disabled, true)]
    [InlineData(IdentityStatus.Active, IdentityStatus.Active, true)]
    [InlineData(IdentityStatus.Active, IdentityStatus.Disabled, true)]
    [InlineData(IdentityStatus.Active, IdentityStatus.Pending, false)]
    [InlineData(IdentityStatus.Disabled, IdentityStatus.Disabled, true)]
    [InlineData(IdentityStatus.Disabled, IdentityStatus.Active, true)]
    [InlineData(IdentityStatus.Disabled, IdentityStatus.Pending, false)]
    public void Matriz_de_transicoes_de_status(IdentityStatus from, IdentityStatus to, bool allowed)
        => Assert.Equal(allowed, HumanIdentity.IsAllowed(from, to));

    [Fact]
    public void Ativar_desativar_e_reativar()
    {
        var identity = HumanIdentity.Register(Guid.NewGuid(), Valid()).Value;
        Assert.True(identity.Activate().IsSuccess);
        Assert.Equal(IdentityStatus.Active, identity.Status);
        Assert.True(identity.Disable().IsSuccess);
        Assert.Equal(IdentityStatus.Disabled, identity.Status);
        Assert.True(identity.Disable().IsSuccess); // idempotente
        Assert.True(identity.Activate().IsSuccess);
        Assert.Equal(IdentityStatus.Active, identity.Status);
    }

    [Fact]
    public void Pendente_pode_ser_desativada_direto_e_nao_existe_volta_a_pendente()
    {
        var identity = HumanIdentity.Register(Guid.NewGuid(), Valid()).Value;
        Assert.True(identity.Disable().IsSuccess);
        Assert.DoesNotContain(typeof(HumanIdentity).GetMethods(), m => m.Name.Contains("Pending", StringComparison.Ordinal));
    }

    [Fact]
    public void Restore_reconstroi_sem_revalidar_status_e_recusa_valores_invalidos()
    {
        var fields = HumanIdentityFields.Validate(Valid()).Value;
        var id = Guid.NewGuid();
        var restored = HumanIdentity.Restore(id, fields, IdentityStatus.Disabled);
        Assert.Equal(IdentityStatus.Disabled, restored.Status);
        Assert.Equal(fields.Username, restored.Username);
        Assert.Throws<ArgumentOutOfRangeException>(() => HumanIdentity.Restore(id, fields, (IdentityStatus)42));
        Assert.Throws<ArgumentException>(() => HumanIdentity.Restore(Guid.Empty, fields, IdentityStatus.Active));
    }
}

public class SensitiveDataTests
{
    private const string Name = "Ana Secreta Silva";
    private const string Email = "ana.secreta@example.com";
    private const string CpfText = "52998224725";
    private const string PhoneText = "+5551999990001";

    [Fact]
    public void Normalizacao_disponivel_no_host_de_teste() => Assert.True(PersonName.Create("Jose" + (char)0x0301).IsSuccess);

    [Fact]
    public void Representacoes_textuais_nao_revelam_dados_pessoais()
    {
        var identity = HumanIdentity.Register(Guid.NewGuid(), new HumanIdentityInput(Name, "ana.s", Email, CpfText, PhoneText)).Value;
        var texts = new[]
        {
            identity.ToString(), identity.FullName.ToString(), identity.Email.ToString(), identity.Cpf.ToString(), identity.Phone!.ToString(),
            HumanIdentityFields.Validate(new HumanIdentityInput(Name, "ana.s", Email, CpfText, PhoneText)).Value.ToString(),
            UniqueIdentityKeys.Of(identity).ToString(),
        };
        foreach (var t in texts)
        {
            Assert.DoesNotContain("Secreta", t, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("ana.secreta@", t);
            Assert.DoesNotContain("982247", t);
            Assert.DoesNotContain("99999", t);
        }

        Assert.Equal("***.***.***-25", identity.Cpf.ToString());
        Assert.Equal("a***@example.com", identity.Email.ToString());
        Assert.Equal("+55*******0001", identity.Phone!.ToString());
    }

    [Theory]
    [InlineData("Ana Secreta 123", "1secreta", "ana secreta@example.com", "529.982.247-24", "(20) 99999-0001")]
    [InlineData("Ana\nSecreta", "Ana Secreta", "secreta@", "52998224a25", "+55 51 99999-00X1")]
    public void Erros_e_excecoes_nao_repetem_o_que_foi_digitado(string name, string username, string email, string cpf, string phone)
    {
        var r = HumanIdentity.Register(Guid.NewGuid(), new HumanIdentityInput(name, username, email, cpf, phone));
        Assert.Equal(5, r.Errors.Count);
        var ex = Assert.Throws<IdentityValidationException>(() => r.Value);
        var all = string.Join("|", r.Errors.Select(e => e.Message + e)) + r + ex + ex.Message;
        foreach (var fragment in new[] { "Secreta", "secreta", "529.982", "52998224", "99999", "0001" })
            Assert.DoesNotContain(fragment, all);
    }
}

public class UniquenessTests
{
    private sealed class FakeChecker(params IdentityField[] conflicts) : IIdentityUniquenessChecker
    {
        public int Calls { get; private set; }

        public UniqueIdentityKeys? LastKeys { get; private set; }

        public Guid? LastExcluding { get; private set; }

        public Task<IReadOnlyCollection<IdentityField>> FindConflictsAsync(UniqueIdentityKeys keys, Guid? excludingPersonId, CancellationToken cancellationToken = default)
        {
            Calls++;
            LastKeys = keys;
            LastExcluding = excludingPersonId;
            return Task.FromResult<IReadOnlyCollection<IdentityField>>(conflicts);
        }
    }

    [Fact]
    public async Task Sem_conflitos_devolve_a_identidade_pendente_com_as_chaves_normalizadas()
    {
        var checker = new FakeChecker();
        var r = await HumanIdentityRegistration.ValidateNewAsync(Guid.NewGuid(), HumanIdentityTests.Valid(), checker);

        Assert.True(r.IsSuccess);
        Assert.Equal(IdentityStatus.Pending, r.Value.Status);
        Assert.Equal("ana.silva", checker.LastKeys!.Username.Value);
        Assert.Equal("ana.silva@example.com", checker.LastKeys.Email.Value);
        Assert.Equal("52998224725", checker.LastKeys.Cpf.Digits);
        Assert.Null(checker.LastExcluding);
    }

    [Fact]
    public async Task Conflitos_viram_AlreadyInUse_por_campo_sem_valores()
    {
        var checker = new FakeChecker(IdentityField.Cpf, IdentityField.Email, IdentityField.Email);
        var r = await HumanIdentityRegistration.ValidateNewAsync(Guid.NewGuid(), HumanIdentityTests.Valid(), checker);

        Assert.Equal(
            [new IdentityError(IdentityField.Email, IdentityErrorCode.AlreadyInUse), new IdentityError(IdentityField.Cpf, IdentityErrorCode.AlreadyInUse)],
            r.Errors);
        Assert.DoesNotContain("52998224725", r.ToString());
    }

    [Fact]
    public async Task Erro_de_formato_nao_consulta_a_unicidade()
    {
        var checker = new FakeChecker(IdentityField.Username);
        var r = await HumanIdentityRegistration.ValidateNewAsync(Guid.NewGuid(), HumanIdentityTests.Valid(cpf: "111.111.111-11"), checker);

        Assert.Equal(new IdentityError(IdentityField.Cpf, IdentityErrorCode.RepeatedDigits), Assert.Single(r.Errors));
        Assert.Equal(0, checker.Calls);
    }
}

public class ArchitectureTests
{
    [Fact]
    public void Dominio_nao_depende_de_LLDAP_nem_do_backend_YAML_nem_de_infraestrutura()
    {
        var refs = typeof(HumanIdentity).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(refs, n => n.StartsWith("AccessGateway.", StringComparison.Ordinal));
        Assert.DoesNotContain(refs, n => n.Contains("DirectoryServices", StringComparison.Ordinal) || n.Contains("Http", StringComparison.Ordinal)
                                         || n.Contains("Data", StringComparison.Ordinal) || n.Contains("AspNetCore", StringComparison.Ordinal));
    }

    [Fact]
    public void Tipos_de_valor_nao_tem_setters_publicos()
    {
        foreach (var t in new[] { typeof(PersonName), typeof(Username), typeof(EmailAddress), typeof(Cpf), typeof(PhoneNumber) })
        {
            Assert.All(t.GetProperties(BindingFlags.Public | BindingFlags.Instance), p => Assert.Null(p.SetMethod));
            Assert.Empty(t.GetConstructors(BindingFlags.Public | BindingFlags.Instance));
        }
    }
}
