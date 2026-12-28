using System.Reflection;
using System.Xml.Linq;
using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Provisioning.Lldap;
using AccessGateway.Lldap;
using Npgsql;

namespace AccessGateway.Identity.WorkerComposition.Tests;

/// <summary>Garante que a composição do worker NÃO carrega a proteção do CPF: nem a assembly, nem os tipos, nem arquivos de chave.</summary>
public class WorkerCompositionTests
{
    private static readonly string[] Forbidden = ["AccessGateway.Identity.Protection", "AccessGateway.Identity.Application"];

    private static readonly Assembly[] Roots =
        [typeof(LldapDirectoryWriter).Assembly, typeof(ProvisioningProcessor).Assembly, typeof(ProvisioningStore).Assembly, typeof(ILldapDirectory).Assembly];

    private static HashSet<string> Closure(params Assembly[] roots)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var queue = new Queue<AssemblyName>(roots.Select(r => r.GetName()));
        while (queue.Count > 0)
        {
            var name = queue.Dequeue();
            if (name.Name is null || !seen.Add(name.Name)) continue;
            Assembly asm;
            try
            {
                asm = Assembly.Load(name);
            }
            catch (FileNotFoundException)
            {
                continue;
            }

            foreach (var r in asm.GetReferencedAssemblies()) queue.Enqueue(r);
        }

        return seen;
    }

    [Fact]
    public void O_fecho_de_assemblies_do_worker_nao_inclui_a_protecao_do_CPF_nem_a_camada_de_aplicacao()
    {
        var closure = Closure(Roots);
        foreach (var f in Forbidden) Assert.DoesNotContain(f, closure);
        Assert.Contains("AccessGateway.Identity.Provisioning", closure); // (controle) o fecho foi de fato percorrido
        Assert.Contains("AccessGateway.Identity.Persistence", closure);
        Assert.Contains("AccessGateway.Identity", closure);
        Assert.DoesNotContain(closure, n => n.Contains("Protection", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Nenhum_tipo_de_protecao_de_CPF_existe_nas_assemblies_do_worker()
    {
        var names = Roots.SelectMany(a => a.GetTypes()).Select(t => t.FullName ?? t.Name).ToList();
        foreach (var banned in new[] { "ICpfProtector", "ICpfRecoverer", "ICpfKeyRotation", "CpfKeyring", "CpfProtector", "ProtectedCpfValue" })
            Assert.DoesNotContain(names, n => n.EndsWith("." + banned, StringComparison.Ordinal) || n == banned);
    }

    [Fact]
    public void Os_projetos_do_worker_nao_referenciam_protecao_aplicacao_nem_arquivos_de_chaves()
    {
        var src = FindSrc();
        foreach (var project in new[] { "AccessGateway.Identity.Provisioning", "AccessGateway.Identity.Provisioning.Lldap" })
        {
            var dir = Path.Combine(src, project);
            var csproj = XDocument.Load(Path.Combine(dir, project + ".csproj"));
            var refs = csproj.Descendants("ProjectReference").Select(e => (string)e.Attribute("Include")!).ToList();
            Assert.DoesNotContain(refs, r => r.Contains("Protection", StringComparison.OrdinalIgnoreCase) || r.Contains("AccessGateway.Identity.Application", StringComparison.Ordinal));
            Assert.DoesNotContain(csproj.Descendants("PackageReference").Select(e => (string)e.Attribute("Include")!), p => p.Contains("Crypto", StringComparison.OrdinalIgnoreCase));
            var sep = Path.DirectorySeparatorChar;
            foreach (var file in Directory.EnumerateFiles(dir, "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains($"{sep}obj{sep}") && !f.Contains($"{sep}bin{sep}")))
            {
                var text = File.ReadAllText(file);
                foreach (var banned in new[] { "Identity.Protection", "ICpfProtector", "ICpfRecoverer", "CpfKeyring", "cpf-hmac", ".key\"", "KEY_SEED", "System.Security.Cryptography.Aes" })
                    Assert.False(text.Contains(banned, StringComparison.Ordinal), $"{Path.GetFileName(file)} menciona '{banned}'");
            }
        }
    }

    [Fact]
    public void O_grafo_completo_do_worker_se_monta_sem_nenhum_servico_de_CPF()
    {
        using var ds = NpgsqlDataSource.Create("Host=127.0.0.1;Port=1;Username=agw_worker;Password=x;Database=none"); // nenhuma conexão é aberta
        var queue = new ProvisioningStore(ds);
        var identities = new StoreProvisioningIdentityReader(new ProvisioningIdentityStore(ds));
        var directory = new NoDirectory();
        var processor = new ProvisioningProcessor(queue, identities, new DirectoryProvisioningExecutor(new LldapDirectoryWriter(directory)));
        var reconciler = new ReconciliationProcessor(queue, identities, new LldapDirectoryReader(directory));
        Assert.NotNull(processor);
        Assert.NotNull(reconciler);
        var ctorParams = new[] { typeof(ProvisioningProcessor), typeof(ReconciliationProcessor), typeof(StoreProvisioningIdentityReader), typeof(DirectoryProvisioningExecutor), typeof(LldapDirectoryWriter), typeof(LldapDirectoryReader) }
            .SelectMany(t => t.GetConstructors()).SelectMany(c => c.GetParameters()).Select(p => p.ParameterType.FullName ?? p.ParameterType.Name);
        Assert.DoesNotContain(ctorParams, n => n.Contains("Cpf", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void O_contrato_de_leitura_so_expoe_o_perfil_e_a_versao()
    {
        Assert.Equal(["Email", "FullName", "PersonId", "Phone", "Status", "Username", "Version"], typeof(ProvisioningIdentity).GetProperties().Select(p => p.Name).Order());
        Assert.Equal(["GetAsync"], typeof(IProvisioningIdentityReader).GetMethods().Select(m => m.Name));
        Assert.DoesNotContain("Ficticia", new ProvisioningIdentity(Guid.NewGuid(), "ana", "Ana Ficticia", "ana@example.test", null, IdentityStatus.Pending, 1).ToString());
    }

    private static string FindSrc()
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Directory.GetParent(dir)?.FullName)
        {
            if (Directory.Exists(Path.Combine(dir, "src", "AccessGateway.Identity.Provisioning"))) return Path.Combine(dir, "src");
        }

        throw new DirectoryNotFoundException("src/ não encontrado a partir de " + AppContext.BaseDirectory);
    }

    private sealed class NoDirectory : ILldapDirectory
    {
        public Task<LldapUser> GetUserAsync(string userId, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<LldapUser>> ListUsersAsync(string? groupName = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<LldapUser> CreateUserAsync(NewLldapUser user, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task UpdateUserAsync(string userId, LldapUserUpdate update, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<LldapGroup>> GetGroupsAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<ChangeResult> AddUserToGroupAsync(string userId, string groupName, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<ChangeResult> RemoveUserFromGroupAsync(string userId, string groupName, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task SetAttributesAsync(string userId, IReadOnlyDictionary<string, IReadOnlyList<string>> attributes, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task RemoveAttributesAsync(string userId, IReadOnlyCollection<string> attributeNames, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<ChangeResult> RemoveAttributeValuesAsync(string userId, string attributeName, IReadOnlyCollection<string> values, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
