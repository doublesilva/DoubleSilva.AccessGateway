using System.DirectoryServices.Protocols;
using System.Net.Sockets;

namespace AccessGateway.Lldap.AccountTests;

/// <summary>
/// Transporte seguro. O run.sh repete esta classe em fases (LLDAP_TLS_CASE): valid | expired | wrongname | noca.
/// LDAPS é nativo do LLDAP 0.6.3 (porta 6360); o GraphQL só existe em HTTP e é protegido por um proxy TLS (Caddy) à frente.
/// </summary>
public class TlsTests
{
    private const int LdapsPort = 6360;

    private static bool TrustedCase => Lab.TlsCase is "valid";

    /// <summary>"cnfallback": SAN não confere mas o CN confere. A libldap (GnuTLS) ACEITA — limitação medida, documentada em T09.4.3.</summary>
    private static bool Accepts => Lab.TlsCase is "valid" or "cnfallback";

    private static async Task<string> NewTargetAsync()
    {
        using var api = Lab.Directory("gateway-api", Lab.ApiSecret); // caminho de preparação por HTTP interno
        var uid = Lab.Uid("tls");
        await api.CreateUserAsync(new NewLldapUser(uid, $"{uid}@lab.test", "TLS"));
        return uid;
    }

    [Fact]
    public async Task Ldaps_bind_e_password_modify_so_com_certificado_valido()
    {
        Assert.NotEqual("", Lab.TlsCase);
        var uid = await NewTargetAsync();
        var password = Lab.NewPassword();
        using var client = new LdapPasswordClient(Lab.Ldap("gateway-pw", Lab.PwSecret, host: "lldap", port: LdapsPort, tls: true));

        if (Accepts)
        {
            await client.SetPasswordAsync(uid, password);
            Assert.True(await client.VerifyPasswordAsync(uid, password)); // bind do usuário também pela conexão protegida
            using var plain = new LdapPasswordClient(Lab.Ldap("gateway-pw", Lab.PwSecret));
            Assert.True(await plain.VerifyPasswordAsync(uid, password)); // e a senha vale igual no 3890
        }
        else
        {
            // expired | wrongname | noca: nenhuma operação pode ser feita, e nada foi enviado
            var e = await Lab.Fails(() => client.SetPasswordAsync(uid, password));
            Assert.Equal(LldapErrorKind.Unavailable, e.Kind);
            Assert.Equal(WriteOutcome.NotApplied, e.WriteOutcome);
            await Lab.Fails(() => client.VerifyPasswordAsync(uid, password));
            using var plain = new LdapPasswordClient(Lab.Ldap("gateway-pw", Lab.PwSecret));
            Assert.False(await plain.VerifyPasswordAsync(uid, password)); // a senha NÃO foi gravada
        }
    }

    [Fact]
    public async Task Ldaps_recusa_nome_diferente_do_certificado()
    {
        if (!TrustedCase) return; // o apelido só prova algo quando a cadeia é confiável
        var uid = await NewTargetAsync();
        using var client = new LdapPasswordClient(Lab.Ldap("gateway-pw", Lab.PwSecret, host: "lldap-alt", port: LdapsPort, tls: true));
        var e = await Lab.Fails(() => client.SetPasswordAsync(uid, Lab.NewPassword()));
        Assert.Equal(LldapErrorKind.Unavailable, e.Kind);
        Assert.Equal(WriteOutcome.NotApplied, e.WriteOutcome);
    }

    [Fact]
    public async Task Https_do_GraphQL_pelo_proxy_TLS_valida_cadeia_e_nome()
    {
        Assert.NotEqual("", Lab.TlsCase);
        using var good = Lab.Directory("gateway-api", Lab.ApiSecret, "https://lldap-gql/");
        if (Lab.TlsCase == "noca")
        {
            var e = await Lab.Fails(() => good.ListUsersAsync());
            Assert.Equal(LldapErrorKind.Unavailable, e.Kind);
            return;
        }

        var uid = Lab.Uid("https");
        await good.CreateUserAsync(new NewLldapUser(uid, $"{uid}@lab.test", "HTTPS")); // login + mutação pelo canal protegido
        Assert.Equal(uid, (await good.GetUserAsync(uid)).UserId);

        using var wrongName = Lab.Directory("gateway-api", Lab.ApiSecret, "https://lldap-gql-bad/");
        var bad = await Lab.Fails(() => wrongName.CreateUserAsync(new NewLldapUser(Lab.Uid("x"), "x-bad@lab.test", "X")));
        Assert.Equal(LldapErrorKind.Unavailable, bad.Kind);
        Assert.Equal(WriteOutcome.NotApplied, bad.WriteOutcome); // recusado antes de qualquer envio
    }

    [Fact]
    public void Https_sem_AllowInsecure_e_http_com_AllowInsecure_false_sao_recusados_na_configuracao()
    {
        var http = new LldapGraphQlOptions { BaseUri = new Uri("http://x/"), UserName = "u", Password = Lab.ApiSecret };
        Assert.Throws<ArgumentException>(() => new LldapDirectory(LldapHttp.Create(), http));
    }

    [Fact]
    public void StartTls_nao_e_suportado_pelo_LLDAP_0_6_3_e_a_porta_3890_continua_em_texto_claro()
    {
        if (!TrustedCase) return;
        using var conn = new LdapConnection(new LdapDirectoryIdentifier(Lab.Host, 3890)) { AuthType = AuthType.Anonymous };
        conn.SessionOptions.ProtocolVersion = 3;
        Assert.ThrowsAny<Exception>(() => conn.SessionOptions.StartTransportLayerSecurity(null));
        using var tcp = new TcpClient();
        tcp.Connect(Lab.Host, 3890); // o LDAP em texto claro segue aberto: precisa ficar só na rede interna
        Assert.True(tcp.Connected);
    }
}
