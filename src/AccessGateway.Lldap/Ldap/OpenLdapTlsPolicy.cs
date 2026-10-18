using System.Runtime.InteropServices;

namespace AccessGateway.Lldap;

/// <summary>
/// Exige que a libldap (OpenLDAP, Linux) valide o nome do servidor SOMENTE pelo Subject Alternative Name (DNS/IP).
/// Sem isto, a libldap recai no CN quando o SAN não confere (medido na T09.4.6) e aceita um certificado emitido para outro nome.
/// Usa a opção nativa LDAP_OPT_X_TLS_REQUIRE_SAN = DEMAND (a mesma do <c>LDAPTLS_REQSAN=demand</c>), aplicada como padrão global do processo
/// ANTES de qualquer conexão, e a confere por leitura. Não substitui nem desliga a validação de cadeia/validade/CA (continua em <c>LDAPTLS_CACERT</c>);
/// nenhum callback de certificado é usado (no Linux o <c>VerifyServerCertificate</c> do .NET derruba toda conexão LDAPS: medido na T09.4.7).
/// Falha fechada: se a opção não puder ser aplicada, a conexão LDAPS não é feita.
/// </summary>
internal static class OpenLdapTlsPolicy
{
    private const int OptXTlsRequireSan = 0x601a; // ldap.h: LDAP_OPT_X_TLS_REQUIRE_SAN
    private const int TlsDemand = 2;              // LDAP_OPT_X_TLS_DEMAND

    private static readonly object Gate = new();
    private static bool _applied;

    /// <summary>Aplica a política (uma vez por processo). Sem efeito fora do Linux, onde a libldap não é usada.</summary>
    /// <exception cref="DllNotFoundException">libldap ausente (tratada pelo chamador como erro de implantação).</exception>
    /// <exception cref="InvalidOperationException">a libldap não aceitou a opção: não conectar.</exception>
    public static void EnsureStrictSan()
    {
        if (!OperatingSystem.IsLinux()) return;
        lock (Gate)
        {
            if (_applied) return;
            var value = TlsDemand;
            if (ldap_set_option(IntPtr.Zero, OptXTlsRequireSan, ref value) != 0)
                throw new InvalidOperationException("A libldap deste ambiente não aceitou LDAP_OPT_X_TLS_REQUIRE_SAN: a validação estrita do SAN não pode ser garantida; LDAPS recusado.");
            var back = -1;
            if (ldap_get_option(IntPtr.Zero, OptXTlsRequireSan, ref back) != 0 || back != TlsDemand)
                throw new InvalidOperationException("A libldap não confirmou LDAP_OPT_X_TLS_REQUIRE_SAN=demand: LDAPS recusado.");
            _applied = true;
        }
    }

#pragma warning disable SYSLIB1054 // opções simples (int*) em libldap; sem necessidade de código gerado
    [DllImport("libldap.so.2")]
    private static extern int ldap_set_option(IntPtr ld, int option, ref int value);

    [DllImport("libldap.so.2")]
    private static extern int ldap_get_option(IntPtr ld, int option, ref int value);
#pragma warning restore SYSLIB1054
}
