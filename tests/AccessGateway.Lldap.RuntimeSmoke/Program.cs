using System.Runtime.InteropServices;
using AccessGateway.Lldap;

// Fumaça na imagem de execução: bind LDAP, Password Modify e GraphQL pela biblioteca. Saída 0 = tudo funcionou.
Console.WriteLine($"{RuntimeInformation.OSDescription} | {RuntimeInformation.OSArchitecture} | {RuntimeInformation.FrameworkDescription}");
var host = Environment.GetEnvironmentVariable("LLDAP_HOST") ?? "lldap";
var secret = new FileSecretSource("/secrets/admin.pw");
try
{
    using var ldap = new LdapPasswordClient(new LdapPasswordOptions
    {
        Host = host, Port = 3890, BaseDn = "dc=example,dc=test", UserName = "admin", Password = secret, UseTls = false, AllowInsecureTransport = true,
        Timeout = TimeSpan.FromSeconds(10),
    });
    var adminPw = await secret.GetSecretAsync();
    Console.WriteLine($"bind LDAP do admin: {await ldap.VerifyPasswordAsync("admin", adminPw)}");

    using var http = LldapHttp.Create();
    using var dir = new LldapDirectory(http, new LldapGraphQlOptions
    {
        BaseUri = new Uri($"http://{host}:17170/"), UserName = "admin", Password = secret, AllowInsecureTransport = true,
    });
    var uid = $"smoke-{Guid.NewGuid().ToString("N")[..8]}";
    await dir.CreateUserAsync(new NewLldapUser(uid, $"{uid}@lab.test", "Smoke"));
    var pw = $"Lab!{Guid.NewGuid():N}Zz9";
    await ldap.SetPasswordAsync(uid, pw);
    Console.WriteLine($"GraphQL + Password Modify + bind do usuário: {await ldap.VerifyPasswordAsync(uid, pw)}");
    Console.WriteLine("SMOKE OK");
    return 0;
}
catch (Exception e)
{
    Console.WriteLine($"SMOKE FALHOU: {e.GetType().Name}: {e.Message}");
    return 2;
}
