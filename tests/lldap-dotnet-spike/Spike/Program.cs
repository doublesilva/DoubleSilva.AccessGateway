using System.Diagnostics;
using LldapDotnetSpike;
using LldapDotnetSpike.Client;

// T09.4.1 — harness do spike do cliente LLDAP. Modos:
//   all                      matriz de privilégios + comportamento operacional (LLDAP descartável)
//   outage <rótulo> [host]   tenta GraphQL e LDAP e classifica a falha (o run.sh pausa/para o LLDAP entre as chamadas)
var mode = args.Length > 0 ? args[0] : "all";
var host = Environment.GetEnvironmentVariable("LLDAP_HOST") ?? "lldap";

if (mode == "outage")
{
    var label = args.Length > 1 ? args[1] : "outage";
    var target = args.Length > 2 ? args[2] : host;
    return await Outage(label, target);
}

using var lab = new Lab(host, TimeSpan.FromSeconds(15));
await lab.BootstrapAsync();
await new Matrix(lab).RunAsync();
await new Operational(lab).RunAsync();

Out.Line();
var (clean, detail) = Out.LeakScan();
Out.Check("nenhum segredo, JWT ou cabeçalho Authorization na saída do protótipo", clean, detail);

// Só no laboratório: lista de senhas geradas, para o run.sh procurar nos logs do contêiner do LLDAP. Nunca vai ao repositório.
if (Directory.Exists("/state")) await File.WriteAllLinesAsync("/state/passwords.txt", Out.RegisteredSecrets);
Out.Line();
Out.Line($"RESULTADO: {Out.Passed} PASS, {Out.Failed} FAIL");
return Out.Failed == 0 ? 0 : 1;

static async Task<int> Outage(string label, string host)
{
    var options = new LldapOptions(host, 17170, 3890, Environment.GetEnvironmentVariable("LLDAP_BASE_DN") ?? "dc=example,dc=test", TimeSpan.FromSeconds(5));
    var pw = File.ReadAllText("/secrets/admin.pw").Trim();
    Out.Register(pw);
    Out.Line($"-- indisponibilidade: {label} (host {host}, timeout 5 s)");

    async Task Probe(string name, Func<Task> act)
    {
        var sw = Stopwatch.StartNew();
        var task = Task.Run(act);
        var done = await Task.WhenAny(task, Task.Delay(30_000));
        if (done != task)
        {
            Out.Check($"{name}: não pendurou", false, "sem retorno em 30 s (timeout do cliente NÃO é respeitado)");
            return;
        }

        try
        {
            await task;
            Out.Info($"{name}: OK em {sw.ElapsedMilliseconds} ms");
        }
        catch (LldapException e)
        {
            Out.Check($"{name}: falha classificada ({e.Kind}) em {sw.ElapsedMilliseconds} ms", e.Kind == LldapErrorKind.Unavailable && sw.ElapsedMilliseconds < 12_000, e.Message);
        }
    }

    using var gql = new LldapGraphQlClient(options, "admin", () => pw);
    await Probe("GraphQL (login+consulta)", async () => await new LldapDirectory(gql).ListGroupsAsync());
    await Probe("LDAP (bind)", () => { new LldapLdapClient(options, "admin", () => pw).CheckBind(); return Task.CompletedTask; });
    return Out.Failed == 0 ? 0 : 1;
}
