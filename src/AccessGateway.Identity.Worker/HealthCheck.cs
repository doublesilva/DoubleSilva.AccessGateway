namespace AccessGateway.Identity.Worker;

/// <summary>Modo <c>--healthcheck</c>: 0 = saudável, 1 = não saudável. Sem rede, sem banco, sem diretório: só lê o arquivo de saúde.</summary>
internal static class HealthCheck
{
    public static int Run(string[] args)
    {
        var path = Environment.GetEnvironmentVariable("Provisioning__HealthFile") ?? new ProvisioningOptions().HealthFile;
        var i = Array.IndexOf(args, "--file");
        if (i >= 0 && i + 1 < args.Length) path = args[i + 1];
        var (healthy, reason) = HealthFile.Evaluate(HealthFile.Read(path), DateTimeOffset.UtcNow);
        Console.WriteLine(healthy ? $"healthy: {reason}" : $"unhealthy: {reason}");
        return healthy ? 0 : 1;
    }
}
