using System.Text.Json;

namespace NetConnect;

public sealed class ProxyConfig
{
    public string Server { get; set; } = "";
    public int ServerPort { get; set; } = 443;
    public string Password { get; set; } = "";
    public string Method { get; set; } = "aes-256-gcm";
    public string? Prefix { get; set; }
    public int LocalPort { get; set; } = 1080;
    public bool SetSystemProxy { get; set; } = true;

    private static string ConfigDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "NetConnect");

    private static string ConfigPath => Path.Combine(ConfigDir, "config.json");

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static ProxyConfig Load()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                var json = File.ReadAllText(ConfigPath);
                return JsonSerializer.Deserialize<ProxyConfig>(json) ?? new ProxyConfig();
            }
        }
        catch
        {
        }
        return new ProxyConfig();
    }

    public void Save()
    {
        Directory.CreateDirectory(ConfigDir);
        File.WriteAllText(ConfigPath, JsonSerializer.Serialize(this, JsonOptions));
    }
}
