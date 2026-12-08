using Microsoft.Win32;

namespace NetConnect.Shadowsocks;

public static class SystemProxy
{
    private const string InternetSettingsPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;

    [System.Runtime.InteropServices.DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    public static void Enable(string host, int port) => Apply(1, $"socks={host}:{port}");

    public static void Disable() => Apply(0, null);

    private static void Apply(int enabled, string? proxyServer)
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsPath, writable: true)
            ?? throw new IOException("Не удалось открыть настройки прокси Windows");

        key.SetValue("ProxyEnable", enabled, RegistryValueKind.DWord);
        if (proxyServer is not null)
            key.SetValue("ProxyServer", proxyServer, RegistryValueKind.String);

        InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
    }
}
