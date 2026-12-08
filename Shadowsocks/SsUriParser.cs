using System.Net;
using System.Text;

namespace NetConnect.Shadowsocks;

public sealed record SsProfile(string Server, int ServerPort, string Password, string Method, string? Tag, string? Prefix = null);

public static class SsUriParser
{
    public static SsProfile Parse(string uri)
    {
        if (string.IsNullOrWhiteSpace(uri))
            throw new FormatException("Пустая ссылка");

        uri = uri.Trim();
        if (!uri.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
            throw new FormatException("Ссылка должна начинаться с ss://");

        var rest = uri[5..];

        var hashIndex = rest.IndexOf('#');
        string? tag = null;
        if (hashIndex >= 0)
        {
            tag = Uri.UnescapeDataString(rest[(hashIndex + 1)..]);
            rest = rest[..hashIndex];
        }

        string? prefix = null;
        var queryIndex = rest.IndexOf('?');
        if (queryIndex >= 0)
        {
            prefix = ParseQueryPrefix(rest[queryIndex..]);
            rest = rest[..queryIndex];
        }

        var atSign = rest.LastIndexOf('@');
        string userInfo;
        string hostPart;
        if (atSign >= 0)
        {
            userInfo = DecodeBase64(rest[..atSign]);
            hostPart = rest[(atSign + 1)..].TrimEnd('/');
        }
        else
        {
            var decoded = DecodeBase64(rest);
            var separator = decoded.LastIndexOf('@');
            if (separator < 0)
                throw new FormatException("Не найден разделитель @ в ссылке");
            userInfo = decoded[..separator];
            hostPart = decoded[(separator + 1)..].TrimEnd('/');
        }

        var colon = userInfo.IndexOf(':');
        if (colon < 0)
            throw new FormatException("Не найден метод шифрования");
        var method = userInfo[..colon];
        var password = userInfo[(colon + 1)..];

        var (host, port) = SplitHostPort(hostPart);

        if (string.IsNullOrWhiteSpace(password))
            throw new FormatException("Пустой пароль");
        if (!int.TryParse(port, out var portNumber) || portNumber is < 1 or > 65535)
            throw new FormatException($"Неверный порт: {port}");
        if (Uri.CheckHostName(host) == UriHostNameType.Unknown)
            throw new FormatException($"Неверный адрес сервера: {host}");

        return new SsProfile(host, portNumber, password, method.Trim(), string.IsNullOrWhiteSpace(tag) ? null : tag, prefix);
    }

    private static string? ParseQueryPrefix(string query)
    {
        var queryText = query.StartsWith('?') ? query[1..] : query;
        foreach (var pair in queryText.Split('&'))
        {
            var eq = pair.IndexOf('=');
            if (eq < 0)
                continue;
            if (!pair[..eq].Equals("prefix", StringComparison.OrdinalIgnoreCase))
                continue;
            var value = Uri.UnescapeDataString(pair[(eq + 1)..]);
            return value.Length == 0 ? null : value;
        }
        return null;
    }

    private static string DecodeBase64(string text)
    {
        text = text.Trim().Replace('-', '+').Replace('_', '/');
        var padding = text.Length % 4;
        if (padding == 2) text += "==";
        else if (padding == 3) text += "=";
        else if (padding == 1) throw new FormatException("Некорректная base64-строка");

        try
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String(text));
        }
        catch (FormatException)
        {
            throw new FormatException("Некорректная base64-кодировка в ссылке");
        }
    }

    private static (string Host, string Port) SplitHostPort(string hostPart)
    {
        if (hostPart.StartsWith('['))
        {
            var close = hostPart.IndexOf(']');
            if (close < 0)
                throw new FormatException("Незакрытая IPv6-скобка");
            var host = hostPart[1..close];
            var tail = hostPart[(close + 1)..];
            if (!tail.StartsWith(':'))
                throw new FormatException("Отсутствует порт у IPv6-адреса");
            return (host, tail[1..]);
        }

        var colon = hostPart.LastIndexOf(':');
        if (colon < 0)
            throw new FormatException("Отсутствует порт в адресе сервера");
        return (hostPart[..colon], hostPart[(colon + 1)..]);
    }
}
