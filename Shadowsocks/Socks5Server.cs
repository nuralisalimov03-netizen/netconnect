using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace NetConnect.Shadowsocks;

public sealed class Socks5Server
{
    private readonly int _localPort;
    private readonly string _serverHost;
    private readonly int _serverPort;
    private readonly string _password;
    private readonly string _method;
    private readonly byte[]? _prefix;
    private readonly IAeadCipher _cipherTemplate;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private volatile bool _running;

    public event Action<string>? Status;
    public event Action<string>? Error;

    public bool IsRunning => _running;

    public Socks5Server(int localPort, SsProfile profile)
    {
        _localPort = localPort;
        _serverHost = profile.Server;
        _serverPort = profile.ServerPort;
        _password = profile.Password;
        _method = profile.Method;
        _prefix = profile.Prefix is null ? null : Encoding.UTF8.GetBytes(profile.Prefix);
        _cipherTemplate = CipherFactory.Create(_method, _password);
    }

    public void Start()
    {
        if (_running)
            throw new InvalidOperationException("Сервер уже запущен");

        _cts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Loopback, _localPort);
        _listener.Start();
        _running = true;
        Status?.Invoke($"Локальный прокси запущен: 127.0.0.1:{_localPort}");
        _ = AcceptLoopAsync(_cts.Token);
    }

    public async Task StopAsync()
    {
        if (!_running)
            return;

        _running = false;
        _cts?.Cancel();
        try
        {
            _listener?.Stop();
        }
        catch
        {
        }
        await Task.Delay(100);
        Status?.Invoke("Прокси остановлен");
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _running)
        {
            TcpClient client;
            try
            {
                client = await _listener!.AcceptTcpClientAsync(ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            _ = HandleClientAsync(client, ct);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        try
        {
            using var _ = client;
            client.NoDelay = true;
            var stream = client.GetStream();

            var target = await Socks5HandshakeAsync(stream, ct);
            if (target is null)
                return;

            var (host, port) = target.Value;
            var (remoteStream, _) = await ConnectToServerAsync(host, port, ct);

            await using (remoteStream)
            {
                await RelayAsync(stream, remoteStream, ct);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Error?.Invoke(ex.Message);
        }
    }

    private static async Task<(string Host, int Port)?> Socks5HandshakeAsync(NetworkStream stream, CancellationToken ct)
    {
        var header = await ReadExactAsync(stream, 2, ct);
        if (header[0] != 0x05)
            return null;

        var methodCount = header[1];
        var methods = await ReadExactAsync(stream, methodCount, ct);
        if (Array.IndexOf(methods, (byte)0x00) < 0)
        {
            await stream.WriteAsync(new byte[] { 0x05, 0xFF }, ct);
            return null;
        }
        await stream.WriteAsync(new byte[] { 0x05, 0x00 }, ct);

        var request = await ReadExactAsync(stream, 4, ct);
        if (request[1] != 0x01)
        {
            await stream.WriteAsync(new byte[] { 0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct);
            return null;
        }

        string host;
        byte[] addressBytes;
        switch (request[3])
        {
            case 0x01:
            {
                var addr = await ReadExactAsync(stream, 4, ct);
                host = new IPAddress(addr).ToString();
                addressBytes = addr;
                break;
            }
            case 0x03:
            {
                var lengthByte = await ReadExactAsync(stream, 1, ct);
                var length = lengthByte[0];
                var domain = await ReadExactAsync(stream, length, ct);
                host = Encoding.ASCII.GetString(domain);
                addressBytes = domain;
                break;
            }
            case 0x04:
            {
                var addr = await ReadExactAsync(stream, 16, ct);
                host = new IPAddress(addr).ToString();
                addressBytes = addr;
                break;
            }
            default:
                await stream.WriteAsync(new byte[] { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct);
                return null;
        }

        var portBytes = await ReadExactAsync(stream, 2, ct);
        var port = (portBytes[0] << 8) | portBytes[1];

        await stream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct);
        return (host, port);
    }

    private async Task<(NetworkStream Stream, SsAeadStream Tunnel)> ConnectToServerAsync(string targetHost, int targetPort, CancellationToken ct)
    {
        var remote = new TcpClient();
        remote.NoDelay = true;

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));

        try
        {
            await remote.ConnectAsync(_serverHost, _serverPort, timeoutCts.Token);
        }
        catch
        {
            remote.Dispose();
            throw new IOException($"Не удалось подключиться к SS-серверу {_serverHost}:{_serverPort}");
        }

        var remoteStream = remote.GetStream();

        if (_prefix is { Length: > 0 })
            await remoteStream.WriteAsync(_prefix, ct);

        var salt = RandomNumberGenerator.GetBytes(_cipherTemplate.SaltLength);
        await remoteStream.WriteAsync(salt, ct);

        var tunnel = new SsAeadStream(remoteStream, _cipherTemplate, salt);
        var targetAddress = BuildTargetAddress(targetHost, targetPort);
        await tunnel.WriteAsync(targetAddress, ct);

        Status?.Invoke($"Туннель открыт: {targetHost}:{targetPort}");
        return (remoteStream, tunnel);
    }

    private static byte[] BuildTargetAddress(string host, int port)
    {
        byte[] addressBytes;
        byte atyp;
        int headerLength;
        if (IPAddress.TryParse(host, out var ip))
        {
            addressBytes = ip.GetAddressBytes();
            atyp = addressBytes.Length == 4 ? (byte)0x01 : (byte)0x04;
            headerLength = 1;
        }
        else
        {
            addressBytes = Encoding.UTF8.GetBytes(host);
            if (addressBytes.Length > 255)
                throw new IOException("Слишком длинное доменное имя");
            atyp = 0x03;
            headerLength = 2;
        }

        var result = new byte[headerLength + addressBytes.Length + 2];
        result[0] = atyp;
        if (atyp == 0x03)
            result[1] = (byte)addressBytes.Length;
        addressBytes.CopyTo(result, headerLength);
        result[^2] = (byte)(port >> 8);
        result[^1] = (byte)(port & 0xFF);
        return result;
    }

    private static async Task RelayAsync(NetworkStream clientStream, Stream tunnel, CancellationToken ct)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        var upload = CopyAsync(clientStream, tunnel, linkedCts.Token);
        var download = CopyAsync(tunnel, clientStream, linkedCts.Token);

        await Task.WhenAny(upload, download);
        linkedCts.Cancel();
        try
        {
            await Task.WhenAll(upload, download);
        }
        catch
        {
        }
    }

    private static async Task CopyAsync(Stream source, Stream destination, CancellationToken ct)
    {
        var buffer = new byte[8192];
        try
        {
            int read;
            while ((read = await source.ReadAsync(buffer, ct)) > 0)
            {
                await destination.WriteAsync(buffer.AsMemory(0, read), ct);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException)
        {
        }
        finally
        {
            try
            {
                source.Close();
                destination.Close();
            }
            catch
            {
            }
        }
    }

    private static async Task<byte[]> ReadExactAsync(NetworkStream stream, int count, CancellationToken ct)
    {
        var result = new byte[count];
        var offset = 0;
        while (offset < count)
        {
            var read = await stream.ReadAsync(result.AsMemory(offset), ct);
            if (read == 0)
                throw new EndOfStreamException("Соединение закрыто клиентом");
            offset += read;
        }
        return result;
    }
}
