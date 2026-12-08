using System.Buffers.Binary;

namespace NetConnect.Shadowsocks;

public sealed class SsAeadStream : Stream
{
    public const int MaxChunkSize = 0x3FFF;

    private readonly Stream _inner;
    private readonly byte[] _subkey;
    private readonly int _tagLength;
    private readonly IAeadCipher _template;
    private readonly IAeadCipher _writeAead;
    private readonly IAeadCipher _readAead;
    private readonly byte[] _writeNonce = new byte[12];
    private readonly byte[] _readNonce = new byte[12];
    private readonly byte[] _lengthPlain = new byte[2];
    private readonly byte[] _lengthCipher = new byte[2];
    private readonly byte[] _lengthTag;
    private readonly byte[] _payloadPlain = new byte[MaxChunkSize];
    private readonly byte[] _payloadCipher = new byte[MaxChunkSize];
    private readonly byte[] _payloadTag;
    private int _readPos;
    private int _readLen;

    public SsAeadStream(Stream inner, IAeadCipher aeadTemplate, byte[] salt)
    {
        _inner = inner;
        _template = aeadTemplate;
        _tagLength = aeadTemplate.TagLength;
        _lengthTag = new byte[_tagLength];
        _payloadTag = new byte[_tagLength];
        _subkey = aeadTemplate.DeriveSubkey(salt);
        _writeAead = CreateAead();
        _readAead = CreateAead();
    }

    private IAeadCipher CreateAead()
    {
        var keyCopy = (byte[])_subkey.Clone();
        return _template switch
        {
            AesGcmCipher => new AesGcmCipher(keyCopy),
            ChaCha20Cipher => new ChaCha20Cipher(keyCopy),
            _ => throw new NotSupportedException("Неподдерживаемый тип шифра"),
        };
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    private void EncryptNext(IAeadCipher aead, Span<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag)
    {
        aead.Encrypt(nonce, plaintext, ciphertext, tag);
        IncrementNonce(nonce);
    }

    private void DecryptNext(IAeadCipher aead, Span<byte> nonce, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, Span<byte> tag)
    {
        aead.Decrypt(nonce, ciphertext, plaintext, tag);
        IncrementNonce(nonce);
    }

    internal static void IncrementNonce(Span<byte> nonce)
    {
        for (var i = 0; i < nonce.Length; i++)
        {
            nonce[i]++;
            if (nonce[i] != 0)
                break;
        }
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.Length == 0)
        {
            await WriteChunkAsync(buffer, cancellationToken);
            return;
        }

        var offset = 0;
        while (offset < buffer.Length)
        {
            var length = Math.Min(buffer.Length - offset, MaxChunkSize);
            await WriteChunkAsync(buffer.Slice(offset, length), cancellationToken);
            offset += length;
        }
    }

    private async ValueTask WriteChunkAsync(ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(_lengthPlain, (ushort)payload.Length);
        EncryptNext(_writeAead, _writeNonce, _lengthPlain, _lengthCipher, _lengthTag);
        await _inner.WriteAsync(_lengthCipher, ct);
        await _inner.WriteAsync(_lengthTag, ct);

        EncryptNext(_writeAead, _writeNonce, payload.Span, _payloadCipher.AsSpan(0, payload.Length), _payloadTag);
        await _inner.WriteAsync(_payloadCipher[..payload.Length], ct);
        await _inner.WriteAsync(_payloadTag, ct);
        await _inner.FlushAsync(ct);
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.Length == 0)
            return 0;

        while (_readPos >= _readLen)
        {
            if (!await ReadChunkAsync(cancellationToken))
                return 0;
        }

        var count = Math.Min(buffer.Length, _readLen - _readPos);
        _payloadPlain.AsSpan(_readPos, count).CopyTo(buffer.Span);
        _readPos += count;
        return count;
    }

    private async ValueTask<bool> ReadChunkAsync(CancellationToken ct)
    {
        await ReadExactAsync(_lengthCipher, ct);
        await ReadExactAsync(_lengthTag, ct);
        DecryptNext(_readAead, _readNonce, _lengthCipher, _lengthPlain, _lengthTag);
        var length = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(_lengthPlain);
        if (length == 0)
            return false;

        await ReadExactAsync(_payloadCipher.AsMemory(0, length), ct);
        await ReadExactAsync(_payloadTag, ct);
        DecryptNext(_readAead, _readNonce, _payloadCipher.AsSpan(0, length), _payloadPlain.AsSpan(0, length), _payloadTag);
        _readPos = 0;
        _readLen = length;
        return true;
    }

    private async ValueTask ReadExactAsync(Memory<byte> target, CancellationToken ct)
    {
        var offset = 0;
        while (offset < target.Length)
        {
            var read = await _inner.ReadAsync(target[offset..], ct);
            if (read == 0)
                throw new EndOfStreamException("Соединение с SS-сервером разорвано");
            offset += read;
        }
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Flush() => _inner.Flush();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
