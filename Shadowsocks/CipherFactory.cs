using System.Security.Cryptography;

namespace NetConnect.Shadowsocks;

public interface IAeadCipher
{
    int SaltLength { get; }
    int TagLength { get; }
    byte[] DeriveSubkey(byte[] salt);
    void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag);
    void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, Span<byte> tag);
}

public abstract class AeadCipherBase : IAeadCipher
{
    private readonly byte[] _key;

    protected AeadCipherBase(byte[] key)
    {
        if (key.Length is not (16 or 32))
            throw new NotSupportedException("Длина ключа должна быть 128 или 256 бит");
        _key = key;
    }

    public int SaltLength => _key.Length;

    public abstract int TagLength { get; }

    public byte[] DeriveSubkey(byte[] salt) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA1, _key, _key.Length, salt, "ss-subkey"u8.ToArray());

    public abstract void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag);

    public abstract void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, Span<byte> tag);
}

public sealed class AesGcmCipher : AeadCipherBase
{
    private const int TagSize = 16;
    private readonly AesGcm _aes;

    public AesGcmCipher(byte[] key) : base(key)
    {
        if (key.Length is not (16 or 32))
            throw new NotSupportedException("Ключ AES-GCM должен быть 128 или 256 бит");
        _aes = new AesGcm(key, TagSize);
    }

    public override int TagLength => TagSize;

    public override void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag) =>
        _aes.Encrypt(nonce, plaintext, ciphertext, tag);

    public override void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, Span<byte> tag) =>
        _aes.Decrypt(nonce, ciphertext, tag, plaintext);
}

public sealed class ChaCha20Cipher : AeadCipherBase
{
    private const int TagSize = 16;
    private readonly byte[] _key;
    private readonly Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305 _cipher = new();

    public ChaCha20Cipher(byte[] key) : base(key)
    {
        if (key.Length != 32)
            throw new NotSupportedException("Ключ ChaCha20-Poly1305 должен быть 256 бит");
        _key = (byte[])key.Clone();
    }

    public override int TagLength => TagSize;

    public override void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag)
    {
        _cipher.Init(true, new Org.BouncyCastle.Crypto.Parameters.AeadParameters(
            new Org.BouncyCastle.Crypto.Parameters.KeyParameter(_key), TagSize * 8, nonce.ToArray()));
        var input = plaintext.ToArray();
        var output = new byte[_cipher.GetOutputSize(input.Length)];
        var written = _cipher.ProcessBytes(input, 0, input.Length, output, 0);
        written += _cipher.DoFinal(output, written);
        output.AsSpan(0, plaintext.Length).CopyTo(ciphertext);
        output.AsSpan(plaintext.Length, written - plaintext.Length).CopyTo(tag);
    }

    public override void Decrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, Span<byte> tag)
    {
        _cipher.Init(false, new Org.BouncyCastle.Crypto.Parameters.AeadParameters(
            new Org.BouncyCastle.Crypto.Parameters.KeyParameter(_key), TagSize * 8, nonce.ToArray()));
        var input = new byte[ciphertext.Length + TagSize];
        ciphertext.CopyTo(input);
        tag.CopyTo(input.AsSpan(ciphertext.Length));
        var output = new byte[_cipher.GetOutputSize(input.Length)];
        var written = _cipher.ProcessBytes(input, 0, input.Length, output, 0);
        written += _cipher.DoFinal(output, written);
        output.AsSpan(0, written).CopyTo(plaintext);
    }
}

public static class CipherFactory
{
    public static readonly string[] SupportedMethods =
    [
        "aes-256-gcm",
        "aes-128-gcm",
        "chacha20-ietf-poly1305",
    ];

    public static int KeyLengthFor(string method) => method switch
    {
        "aes-128-gcm" => 16,
        "aes-256-gcm" => 32,
        "chacha20-ietf-poly1305" => 32,
        _ => throw new NotSupportedException($"Метод шифрования «{method}» не поддерживается"),
    };

    public static IAeadCipher Create(string method, string password)
    {
        var key = KeyDerivation.EvpBytesToKey(password, KeyLengthFor(method));
        return FromKey(method, key);
    }

    public static IAeadCipher FromKey(string method, byte[] key) => method switch
    {
        "aes-128-gcm" or "aes-256-gcm" => new AesGcmCipher(key),
        "chacha20-ietf-poly1305" => new ChaCha20Cipher(key),
        _ => throw new NotSupportedException($"Метод шифрования «{method}» не поддерживается"),
    };
}
