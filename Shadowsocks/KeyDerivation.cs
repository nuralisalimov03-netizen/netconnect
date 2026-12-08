using System.Security.Cryptography;
using System.Text;

namespace NetConnect.Shadowsocks;

public static class KeyDerivation
{
    public static byte[] EvpBytesToKey(string password, int keyLength)
    {
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        var result = new byte[keyLength];
        var offset = 0;
        byte[]? previous = null;

        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        while (offset < keyLength)
        {
            md5.AppendData(previous ?? []);
            md5.AppendData(passwordBytes);
            var hash = md5.GetHashAndReset();
            previous = hash;

            var toCopy = Math.Min(hash.Length, keyLength - offset);
            Array.Copy(hash, 0, result, offset, toCopy);
            offset += toCopy;
        }
        return result;
    }
}
