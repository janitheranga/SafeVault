using System.Security.Cryptography;
using System.Text;

namespace SafeVault.Utilities;

/// <summary>
/// Encryption helper for securing sensitive data at rest
/// Implements OWASP data protection guidelines using AES-256 encryption
/// </summary>
public class EncryptionHelper
{
    private readonly byte[] _key;
    private readonly byte[] _iv;

    /// <summary>
    /// Constructor - initializes encryption with key and IV
    /// In production, these should be securely stored (e.g., Azure Key Vault, AWS KMS)
    /// </summary>
    /// <param name="key">Encryption key (32 bytes for AES-256)</param>
    /// <param name="iv">Initialization vector (16 bytes)</param>
    public EncryptionHelper(string key, string iv)
    {
        _key = Encoding.UTF8.GetBytes(key.PadRight(32).Substring(0, 32));
        _iv = Encoding.UTF8.GetBytes(iv.PadRight(16).Substring(0, 16));
    }

    /// <summary>
    /// Encrypts plaintext using AES-256
    /// </summary>
    /// <param name="plainText">Text to encrypt</param>
    /// <returns>Base64 encoded encrypted text</returns>
    public string Encrypt(string plainText)
    {
        if (string.IsNullOrEmpty(plainText))
            return string.Empty;

        using var aes = Aes.Create();
        aes.Key = _key;
        aes.IV = _iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;

        using var encryptor = aes.CreateEncryptor(aes.Key, aes.IV);
        using var msEncrypt = new MemoryStream();
        using var csEncrypt = new CryptoStream(msEncrypt, encryptor, CryptoStreamMode.Write);
        using (var swEncrypt = new StreamWriter(csEncrypt))
        {
            swEncrypt.Write(plainText);
        }

        return Convert.ToBase64String(msEncrypt.ToArray());
    }

    /// <summary>
    /// Decrypts ciphertext using AES-256
    /// </summary>
    /// <param name="cipherText">Base64 encoded encrypted text</param>
    /// <returns>Decrypted plaintext</returns>
    public string Decrypt(string cipherText)
    {
        if (string.IsNullOrEmpty(cipherText))
            return string.Empty;

        using var aes = Aes.Create();
        aes.Key = _key;
        aes.IV = _iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;

        using var decryptor = aes.CreateDecryptor(aes.Key, aes.IV);
        using var msDecrypt = new MemoryStream(Convert.FromBase64String(cipherText));
        using var csDecrypt = new CryptoStream(msDecrypt, decryptor, CryptoStreamMode.Read);
        using var srDecrypt = new StreamReader(csDecrypt);

        return srDecrypt.ReadToEnd();
    }

    /// <summary>
    /// Generates a cryptographically secure random string
    /// Useful for tokens, salts, etc.
    /// </summary>
    /// <param name="length">Length of the random string</param>
    /// <returns>Random string</returns>
    public static string GenerateSecureRandomString(int length)
    {
        const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        var randomBytes = new byte[length];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(randomBytes);

        var result = new StringBuilder(length);
        foreach (byte b in randomBytes)
        {
            result.Append(chars[b % chars.Length]);
        }

        return result.ToString();
    }

    /// <summary>
    /// Hashes data using SHA-256
    /// </summary>
    /// <param name="input">Input to hash</param>
    /// <returns>Base64 encoded hash</returns>
    public static string HashSha256(string input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;

        using var sha256 = SHA256.Create();
        var bytes = Encoding.UTF8.GetBytes(input);
        var hash = sha256.ComputeHash(bytes);
        return Convert.ToBase64String(hash);
    }
}
