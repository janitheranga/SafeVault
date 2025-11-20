using NUnit.Framework;
using FluentAssertions;
using SafeVault.Utilities;

namespace SafeVault.Tests.SecurityTests;

/// <summary>
/// Tests to verify encryption and data protection mechanisms
/// Ensures sensitive data is properly encrypted and decrypted
/// </summary>
[TestFixture]
public class EncryptionTests
{
    [Test]
    public void EncryptDecrypt_ShouldReturnOriginalText()
    {
        // Arrange
        var encryptionKey = "ThisIsA32CharacterLongKeyForAES!";
        var encryptionIV = "ThisIs16BytesIV!";
        var helper = new EncryptionHelper(encryptionKey, encryptionIV);
        var plainText = "my-secret-password";

        // Act
        var encrypted = helper.Encrypt(plainText);
        var decrypted = helper.Decrypt(encrypted);

        // Assert
        decrypted.Should().Be(plainText, "Decryption should return original plain text");
        encrypted.Should().NotBe(plainText, "Encrypted text should be different from plain text");
    }

    [Test]
    public void Encrypt_ShouldProduceDifferentOutputThanInput()
    {
        // Arrange
        var encryptionKey = "ThisIsA32CharacterLongKeyForAES!";
        var encryptionIV = "ThisIs16BytesIV!";
        var helper = new EncryptionHelper(encryptionKey, encryptionIV);
        var plainText = "sensitive-credential";

        // Act
        var encrypted = helper.Encrypt(plainText);

        // Assert
        encrypted.Should().NotBe(plainText);
        encrypted.Should().NotBeNullOrWhiteSpace();
    }

    [Test]
    public void Encrypt_SamePlainTextShouldProduceSameEncryption()
    {
        // Arrange
        var encryptionKey = "ThisIsA32CharacterLongKeyForAES!";
        var encryptionIV = "ThisIs16BytesIV!";
        var helper = new EncryptionHelper(encryptionKey, encryptionIV);
        var plainText = "test-password";

        // Act
        var encrypted1 = helper.Encrypt(plainText);
        var encrypted2 = helper.Encrypt(plainText);

        // Assert
        encrypted1.Should().Be(encrypted2, "Same plain text with same key should produce same encryption");
    }

    [Test]
    public void Encrypt_DifferentKeysShouldProduceDifferentEncryption()
    {
        // Arrange
        var key1 = "FirstKey32CharactersLongForAES!!";
        var key2 = "SecondKey32CharactersLongForAES!";
        var iv = "ThisIs16BytesIV!";
        var helper1 = new EncryptionHelper(key1, iv);
        var helper2 = new EncryptionHelper(key2, iv);
        var plainText = "secret-data";

        // Act
        var encrypted1 = helper1.Encrypt(plainText);
        var encrypted2 = helper2.Encrypt(plainText);

        // Assert
        encrypted1.Should().NotBe(encrypted2, "Different keys should produce different encryption");
    }

    [Test]
    public void Decrypt_WithWrongKey_ShouldFail()
    {
        // Arrange
        var correctKey = "CorrectKey32CharactersLongForA!!";
        var wrongKey = "WrongKey32CharactersLongForAES!!";
        var iv = "ThisIs16BytesIV!";
        var helperCorrect = new EncryptionHelper(correctKey, iv);
        var helperWrong = new EncryptionHelper(wrongKey, iv);
        var plainText = "secret-password";

        // Act
        var encrypted = helperCorrect.Encrypt(plainText);
        Action decryptWithWrongKey = () => helperWrong.Decrypt(encrypted);

        // Assert
        decryptWithWrongKey.Should().Throw<Exception>("Decryption with wrong key should fail");
    }

    [Test]
    [TestCase("password123")]
    [TestCase("my-email@example.com")]
    [TestCase("1234-5678-9012-3456")]
    [TestCase("Special Characters: !@#$%^&*()")]
    [TestCase("")]
    public void EncryptDecrypt_ShouldHandleVariousInputs(string input)
    {
        // Arrange
        var encryptionKey = "ThisIsA32CharacterLongKeyForAES!";
        var encryptionIV = "ThisIs16BytesIV!";
        var helper = new EncryptionHelper(encryptionKey, encryptionIV);

        // Act
        var encrypted = helper.Encrypt(input);
        var decrypted = helper.Decrypt(encrypted);

        // Assert
        decrypted.Should().Be(input);
    }

    [Test]
    public void GenerateRandomString_ShouldProduceDifferentStrings()
    {
        // Act
        var random1 = EncryptionHelper.GenerateSecureRandomString(32);
        var random2 = EncryptionHelper.GenerateSecureRandomString(32);

        // Assert
        random1.Should().NotBe(random2, "Random strings should be unique");
        random1.Length.Should().Be(32);
        random2.Length.Should().Be(32);
    }

    [Test]
    [TestCase(16)]
    [TestCase(32)]
    [TestCase(64)]
    [TestCase(128)]
    public void GenerateRandomString_ShouldRespectLength(int length)
    {
        // Act
        var randomString = EncryptionHelper.GenerateSecureRandomString(length);

        // Assert
        randomString.Length.Should().Be(length);
    }

    [Test]
    public void ComputeHash_ShouldProduceSameHashForSameInput()
    {
        // Arrange
        var input = "test-data-to-hash";

        // Act
        var hash1 = EncryptionHelper.HashSha256(input);
        var hash2 = EncryptionHelper.HashSha256(input);

        // Assert
        hash1.Should().Be(hash2, "Same input should produce same hash");
    }

    [Test]
    public void ComputeHash_ShouldProduceDifferentHashForDifferentInput()
    {
        // Arrange
        var input1 = "first-input";
        var input2 = "second-input";

        // Act
        var hash1 = EncryptionHelper.HashSha256(input1);
        var hash2 = EncryptionHelper.HashSha256(input2);

        // Assert
        hash1.Should().NotBe(hash2, "Different inputs should produce different hashes");
    }

    [Test]
    public void ComputeHash_ShouldProduceConsistentLength()
    {
        // Arrange
        var inputs = new[] { "short", "medium length input", "very long input with lots of characters to hash" };

        // Act & Assert
        foreach (var input in inputs)
        {
            var hash = EncryptionHelper.HashSha256(input);
            hash.Length.Should().Be(44, "SHA-256 hash should always be 44 characters (base64)");
        }
    }

    [Test]
    public void EncryptedData_ShouldNotBeReadable()
    {
        // Arrange
        var encryptionKey = "ThisIsA32CharacterLongKeyForAES!";
        var encryptionIV = "ThisIs16BytesIV!";
        var helper = new EncryptionHelper(encryptionKey, encryptionIV);
        var sensitiveData = "social-security-number:123-45-6789";

        // Act
        var encrypted = helper.Encrypt(sensitiveData);

        // Assert
        encrypted.Should().NotContain("social-security-number");
        encrypted.Should().NotContain("123-45-6789");
        encrypted.Should().NotContain("123");
    }

    [Test]
    public void Encrypt_EmptyString_ShouldSucceed()
    {
        // Arrange
        var encryptionKey = "ThisIsA32CharacterLongKeyForAES!";
        var encryptionIV = "ThisIs16BytesIV!";
        var helper = new EncryptionHelper(encryptionKey, encryptionIV);

        // Act
        var encrypted = helper.Encrypt("");
        var decrypted = helper.Decrypt(encrypted);

        // Assert
        encrypted.Should().BeEmpty("Empty string should return empty encrypted result");
        decrypted.Should().BeEmpty("Decryption of empty should return empty string");
    }

    [Test]
    public void Encrypt_LongString_ShouldSucceed()
    {
        // Arrange
        var encryptionKey = "ThisIsA32CharacterLongKeyForAES!";
        var encryptionIV = "ThisIs16BytesIV!";
        var helper = new EncryptionHelper(encryptionKey, encryptionIV);
        var longText = new string('A', 10000); // 10,000 characters

        // Act
        var encrypted = helper.Encrypt(longText);
        var decrypted = helper.Decrypt(encrypted);

        // Assert
        decrypted.Should().Be(longText);
        decrypted.Length.Should().Be(10000);
    }
}
