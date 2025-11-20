using NUnit.Framework;
using NUnit.Framework;
using FluentAssertions;
using SafeVault.Utilities;

namespace SafeVault.Tests.SecurityTests;

/// <summary>
/// Tests to verify input validation mechanisms
/// Ensures all user inputs are properly validated before processing
/// </summary>
[TestFixture]
public class InputValidationTests
{
    [Test]
    [TestCase("test@example.com", true)]
    [TestCase("user.name@company.co.uk", true)]
    [TestCase("user+tag@example.com", true)]
    [TestCase("invalid.email", false)]
    [TestCase("@example.com", false)]
    [TestCase("user@", false)]
    [TestCase("", false)]
    [TestCase("not-an-email", false)]
    public void IsValidEmail_ShouldValidateEmailFormat(string email, bool expected)
    {
        // Act
        var result = ValidationHelper.IsValidEmail(email);

        // Assert
        result.Should().Be(expected, $"Email '{email}' should be {(expected ? "valid" : "invalid")}");
    }

    [Test]
    [TestCase("https://example.com", true)]
    [TestCase("http://example.com", true)]
    [TestCase("https://sub.example.com/path", true)]
    [TestCase("https://example.com:8080", true)]
    [TestCase("ftp://example.com", false)] // FTP not typically considered valid URL for web apps
    [TestCase("not-a-url", false)]
    [TestCase("", false)]
    [TestCase("javascript:alert('xss')", false)]
    public void IsValidUrl_ShouldValidateUrlFormat(string url, bool expected)
    {
        // Act
        var result = ValidationHelper.IsValidUrl(url);

        // Assert
        result.Should().Be(expected, $"URL '{url}' should be {(expected ? "valid" : "invalid")}");
    }

    [Test]
    [TestCase("Test", 1, 10, true)]
    [TestCase("Hello World", 1, 20, true)]
    [TestCase("", 1, 10, false)]
    [TestCase("A", 2, 10, false)]
    [TestCase("TooLongString", 1, 5, false)]
    public void IsValidLength_ShouldValidateStringLength(string input, int min, int max, bool expected)
    {
        // Act
        var result = ValidationHelper.IsValidLength(input, min, max);

        // Assert
        result.Should().Be(expected, $"String '{input}' length should be {(expected ? "valid" : "invalid")} for range {min}-{max}");
    }

    [Test]
    [TestCase("Password123!", true)]
    [TestCase("Str0ng#Pass", true)]
    [TestCase("Complex$1aA", true)]
    [TestCase("weak", false)]
    [TestCase("NoDigits!", false)]
    [TestCase("noupperca$e1", false)]
    [TestCase("NOLOWERCASE1!", false)]
    [TestCase("NoSpecial123", false)]
    [TestCase("Short1!", false)]
    public void IsStrongPassword_ShouldValidatePasswordStrength(string password, bool expected)
    {
        // Act
        var result = ValidationHelper.IsStrongPassword(password);

        // Assert
        result.Should().Be(expected, $"Password should be {(expected ? "strong" : "weak")}");
    }

    [Test]
    [TestCase("ValidInput123", true)]
    [TestCase("User@Name", true)]
    [TestCase("Test#Value", true)]
    [TestCase("Question?", true)]
    [TestCase("<script>", false)] // Contains invalid character
    [TestCase("Test&Value", false)] // & not in allowed list
    [TestCase("Test|Value", false)] // | not allowed
    [TestCase("Test;Drop", false)] // ; not allowed
    public void IsValidCharacters_ShouldOnlyAllowSafeCharacters(string input, bool expected)
    {
        // Act
        var result = ValidationHelper.IsValidCharacters(input);

        // Assert
        result.Should().Be(expected, $"Input '{input}' should be {(expected ? "valid" : "invalid")}");
    }

    [Test]
    public void IsValidEmail_ShouldRejectNull()
    {
        // Act
        var result = ValidationHelper.IsValidEmail(null!);

        // Assert
        result.Should().BeFalse("Null email should be invalid");
    }

    [Test]
    public void IsValidUrl_ShouldRejectNull()
    {
        // Act
        var result = ValidationHelper.IsValidUrl(null!);

        // Assert
        result.Should().BeFalse("Null URL should be invalid");
    }

    [Test]
    [TestCase(null, 1, 10)]
    [TestCase("", 1, 10)]
    [TestCase("   ", 1, 10)]
    public void IsValidLength_ShouldRejectInvalidInputs(string? input, int min, int max)
    {
        // Act
        var result = ValidationHelper.IsValidLength(input, min, max);

        // Assert
        result.Should().BeFalse($"Input should be invalid for range {min}-{max}");
    }

    [Test]
    public void IsStrongPassword_ShouldRejectNull()
    {
        // Act
        var result = ValidationHelper.IsStrongPassword(null!);

        // Assert
        result.Should().BeFalse("Null password should be invalid");
    }

    [Test]
    [TestCase("test@example.com")]
    [TestCase("user.name@company.co.uk")]
    public void IsValidEmail_ShouldAcceptValidEmails(string email)
    {
        // Act
        var result = ValidationHelper.IsValidEmail(email);

        // Assert
        result.Should().BeTrue($"Valid email should be accepted: {email}");
    }

    [Test]
    [TestCase("plaintext")]
    [TestCase("no spaces allowed")]
    [TestCase("test@test")]
    [TestCase("missing.domain@")]
    [TestCase("admin@localhost")]
    public void IsValidEmail_ShouldRejectInvalidFormats(string invalidEmail)
    {
        // Act
        var result = ValidationHelper.IsValidEmail(invalidEmail);

        // Assert
        result.Should().BeFalse($"Invalid email should be rejected: {invalidEmail}");
    }

    [Test]
    [TestCase("https://example.com")]
    [TestCase("https://www.example.com/path/to/resource")]
    [TestCase("https://example.com:8080/api/endpoint")]
    public void IsValidUrl_ShouldAcceptValidUrls(string url)
    {
        // Act
        var result = ValidationHelper.IsValidUrl(url);

        // Assert
        result.Should().BeTrue($"Valid URL should be accepted: {url}");
    }

    [Test]
    public void IsValidCharacters_ShouldAcceptAlphanumeric()
    {
        // Arrange
        var input = "ABC123xyz789";

        // Act
        var result = ValidationHelper.IsValidCharacters(input);

        // Assert
        result.Should().BeTrue("Alphanumeric characters should be accepted");
    }

    [Test]
    public void IsValidCharacters_ShouldAcceptAllowedSpecialChars()
    {
        // Arrange
        var input = "User@Name#123?";

        // Act
        var result = ValidationHelper.IsValidCharacters(input);

        // Assert
        result.Should().BeTrue("Allowed special characters (@, #, $, ?) should be accepted");
    }

    [Test]
    [TestCase("<")]
    [TestCase(">")]
    [TestCase("&")]
    [TestCase(";")]
    [TestCase("|")]
    [TestCase("\\")]
    public void IsValidCharacters_ShouldRejectDangerousChars(string dangerousChar)
    {
        // Arrange
        var input = $"Test{dangerousChar}Value";

        // Act
        var result = ValidationHelper.IsValidCharacters(input);

        // Assert
        result.Should().BeFalse($"Dangerous character should be rejected: {dangerousChar}");
    }

    [Test]
    public void ValidationCombination_ShouldWorkTogether()
    {
        // Arrange
        var email = "test@example.com";
        var password = "StrongP@ss123";
        var serviceName = "MyService123";

        // Act
        var emailValid = ValidationHelper.IsValidEmail(email);
        var passwordStrong = ValidationHelper.IsStrongPassword(password);
        var serviceNameValid = ValidationHelper.IsValidCharacters(serviceName) &&
                               ValidationHelper.IsValidLength(serviceName, 1, 100);

        // Assert
        emailValid.Should().BeTrue();
        passwordStrong.Should().BeTrue();
        serviceNameValid.Should().BeTrue();
    }

    [Test]
    [TestCase("a", 1, 1, true)]
    [TestCase("abc", 3, 3, true)]
    [TestCase("test", 1, 3, false)]
    public void IsValidLength_ShouldHandleExactLength(string input, int min, int max, bool expected)
    {
        // Act
        var result = ValidationHelper.IsValidLength(input, min, max);

        // Assert
        result.Should().Be(expected);
    }
}
