using System.Text.RegularExpressions;
using System.Web;

namespace SafeVault.Utilities;

/// <summary>
/// Input validation helper class
/// Implements OWASP input validation guidelines to prevent injection attacks
/// Validates user input allowing only letters, digits, and specific special characters (@, #, $, ?)
/// </summary>
public static class ValidationHelper
{
    // Allowed characters: letters, digits, and @, #, $, ?
    private static readonly Regex AllowedInputPattern = new Regex(
        @"^[a-zA-Z0-9@#$?]+$",
        RegexOptions.Compiled
    );

    // Email validation pattern
    private static readonly Regex EmailPattern = new Regex(
        @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
        RegexOptions.Compiled
    );

    // URL validation pattern
    private static readonly Regex UrlPattern = new Regex(
        @"^https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)$",
        RegexOptions.Compiled
    );

    // Pattern for alphanumeric with spaces
    private static readonly Regex AlphanumericWithSpacesPattern = new Regex(
        @"^[a-zA-Z0-9\s]+$",
        RegexOptions.Compiled
    );

    /// <summary>
    /// Validates input against allowed character set (letters, digits, @, #, $, ?)
    /// </summary>
    /// <param name="input">Input string to validate</param>
    /// <returns>True if input contains only allowed characters</returns>
    public static bool IsValidInput(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return false;

        return AllowedInputPattern.IsMatch(input);
    }

    /// <summary>
    /// Validates email format
    /// </summary>
    /// <param name="email">Email address to validate</param>
    /// <returns>True if email format is valid</returns>
    public static bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
            return false;

        return EmailPattern.IsMatch(email) && email.Length <= 254;
    }

    /// <summary>
    /// Validates URL format
    /// </summary>
    /// <param name="url">URL to validate</param>
    /// <returns>True if URL format is valid</returns>
    public static bool IsValidUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return false;

        return UrlPattern.IsMatch(url);
    }

    /// <summary>
    /// Validates alphanumeric input with spaces
    /// </summary>
    /// <param name="input">Input string to validate</param>
    /// <returns>True if input contains only alphanumeric characters and spaces</returns>
    public static bool IsAlphanumericWithSpaces(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return false;

        return AlphanumericWithSpacesPattern.IsMatch(input);
    }

    /// <summary>
    /// Validates string length
    /// </summary>
    /// <param name="input">Input string to validate</param>
    /// <param name="minLength">Minimum allowed length</param>
    /// <param name="maxLength">Maximum allowed length</param>
    /// <returns>True if string length is within bounds</returns>
    public static bool IsValidLength(string? input, int minLength, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(input))
            return false;

        return input.Length >= minLength && input.Length <= maxLength;
    }

    /// <summary>
    /// Validates password strength
    /// Password must contain at least: 8 characters, 1 uppercase, 1 lowercase, 1 digit, 1 special character
    /// </summary>
    /// <param name="password">Password to validate</param>
    /// <returns>True if password meets strength requirements</returns>
    public static bool IsStrongPassword(string? password)
    {
        if (string.IsNullOrWhiteSpace(password))
            return false;

        // Minimum 8 characters
        if (password.Length < 8)
            return false;

        // Check for at least one uppercase letter
        if (!Regex.IsMatch(password, @"[A-Z]"))
            return false;

        // Check for at least one lowercase letter
        if (!Regex.IsMatch(password, @"[a-z]"))
            return false;

        // Check for at least one digit
        if (!Regex.IsMatch(password, @"\d"))
            return false;

        // Check for at least one special character
        if (!Regex.IsMatch(password, @"[@#$?!%^&*()_+=\[\]{};:'""\\|,.<>\/?-]"))
            return false;

        return true;
    }

    /// <summary>
    /// Validates input contains only safe characters (alphanumeric and allowed special chars)
    /// Allows: a-z, A-Z, 0-9, @, #, $, ?, spaces, dots, hyphens, underscores
    /// </summary>
    /// <param name="input">Input string to validate</param>
    /// <returns>True if input contains only valid characters</returns>
    public static bool IsValidCharacters(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return false;

        // Allow alphanumeric, spaces, and common safe special characters
        return Regex.IsMatch(input, @"^[a-zA-Z0-9@#$?\s._-]+$");
    }

    /// <summary>
    /// Sanitizes input for safe storage and display
    /// Trims whitespace and removes null characters
    /// </summary>
    /// <param name="input">Input string to sanitize</param>
    /// <returns>Sanitized string</returns>
    public static string SanitizeInput(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        // Remove null characters and control characters
        var sanitized = Regex.Replace(input, @"[\x00-\x1F\x7F]", string.Empty);

        // Trim whitespace
        return sanitized.Trim();
    }

    /// <summary>
    /// Gets validation error message
    /// </summary>
    /// <param name="fieldName">Name of the field being validated</param>
    /// <returns>Formatted error message</returns>
    public static string GetValidationErrorMessage(string fieldName)
    {
        return $"{fieldName} contains invalid characters. Only letters, digits, and @#$? are allowed.";
    }
}
