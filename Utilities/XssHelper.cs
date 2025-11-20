using System.Text;
using System.Text.RegularExpressions;

namespace SafeVault.Utilities;

/// <summary>
/// XSS (Cross-Site Scripting) prevention helper
/// Implements OWASP XSS prevention guidelines
/// Protects against reflected, stored, and DOM-based XSS attacks
/// </summary>
public static class XssHelper
{
    // Patterns for detecting XSS attempts
    private static readonly Regex ScriptPattern = new Regex(
        @"<script[^>]*>.*?</script>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.Singleline
    );

    private static readonly Regex HtmlTagPattern = new Regex(
        @"<[^>]+>",
        RegexOptions.Compiled
    );

    private static readonly Regex JavascriptPattern = new Regex(
        @"javascript:|on\w+\s*=",
        RegexOptions.IgnoreCase | RegexOptions.Compiled
    );

    private static readonly Regex SqlInjectionPattern = new Regex(
        @"(\bUNION\b|\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\bDROP\b|\bCREATE\b|\bALTER\b|\bEXEC\b|\bEXECUTE\b|\b--\b|\b;\b.*\bDROP\b)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled
    );

    /// <summary>
    /// Detects potential XSS attack patterns in input
    /// </summary>
    /// <param name="input">Input string to check</param>
    /// <returns>True if XSS pattern is detected</returns>
    public static bool ContainsXssPattern(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return false;

        // Check for script tags
        if (ScriptPattern.IsMatch(input))
            return true;

        // Check for javascript: protocol or event handlers
        if (JavascriptPattern.IsMatch(input))
            return true;

        return false;
    }

    /// <summary>
    /// Detects potential SQL injection patterns in input
    /// </summary>
    /// <param name="input">Input string to check</param>
    /// <returns>True if SQL injection pattern is detected</returns>
    public static bool ContainsSqlInjectionPattern(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return false;

        return SqlInjectionPattern.IsMatch(input);
    }

    /// <summary>
    /// HTML encodes string to prevent XSS
    /// Converts special characters to HTML entities
    /// </summary>
    /// <param name="input">Input string to encode</param>
    /// <returns>HTML encoded string</returns>
    public static string HtmlEncode(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        var output = new StringBuilder(input.Length);

        foreach (char c in input)
        {
            switch (c)
            {
                case '<':
                    output.Append("&lt;");
                    break;
                case '>':
                    output.Append("&gt;");
                    break;
                case '"':
                    output.Append("&quot;");
                    break;
                case '\'':
                    output.Append("&#x27;");
                    break;
                case '&':
                    output.Append("&amp;");
                    break;
                case '/':
                    output.Append("&#x2F;");
                    break;
                default:
                    output.Append(c);
                    break;
            }
        }

        return output.ToString();
    }

    /// <summary>
    /// Removes all HTML tags from input
    /// </summary>
    /// <param name="input">Input string with potential HTML</param>
    /// <returns>String with HTML tags removed</returns>
    public static string StripHtmlTags(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        // Remove script tags and their content first
        var cleaned = ScriptPattern.Replace(input, string.Empty);

        // Remove all other HTML tags
        cleaned = HtmlTagPattern.Replace(cleaned, string.Empty);

        return cleaned;
    }

    /// <summary>
    /// Sanitizes input by removing XSS patterns and encoding special characters
    /// This is the primary method to use for user input sanitization
    /// </summary>
    /// <param name="input">Input string to sanitize</param>
    /// <returns>Sanitized string safe for storage and display</returns>
    public static string SanitizeInput(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        // First strip HTML tags
        var sanitized = StripHtmlTags(input);

        // Then HTML encode the result
        sanitized = HtmlEncode(sanitized);

        // Trim whitespace
        return sanitized.Trim();
    }

    /// <summary>
    /// Validates that input is safe from XSS and SQL injection attacks
    /// </summary>
    /// <param name="input">Input string to validate</param>
    /// <param name="errorMessage">Error message if validation fails</param>
    /// <returns>True if input is safe</returns>
    public static bool IsInputSafe(string? input, out string errorMessage)
    {
        errorMessage = string.Empty;

        if (string.IsNullOrWhiteSpace(input))
            return true;

        if (ContainsXssPattern(input))
        {
            errorMessage = "Input contains potentially malicious content (XSS detected).";
            return false;
        }

        if (ContainsSqlInjectionPattern(input))
        {
            errorMessage = "Input contains potentially malicious content (SQL injection detected).";
            return false;
        }

        return true;
    }

    /// <summary>
    /// JavaScript encodes string for safe use in JavaScript context
    /// </summary>
    /// <param name="input">Input string to encode</param>
    /// <returns>JavaScript encoded string</returns>
    public static string JavaScriptEncode(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        var output = new StringBuilder(input.Length);

        foreach (char c in input)
        {
            if (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9')
            {
                output.Append(c);
            }
            else
            {
                output.Append($"\\u{((int)c):X4}");
            }
        }

        return output.ToString();
    }
}
