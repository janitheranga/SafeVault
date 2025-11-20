using Microsoft.AspNetCore.Identity;

namespace SafeVault.Models;

/// <summary>
/// Extended Identity User with additional security and audit properties
/// Follows OWASP guidelines for user account management
/// </summary>
public class ApplicationUser : IdentityUser
{
    /// <summary>
    /// Full name of the user
    /// </summary>
    public string FullName { get; set; } = string.Empty;

    /// <summary>
    /// Date when the user account was created
    /// </summary>
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Last login timestamp for security auditing
    /// </summary>
    public DateTime? LastLoginAt { get; set; }

    /// <summary>
    /// Track failed login attempts for brute force protection
    /// </summary>
    public int FailedLoginAttempts { get; set; } = 0;

    /// <summary>
    /// Account lockout timestamp
    /// </summary>
    public DateTime? LockoutUntil { get; set; }

    /// <summary>
    /// Flag to indicate if account is active
    /// </summary>
    public bool IsActive { get; set; } = true;

    /// <summary>
    /// Navigation property for user credentials
    /// </summary>
    public virtual ICollection<Credential> Credentials { get; set; } = new List<Credential>();

    /// <summary>
    /// Navigation property for user financial records
    /// </summary>
    public virtual ICollection<FinancialRecord> FinancialRecords { get; set; } = new List<FinancialRecord>();

    /// <summary>
    /// Navigation property for refresh tokens
    /// </summary>
    public virtual ICollection<RefreshToken> RefreshTokens { get; set; } = new List<RefreshToken>();
}
