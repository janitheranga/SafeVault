using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace SafeVault.Models;

/// <summary>
/// Model for storing user credentials securely
/// Implements OWASP data protection guidelines
/// </summary>
public class Credential
{
    /// <summary>
    /// Primary key for the credential
    /// </summary>
    [Key]
    public int Id { get; set; }

    /// <summary>
    /// Foreign key to ApplicationUser
    /// </summary>
    [Required]
    public string UserId { get; set; } = string.Empty;

    /// <summary>
    /// Service name (e.g., "Gmail", "Facebook")
    /// Validated and sanitized to prevent XSS
    /// </summary>
    [Required]
    [MaxLength(100)]
    public string ServiceName { get; set; } = string.Empty;

    /// <summary>
    /// Username for the service
    /// Validated and sanitized
    /// </summary>
    [Required]
    [MaxLength(100)]
    public string Username { get; set; } = string.Empty;

    /// <summary>
    /// Encrypted password
    /// Should be encrypted at rest
    /// </summary>
    [Required]
    public string EncryptedPassword { get; set; } = string.Empty;

    /// <summary>
    /// Optional URL for the service
    /// Validated to prevent XSS and injection attacks
    /// </summary>
    [MaxLength(500)]
    public string? ServiceUrl { get; set; }

    /// <summary>
    /// Additional notes (encrypted)
    /// </summary>
    public string? Notes { get; set; }

    /// <summary>
    /// Creation timestamp for audit trail
    /// </summary>
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    /// <summary>
    /// Last modification timestamp
    /// </summary>
    public DateTime? ModifiedAt { get; set; }

    /// <summary>
    /// Navigation property to the owner user
    /// </summary>
    [ForeignKey(nameof(UserId))]
    public virtual ApplicationUser? User { get; set; }
}
