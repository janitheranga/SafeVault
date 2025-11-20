using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace SafeVault.Models;

/// <summary>
/// Model for storing financial records securely
/// Implements OWASP sensitive data protection guidelines
/// </summary>
public class FinancialRecord
{
    /// <summary>
    /// Primary key for the financial record
    /// </summary>
    [Key]
    public int Id { get; set; }

    /// <summary>
    /// Foreign key to ApplicationUser
    /// </summary>
    [Required]
    public string UserId { get; set; } = string.Empty;

    /// <summary>
    /// Type of record (e.g., "Bank Account", "Credit Card")
    /// </summary>
    [Required]
    [MaxLength(50)]
    public string RecordType { get; set; } = string.Empty;

    /// <summary>
    /// Institution name (e.g., "Chase Bank")
    /// Validated and sanitized
    /// </summary>
    [Required]
    [MaxLength(100)]
    public string InstitutionName { get; set; } = string.Empty;

    /// <summary>
    /// Encrypted account number
    /// Must be encrypted at rest
    /// </summary>
    [Required]
    public string EncryptedAccountNumber { get; set; } = string.Empty;

    /// <summary>
    /// Encrypted routing number (if applicable)
    /// </summary>
    public string? EncryptedRoutingNumber { get; set; }

    /// <summary>
    /// Account balance
    /// </summary>
    [Column(TypeName = "decimal(18,2)")]
    public decimal Balance { get; set; }

    /// <summary>
    /// Additional encrypted details
    /// </summary>
    public string? EncryptedDetails { get; set; }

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
