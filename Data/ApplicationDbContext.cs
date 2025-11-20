using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using SafeVault.Models;

namespace SafeVault.Data;

/// <summary>
/// Application Database Context using SQLite
/// Implements Entity Framework Core with Identity
/// Follows secure database design principles and OWASP guidelines
/// </summary>
public class ApplicationDbContext : IdentityDbContext<ApplicationUser>
{
    /// <summary>
    /// Constructor for ApplicationDbContext
    /// </summary>
    /// <param name="options">DbContext configuration options</param>
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : base(options)
    {
    }

    /// <summary>
    /// DbSet for user credentials
    /// </summary>
    public DbSet<Credential> Credentials { get; set; } = null!;

    /// <summary>
    /// DbSet for financial records
    /// </summary>
    public DbSet<FinancialRecord> FinancialRecords { get; set; } = null!;

    /// <summary>
    /// DbSet for refresh tokens
    /// </summary>
    public DbSet<RefreshToken> RefreshTokens { get; set; } = null!;

    /// <summary>
    /// DbSet for audit logs
    /// </summary>
    public DbSet<AuditLog> AuditLogs { get; set; } = null!;

    /// <summary>
    /// Configure entity relationships and constraints
    /// </summary>
    /// <param name="builder">Model builder instance</param>
    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        // Configure Credential entity
        builder.Entity<Credential>(entity =>
        {
            entity.HasOne(c => c.User)
                .WithMany(u => u.Credentials)
                .HasForeignKey(c => c.UserId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasIndex(c => c.UserId);
            entity.HasIndex(c => c.ServiceName);
        });

        // Configure FinancialRecord entity
        builder.Entity<FinancialRecord>(entity =>
        {
            entity.HasOne(f => f.User)
                .WithMany(u => u.FinancialRecords)
                .HasForeignKey(f => f.UserId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasIndex(f => f.UserId);
            entity.HasIndex(f => f.RecordType);
        });

        // Configure RefreshToken entity
        builder.Entity<RefreshToken>(entity =>
        {
            entity.HasOne(r => r.User)
                .WithMany(u => u.RefreshTokens)
                .HasForeignKey(r => r.UserId)
                .OnDelete(DeleteBehavior.Cascade);

            entity.HasIndex(r => r.Token).IsUnique();
            entity.HasIndex(r => r.UserId);
        });

        // Configure AuditLog entity
        builder.Entity<AuditLog>(entity =>
        {
            entity.HasIndex(a => a.UserId);
            entity.HasIndex(a => a.ActionType);
            entity.HasIndex(a => a.Timestamp);
        });
    }
}
