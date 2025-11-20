using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Services;

/// <summary>
/// Service for audit logging
/// Implements OWASP logging and monitoring guidelines
/// Tracks security-relevant events for compliance and forensics
/// </summary>
public interface IAuditService
{
    Task LogAsync(string? userId, string actionType, string? description, string? ipAddress,
        string? userAgent, bool isSuccessful, string? errorMessage = null);
    Task<List<AuditLog>> GetUserLogsAsync(string userId, int count = 50);
    Task<List<AuditLog>> GetRecentLogsAsync(int count = 100);
}

public class AuditService : IAuditService
{
    private readonly ApplicationDbContext _context;
    private readonly ILogger<AuditService> _logger;

    public AuditService(ApplicationDbContext context, ILogger<AuditService> logger)
    {
        _context = context;
        _logger = logger;
    }

    /// <summary>
    /// Logs an audit event
    /// </summary>
    public async Task LogAsync(string? userId, string actionType, string? description,
        string? ipAddress, string? userAgent, bool isSuccessful, string? errorMessage = null)
    {
        try
        {
            var auditLog = new AuditLog
            {
                UserId = userId,
                ActionType = actionType,
                Description = description,
                IpAddress = ipAddress,
                UserAgent = userAgent,
                Timestamp = DateTime.UtcNow,
                IsSuccessful = isSuccessful,
                ErrorMessage = errorMessage
            };

            _context.AuditLogs.Add(auditLog);
            await _context.SaveChangesAsync();

            _logger.LogInformation("Audit log created: {ActionType} for user {UserId}", actionType, userId ?? "Anonymous");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating audit log");
        }
    }

    /// <summary>
    /// Gets audit logs for a specific user
    /// </summary>
    public async Task<List<AuditLog>> GetUserLogsAsync(string userId, int count = 50)
    {
        return await _context.AuditLogs
            .Where(a => a.UserId == userId)
            .OrderByDescending(a => a.Timestamp)
            .Take(count)
            .ToListAsync();
    }

    /// <summary>
    /// Gets recent audit logs
    /// </summary>
    public async Task<List<AuditLog>> GetRecentLogsAsync(int count = 100)
    {
        return await _context.AuditLogs
            .OrderByDescending(a => a.Timestamp)
            .Take(count)
            .ToListAsync();
    }
}
