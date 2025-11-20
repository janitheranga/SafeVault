using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Services;

namespace SafeVault.Controllers;

/// <summary>
/// Controller for admin operations
/// Accessible only by Admin role
/// Provides audit log access for security monitoring
/// </summary>
[Authorize(Roles = "Admin")]
[ApiController]
[Route("api/[controller]")]
public class AdminController : ControllerBase
{
    private readonly IAuditService _auditService;
    private readonly ILogger<AdminController> _logger;

    public AdminController(IAuditService auditService, ILogger<AdminController> logger)
    {
        _auditService = auditService;
        _logger = logger;
    }

    /// <summary>
    /// Gets recent audit logs
    /// GET: api/admin/auditlogs
    /// </summary>
    [HttpGet("auditlogs")]
    public async Task<IActionResult> GetAuditLogs([FromQuery] int count = 100)
    {
        try
        {
            var logs = await _auditService.GetRecentLogsAsync(count);
            return Ok(logs);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving audit logs");
            return StatusCode(500, "An error occurred while retrieving audit logs.");
        }
    }

    /// <summary>
    /// Gets audit logs for a specific user
    /// GET: api/admin/auditlogs/{userId}
    /// </summary>
    [HttpGet("auditlogs/{userId}")]
    public async Task<IActionResult> GetUserAuditLogs(string userId, [FromQuery] int count = 50)
    {
        try
        {
            var logs = await _auditService.GetUserLogsAsync(userId, count);
            return Ok(logs);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving user audit logs");
            return StatusCode(500, "An error occurred while retrieving user audit logs.");
        }
    }
}
