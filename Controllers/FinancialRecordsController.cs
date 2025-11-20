using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.DTOs;
using SafeVault.Models;
using SafeVault.Services;
using SafeVault.Utilities;
using System.Security.Claims;

namespace SafeVault.Controllers;

/// <summary>
/// Controller for managing financial records
/// Implements OWASP secure data handling with parameterized queries
/// Protects sensitive financial data with encryption
/// </summary>
[Authorize]
[ApiController]
[Route("api/[controller]")]
public class FinancialRecordsController : ControllerBase
{
    private readonly ApplicationDbContext _context;
    private readonly EncryptionHelper _encryption;
    private readonly IAuditService _auditService;
    private readonly ILogger<FinancialRecordsController> _logger;

    public FinancialRecordsController(
        ApplicationDbContext context,
        IConfiguration configuration,
        IAuditService auditService,
        ILogger<FinancialRecordsController> logger)
    {
        _context = context;
        _auditService = auditService;
        _logger = logger;

        var encryptionKey = configuration["Encryption:Key"] ?? "DefaultKey32CharactersLong!!!!";
        var encryptionIV = configuration["Encryption:IV"] ?? "DefaultIV16Chars";
        _encryption = new EncryptionHelper(encryptionKey, encryptionIV);
    }

    /// <summary>
    /// Gets all financial records for the authenticated user
    /// GET: api/financialrecords
    /// Uses parameterized query to prevent SQL injection
    /// </summary>
    [HttpGet]
    [Authorize(Roles = "Admin,User")]
    public async Task<ActionResult<List<FinancialRecordDto>>> GetRecords()
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            var records = await _context.FinancialRecords
                .Where(f => f.UserId == userId)
                .OrderByDescending(f => f.CreatedAt)
                .ToListAsync();

            var result = records.Select(f => new FinancialRecordDto
            {
                Id = f.Id,
                RecordType = f.RecordType,
                InstitutionName = f.InstitutionName,
                AccountNumber = _encryption.Decrypt(f.EncryptedAccountNumber),
                RoutingNumber = f.EncryptedRoutingNumber != null ? _encryption.Decrypt(f.EncryptedRoutingNumber) : null,
                Balance = f.Balance,
                Details = f.EncryptedDetails != null ? _encryption.Decrypt(f.EncryptedDetails) : null
            }).ToList();

            await _auditService.LogAsync(
                userId: userId,
                actionType: "ViewFinancialRecords",
                description: "Retrieved financial records list",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving financial records for user {UserId}", userId);
            return StatusCode(500, "An error occurred while retrieving financial records.");
        }
    }

    /// <summary>
    /// Gets a specific financial record by ID
    /// GET: api/financialrecords/{id}
    /// </summary>
    [HttpGet("{id}")]
    [Authorize(Roles = "Admin,User")]
    public async Task<ActionResult<FinancialRecordDto>> GetRecord(int id)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            var record = await _context.FinancialRecords
                .FirstOrDefaultAsync(f => f.Id == id && f.UserId == userId);

            if (record == null)
            {
                return NotFound();
            }

            var result = new FinancialRecordDto
            {
                Id = record.Id,
                RecordType = record.RecordType,
                InstitutionName = record.InstitutionName,
                AccountNumber = _encryption.Decrypt(record.EncryptedAccountNumber),
                RoutingNumber = record.EncryptedRoutingNumber != null ? _encryption.Decrypt(record.EncryptedRoutingNumber) : null,
                Balance = record.Balance,
                Details = record.EncryptedDetails != null ? _encryption.Decrypt(record.EncryptedDetails) : null
            };

            await _auditService.LogAsync(
                userId: userId,
                actionType: "ViewFinancialRecord",
                description: $"Viewed financial record: {record.InstitutionName}",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving financial record {Id} for user {UserId}", id, userId);
            return StatusCode(500, "An error occurred while retrieving the financial record.");
        }
    }

    /// <summary>
    /// Creates a new financial record
    /// POST: api/financialrecords
    /// </summary>
    [HttpPost]
    [Authorize(Roles = "Admin,User")]
    public async Task<ActionResult<FinancialRecordDto>> CreateRecord([FromBody] FinancialRecordDto dto)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            // Validate inputs first (before sanitization)
            if (!ValidationHelper.IsValidLength(dto.RecordType, 1, 50) ||
                !ValidationHelper.IsValidLength(dto.InstitutionName, 1, 100))
            {
                return BadRequest("Invalid input length.");
            }

            if (string.IsNullOrWhiteSpace(dto.AccountNumber))
            {
                return BadRequest("Account number is required.");
            }

            // Check for XSS and SQL injection on original input
            if (!XssHelper.IsInputSafe(dto.RecordType, out var error1))
            {
                return BadRequest($"Input validation failed: {error1}");
            }

            if (!XssHelper.IsInputSafe(dto.InstitutionName, out var error2))
            {
                return BadRequest($"Input validation failed: {error2}");
            }

            if (!string.IsNullOrEmpty(dto.Details) && !XssHelper.IsInputSafe(dto.Details, out var error3))
            {
                return BadRequest($"Input validation failed: {error3}");
            }

            // Input sanitization for display fields
            var sanitizedRecordType = XssHelper.SanitizeInput(dto.RecordType);
            var sanitizedInstitution = XssHelper.SanitizeInput(dto.InstitutionName);
            var sanitizedDetails = string.IsNullOrEmpty(dto.Details) ? null : XssHelper.SanitizeInput(dto.Details);

            var record = new FinancialRecord
            {
                UserId = userId,
                RecordType = sanitizedRecordType,
                InstitutionName = sanitizedInstitution,
                EncryptedAccountNumber = _encryption.Encrypt(dto.AccountNumber),
                EncryptedRoutingNumber = string.IsNullOrEmpty(dto.RoutingNumber) ? null : _encryption.Encrypt(dto.RoutingNumber),
                Balance = dto.Balance,
                EncryptedDetails = string.IsNullOrEmpty(sanitizedDetails) ? null : _encryption.Encrypt(sanitizedDetails),
                CreatedAt = DateTime.UtcNow
            };

            _context.FinancialRecords.Add(record);
            await _context.SaveChangesAsync();

            await _auditService.LogAsync(
                userId: userId,
                actionType: "CreateFinancialRecord",
                description: $"Created financial record for: {sanitizedInstitution}",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            dto.Id = record.Id;
            return CreatedAtAction(nameof(GetRecord), new { id = record.Id }, dto);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating financial record for user {UserId}", userId);
            return StatusCode(500, "An error occurred while creating the financial record.");
        }
    }

    /// <summary>
    /// Updates an existing financial record
    /// PUT: api/financialrecords/{id}
    /// </summary>
    [HttpPut("{id}")]
    [Authorize(Roles = "Admin,User")]
    public async Task<IActionResult> UpdateRecord(int id, [FromBody] FinancialRecordDto dto)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            var record = await _context.FinancialRecords
                .FirstOrDefaultAsync(f => f.Id == id && f.UserId == userId);

            if (record == null)
            {
                return NotFound();
            }

            // Validate inputs first (before sanitization)
            if (!ValidationHelper.IsValidLength(dto.RecordType, 1, 50) ||
                !ValidationHelper.IsValidLength(dto.InstitutionName, 1, 100))
            {
                return BadRequest("Invalid input length.");
            }

            // Check for XSS and SQL injection on original input
            if (!XssHelper.IsInputSafe(dto.RecordType, out var error1))
            {
                return BadRequest($"Input validation failed: {error1}");
            }

            if (!XssHelper.IsInputSafe(dto.InstitutionName, out var error2))
            {
                return BadRequest($"Input validation failed: {error2}");
            }

            if (!string.IsNullOrEmpty(dto.Details) && !XssHelper.IsInputSafe(dto.Details, out var error3))
            {
                return BadRequest($"Input validation failed: {error3}");
            }

            // Input sanitization for display fields
            var sanitizedRecordType = XssHelper.SanitizeInput(dto.RecordType);
            var sanitizedInstitution = XssHelper.SanitizeInput(dto.InstitutionName);
            var sanitizedDetails = string.IsNullOrEmpty(dto.Details) ? null : XssHelper.SanitizeInput(dto.Details);

            record.RecordType = sanitizedRecordType;
            record.InstitutionName = sanitizedInstitution;
            record.Balance = dto.Balance;
            record.EncryptedDetails = string.IsNullOrEmpty(sanitizedDetails) ? null : _encryption.Encrypt(sanitizedDetails);
            record.ModifiedAt = DateTime.UtcNow;

            if (!string.IsNullOrWhiteSpace(dto.AccountNumber))
            {
                record.EncryptedAccountNumber = _encryption.Encrypt(dto.AccountNumber);
            }

            if (!string.IsNullOrEmpty(dto.RoutingNumber))
            {
                record.EncryptedRoutingNumber = _encryption.Encrypt(dto.RoutingNumber);
            }

            await _context.SaveChangesAsync();

            await _auditService.LogAsync(
                userId: userId,
                actionType: "UpdateFinancialRecord",
                description: $"Updated financial record for: {sanitizedInstitution}",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            return NoContent();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error updating financial record {Id} for user {UserId}", id, userId);
            return StatusCode(500, "An error occurred while updating the financial record.");
        }
    }

    /// <summary>
    /// Deletes a financial record
    /// DELETE: api/financialrecords/{id}
    /// </summary>
    [HttpDelete("{id}")]
    [Authorize(Roles = "Admin,User")]
    public async Task<IActionResult> DeleteRecord(int id)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            var record = await _context.FinancialRecords
                .FirstOrDefaultAsync(f => f.Id == id && f.UserId == userId);

            if (record == null)
            {
                return NotFound();
            }

            var institutionName = record.InstitutionName;

            _context.FinancialRecords.Remove(record);
            await _context.SaveChangesAsync();

            await _auditService.LogAsync(
                userId: userId,
                actionType: "DeleteFinancialRecord",
                description: $"Deleted financial record for: {institutionName}",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            return NoContent();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error deleting financial record {Id} for user {UserId}", id, userId);
            return StatusCode(500, "An error occurred while deleting the financial record.");
        }
    }
}
