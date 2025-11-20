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
/// Controller for managing user credentials
/// Implements OWASP secure data handling with parameterized queries
/// Protects against SQL injection and XSS attacks
/// </summary>
[Authorize]
[ApiController]
[Route("api/[controller]")]
public class CredentialsController : ControllerBase
{
    private readonly ApplicationDbContext _context;
    private readonly EncryptionHelper _encryption;
    private readonly IAuditService _auditService;
    private readonly ILogger<CredentialsController> _logger;

    public CredentialsController(
        ApplicationDbContext context,
        IConfiguration configuration,
        IAuditService auditService,
        ILogger<CredentialsController> logger)
    {
        _context = context;
        _auditService = auditService;
        _logger = logger;

        // Initialize encryption helper
        var encryptionKey = configuration["Encryption:Key"] ?? "DefaultKey32CharactersLong!!!!";
        var encryptionIV = configuration["Encryption:IV"] ?? "DefaultIV16Chars";
        _encryption = new EncryptionHelper(encryptionKey, encryptionIV);
    }

    /// <summary>
    /// Gets all credentials for the authenticated user
    /// GET: api/credentials
    /// Uses parameterized query to prevent SQL injection
    /// </summary>
    [HttpGet]
    public async Task<ActionResult<List<CredentialDto>>> GetCredentials()
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            // Parameterized query prevents SQL injection
            var credentials = await _context.Credentials
                .Where(c => c.UserId == userId)
                .OrderByDescending(c => c.CreatedAt)
                .ToListAsync();

            var result = credentials.Select(c => new CredentialDto
            {
                Id = c.Id,
                ServiceName = c.ServiceName,
                Username = c.Username,
                Password = _encryption.Decrypt(c.EncryptedPassword), // Decrypt for display
                ServiceUrl = c.ServiceUrl,
                Notes = c.Notes != null ? _encryption.Decrypt(c.Notes) : null
            }).ToList();

            await _auditService.LogAsync(
                userId: userId,
                actionType: "ViewCredentials",
                description: "Retrieved credentials list",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving credentials for user {UserId}", userId);
            return StatusCode(500, "An error occurred while retrieving credentials.");
        }
    }

    /// <summary>
    /// Gets a specific credential by ID
    /// GET: api/credentials/{id}
    /// Uses parameterized query and validates ownership
    /// </summary>
    [HttpGet("{id}")]
    public async Task<ActionResult<CredentialDto>> GetCredential(int id)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            // Parameterized query with user ownership validation
            var credential = await _context.Credentials
                .FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId);

            if (credential == null)
            {
                return NotFound();
            }

            var result = new CredentialDto
            {
                Id = credential.Id,
                ServiceName = credential.ServiceName,
                Username = credential.Username,
                Password = _encryption.Decrypt(credential.EncryptedPassword),
                ServiceUrl = credential.ServiceUrl,
                Notes = credential.Notes != null ? _encryption.Decrypt(credential.Notes) : null
            };

            await _auditService.LogAsync(
                userId: userId,
                actionType: "ViewCredential",
                description: $"Viewed credential for service: {credential.ServiceName}",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving credential {Id} for user {UserId}", id, userId);
            return StatusCode(500, "An error occurred while retrieving the credential.");
        }
    }

    /// <summary>
    /// Creates a new credential
    /// POST: api/credentials
    /// Validates and sanitizes input, encrypts sensitive data
    /// </summary>
    [HttpPost]
    public async Task<ActionResult<CredentialDto>> CreateCredential([FromBody] CredentialDto dto)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            // Validate inputs first (before sanitization)
            if (!ValidationHelper.IsValidLength(dto.ServiceName, 1, 100))
            {
                return BadRequest("Service name must be between 1 and 100 characters.");
            }

            if (!ValidationHelper.IsValidLength(dto.Username, 1, 100))
            {
                return BadRequest("Username must be between 1 and 100 characters.");
            }

            if (string.IsNullOrWhiteSpace(dto.Password))
            {
                return BadRequest("Password is required.");
            }

            // Validate URL if provided (before sanitization)
            if (!string.IsNullOrEmpty(dto.ServiceUrl) && !ValidationHelper.IsValidUrl(dto.ServiceUrl))
            {
                return BadRequest("Invalid service URL format.");
            }

            // Check for XSS and SQL injection on original input
            if (!XssHelper.IsInputSafe(dto.ServiceName, out var error1))
            {
                return BadRequest($"Input validation failed: {error1}");
            }

            if (!XssHelper.IsInputSafe(dto.Username, out var error2))
            {
                return BadRequest($"Input validation failed: {error2}");
            }

            if (!string.IsNullOrEmpty(dto.ServiceUrl) && !XssHelper.IsInputSafe(dto.ServiceUrl, out var error3))
            {
                return BadRequest($"Input validation failed: {error3}");
            }

            if (!string.IsNullOrEmpty(dto.Notes) && !XssHelper.IsInputSafe(dto.Notes, out var error4))
            {
                return BadRequest($"Input validation failed: {error4}");
            }

            // Input sanitization for display fields only (not password - it will be encrypted)
            var sanitizedServiceName = XssHelper.SanitizeInput(dto.ServiceName);
            var sanitizedUsername = XssHelper.SanitizeInput(dto.Username);
            var sanitizedServiceUrl = string.IsNullOrEmpty(dto.ServiceUrl) ? null : XssHelper.SanitizeInput(dto.ServiceUrl);
            var sanitizedNotes = string.IsNullOrEmpty(dto.Notes) ? null : XssHelper.SanitizeInput(dto.Notes);

            // Create credential with encrypted sensitive data
            var credential = new Credential
            {
                UserId = userId,
                ServiceName = sanitizedServiceName,
                Username = sanitizedUsername,
                EncryptedPassword = _encryption.Encrypt(dto.Password),
                ServiceUrl = sanitizedServiceUrl,
                Notes = string.IsNullOrEmpty(sanitizedNotes) ? null : _encryption.Encrypt(sanitizedNotes),
                CreatedAt = DateTime.UtcNow
            };

            // Use parameterized insert via Entity Framework
            _context.Credentials.Add(credential);
            await _context.SaveChangesAsync();

            await _auditService.LogAsync(
                userId: userId,
                actionType: "CreateCredential",
                description: $"Created credential for service: {sanitizedServiceName}",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            dto.Id = credential.Id;
            return CreatedAtAction(nameof(GetCredential), new { id = credential.Id }, dto);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error creating credential for user {UserId}", userId);
            return StatusCode(500, "An error occurred while creating the credential.");
        }
    }

    /// <summary>
    /// Updates an existing credential
    /// PUT: api/credentials/{id}
    /// Validates ownership and sanitizes input
    /// </summary>
    [HttpPut("{id}")]
    public async Task<IActionResult> UpdateCredential(int id, [FromBody] CredentialDto dto)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            // Parameterized query to find credential
            var credential = await _context.Credentials
                .FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId);

            if (credential == null)
            {
                return NotFound();
            }

            // Validate inputs first (before sanitization)
            if (!ValidationHelper.IsValidLength(dto.ServiceName, 1, 100) ||
                !ValidationHelper.IsValidLength(dto.Username, 1, 100))
            {
                return BadRequest("Invalid input length.");
            }

            // Check for XSS and SQL injection on original input
            if (!XssHelper.IsInputSafe(dto.ServiceName, out var error1))
            {
                return BadRequest($"Input validation failed: {error1}");
            }

            if (!XssHelper.IsInputSafe(dto.Username, out var error2))
            {
                return BadRequest($"Input validation failed: {error2}");
            }

            if (!string.IsNullOrEmpty(dto.ServiceUrl) && !XssHelper.IsInputSafe(dto.ServiceUrl, out var error3))
            {
                return BadRequest($"Input validation failed: {error3}");
            }

            if (!string.IsNullOrEmpty(dto.Notes) && !XssHelper.IsInputSafe(dto.Notes, out var error4))
            {
                return BadRequest($"Input validation failed: {error4}");
            }

            // Input sanitization for display fields
            var sanitizedServiceName = XssHelper.SanitizeInput(dto.ServiceName);
            var sanitizedUsername = XssHelper.SanitizeInput(dto.Username);
            var sanitizedServiceUrl = string.IsNullOrEmpty(dto.ServiceUrl) ? null : XssHelper.SanitizeInput(dto.ServiceUrl);
            var sanitizedNotes = string.IsNullOrEmpty(dto.Notes) ? null : XssHelper.SanitizeInput(dto.Notes);

            // Update with parameterized values
            credential.ServiceName = sanitizedServiceName;
            credential.Username = sanitizedUsername;
            credential.ServiceUrl = sanitizedServiceUrl;
            credential.Notes = string.IsNullOrEmpty(sanitizedNotes) ? null : _encryption.Encrypt(sanitizedNotes);
            credential.ModifiedAt = DateTime.UtcNow;

            if (!string.IsNullOrWhiteSpace(dto.Password))
            {
                credential.EncryptedPassword = _encryption.Encrypt(dto.Password);
            }

            await _context.SaveChangesAsync();

            await _auditService.LogAsync(
                userId: userId,
                actionType: "UpdateCredential",
                description: $"Updated credential for service: {sanitizedServiceName}",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            return NoContent();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error updating credential {Id} for user {UserId}", id, userId);
            return StatusCode(500, "An error occurred while updating the credential.");
        }
    }

    /// <summary>
    /// Deletes a credential
    /// DELETE: api/credentials/{id}
    /// Validates ownership before deletion
    /// </summary>
    [HttpDelete("{id}")]
    public async Task<IActionResult> DeleteCredential(int id)
    {
        var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrEmpty(userId))
        {
            return Unauthorized();
        }

        try
        {
            // Parameterized query to find credential
            var credential = await _context.Credentials
                .FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId);

            if (credential == null)
            {
                return NotFound();
            }

            var serviceName = credential.ServiceName;

            _context.Credentials.Remove(credential);
            await _context.SaveChangesAsync();

            await _auditService.LogAsync(
                userId: userId,
                actionType: "DeleteCredential",
                description: $"Deleted credential for service: {serviceName}",
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                userAgent: Request.Headers["User-Agent"].ToString(),
                isSuccessful: true
            );

            return NoContent();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error deleting credential {Id} for user {UserId}", id, userId);
            return StatusCode(500, "An error occurred while deleting the credential.");
        }
    }
}
