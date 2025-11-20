using Microsoft.AspNetCore.Mvc;
using SafeVault.DTOs;
using SafeVault.Services;

namespace SafeVault.Controllers;

/// <summary>
/// Authentication controller
/// Handles user registration, login, and token management
/// Implements OWASP authentication best practices
/// </summary>
[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly IAuthService _authService;
    private readonly IAuditService _auditService;
    private readonly ILogger<AuthController> _logger;

    public AuthController(
        IAuthService authService,
        IAuditService auditService,
        ILogger<AuthController> logger)
    {
        _authService = authService;
        _auditService = auditService;
        _logger = logger;
    }

    /// <summary>
    /// Registers a new user
    /// POST: api/auth/register
    /// </summary>
    /// <param name="dto">Registration information</param>
    /// <returns>Authentication response with tokens</returns>
    [HttpPost("register")]
    public async Task<ActionResult<AuthResponseDto>> Register([FromBody] RegisterDto dto)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = Request.Headers["User-Agent"].ToString();

        try
        {
            var result = await _authService.RegisterAsync(dto);

            // Log the registration attempt
            await _auditService.LogAsync(
                userId: result.User?.Id,
                actionType: "UserRegistration",
                description: $"User registration for email: {dto.Email}",
                ipAddress: ipAddress,
                userAgent: userAgent,
                isSuccessful: result.Success,
                errorMessage: result.Success ? null : result.Message
            );

            if (!result.Success)
            {
                return BadRequest(result);
            }

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in Register endpoint");

            await _auditService.LogAsync(
                userId: null,
                actionType: "UserRegistration",
                description: $"Registration error for email: {dto.Email}",
                ipAddress: ipAddress,
                userAgent: userAgent,
                isSuccessful: false,
                errorMessage: ex.Message
            );

            return StatusCode(500, new AuthResponseDto
            {
                Success = false,
                Message = "An error occurred during registration."
            });
        }
    }

    /// <summary>
    /// Authenticates a user
    /// POST: api/auth/login
    /// </summary>
    /// <param name="dto">Login credentials</param>
    /// <returns>Authentication response with tokens</returns>
    [HttpPost("login")]
    public async Task<ActionResult<AuthResponseDto>> Login([FromBody] LoginDto dto)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = Request.Headers["User-Agent"].ToString();

        try
        {
            var result = await _authService.LoginAsync(dto);

            // Log the login attempt
            await _auditService.LogAsync(
                userId: result.User?.Id,
                actionType: "UserLogin",
                description: $"Login attempt for email: {dto.Email}",
                ipAddress: ipAddress,
                userAgent: userAgent,
                isSuccessful: result.Success,
                errorMessage: result.Success ? null : result.Message
            );

            if (!result.Success)
            {
                return Unauthorized(result);
            }

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in Login endpoint");

            await _auditService.LogAsync(
                userId: null,
                actionType: "UserLogin",
                description: $"Login error for email: {dto.Email}",
                ipAddress: ipAddress,
                userAgent: userAgent,
                isSuccessful: false,
                errorMessage: ex.Message
            );

            return StatusCode(500, new AuthResponseDto
            {
                Success = false,
                Message = "An error occurred during login."
            });
        }
    }

    /// <summary>
    /// Refreshes access token
    /// POST: api/auth/refresh
    /// </summary>
    /// <param name="dto">Refresh token request</param>
    /// <returns>New access and refresh tokens</returns>
    [HttpPost("refresh")]
    public async Task<ActionResult<AuthResponseDto>> RefreshToken([FromBody] RefreshTokenDto dto)
    {
        var ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = Request.Headers["User-Agent"].ToString();

        try
        {
            var result = await _authService.RefreshTokenAsync(dto);

            // Log the token refresh attempt
            await _auditService.LogAsync(
                userId: result.User?.Id,
                actionType: "TokenRefresh",
                description: "Token refresh attempt",
                ipAddress: ipAddress,
                userAgent: userAgent,
                isSuccessful: result.Success,
                errorMessage: result.Success ? null : result.Message
            );

            if (!result.Success)
            {
                return Unauthorized(result);
            }

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in RefreshToken endpoint");

            await _auditService.LogAsync(
                userId: null,
                actionType: "TokenRefresh",
                description: "Token refresh error",
                ipAddress: ipAddress,
                userAgent: userAgent,
                isSuccessful: false,
                errorMessage: ex.Message
            );

            return StatusCode(500, new AuthResponseDto
            {
                Success = false,
                Message = "An error occurred during token refresh."
            });
        }
    }
}
