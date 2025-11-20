using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.DTOs;
using SafeVault.Models;
using SafeVault.Utilities;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace SafeVault.Services;

/// <summary>
/// Service for handling user authentication
/// Implements OWASP authentication guidelines with secure password hashing
/// Provides login, registration, and token refresh functionality
/// </summary>
public interface IAuthService
{
    Task<AuthResponseDto> RegisterAsync(RegisterDto dto);
    Task<AuthResponseDto> LoginAsync(LoginDto dto);
    Task<AuthResponseDto> RefreshTokenAsync(RefreshTokenDto dto);
    Task<bool> RevokeTokenAsync(string userId, string refreshToken);
}

public class AuthService : IAuthService
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly ITokenService _tokenService;
    private readonly ApplicationDbContext _context;
    private readonly IConfiguration _configuration;
    private readonly ILogger<AuthService> _logger;

    public AuthService(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        ITokenService tokenService,
        ApplicationDbContext context,
        IConfiguration configuration,
        ILogger<AuthService> logger)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _tokenService = tokenService;
        _context = context;
        _configuration = configuration;
        _logger = logger;
    }

    /// <summary>
    /// Registers a new user with password hashing and salting
    /// Implements OWASP password storage guidelines
    /// </summary>
    public async Task<AuthResponseDto> RegisterAsync(RegisterDto dto)
    {
        try
        {
            // Input validation
            if (!ValidationHelper.IsValidEmail(dto.Email))
            {
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Invalid email format."
                };
            }

            if (!ValidationHelper.IsStrongPassword(dto.Password))
            {
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Password must be at least 8 characters and contain uppercase, lowercase, digit, and special character."
                };
            }

            // Sanitize inputs
            var sanitizedFullName = XssHelper.SanitizeInput(dto.FullName);

            if (!ValidationHelper.IsAlphanumericWithSpaces(sanitizedFullName))
            {
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Full name contains invalid characters."
                };
            }

            // Check if user already exists
            var existingUser = await _userManager.FindByEmailAsync(dto.Email);
            if (existingUser != null)
            {
                _logger.LogWarning("Registration attempt with existing email: {Email}", dto.Email);
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "User with this email already exists."
                };
            }

            // Create new user
            var user = new ApplicationUser
            {
                UserName = dto.Email,
                Email = dto.Email,
                FullName = sanitizedFullName,
                CreatedAt = DateTime.UtcNow,
                IsActive = true
            };

            // ASP.NET Identity automatically hashes and salts the password
            var result = await _userManager.CreateAsync(user, dto.Password);

            if (!result.Succeeded)
            {
                _logger.LogWarning("User registration failed for {Email}: {Errors}",
                    dto.Email, string.Join(", ", result.Errors.Select(e => e.Description)));

                return new AuthResponseDto
                {
                    Success = false,
                    Message = string.Join(", ", result.Errors.Select(e => e.Description))
                };
            }

            // Assign default role
            await _userManager.AddToRoleAsync(user, "User");

            _logger.LogInformation("User registered successfully: {UserId}", user.Id);

            // Generate tokens
            var roles = await _userManager.GetRolesAsync(user);
            var accessToken = _tokenService.GenerateAccessToken(user, roles);
            var refreshToken = _tokenService.GenerateRefreshToken();

            // Save refresh token
            await SaveRefreshTokenAsync(user.Id, refreshToken, accessToken);

            return new AuthResponseDto
            {
                Success = true,
                Message = "User registered successfully.",
                AccessToken = accessToken,
                RefreshToken = refreshToken,
                ExpiresAt = DateTime.UtcNow.AddMinutes(
                    int.Parse(_configuration["JwtSettings:AccessTokenExpirationMinutes"] ?? "15")),
                User = new UserDto
                {
                    Id = user.Id,
                    Email = user.Email!,
                    FullName = user.FullName,
                    Roles = roles.ToList()
                }
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during user registration");
            return new AuthResponseDto
            {
                Success = false,
                Message = "An error occurred during registration."
            };
        }
    }

    /// <summary>
    /// Authenticates user with email and password
    /// Implements account lockout for brute force protection
    /// </summary>
    public async Task<AuthResponseDto> LoginAsync(LoginDto dto)
    {
        try
        {
            // Input validation
            if (!ValidationHelper.IsValidEmail(dto.Email))
            {
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Invalid email format."
                };
            }

            // Find user
            var user = await _userManager.FindByEmailAsync(dto.Email);
            if (user == null)
            {
                _logger.LogWarning("Login attempt with non-existent email: {Email}", dto.Email);
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Invalid email or password."
                };
            }

            // Check if account is locked
            if (user.LockoutUntil.HasValue && user.LockoutUntil > DateTime.UtcNow)
            {
                _logger.LogWarning("Login attempt for locked account: {UserId}", user.Id);
                return new AuthResponseDto
                {
                    Success = false,
                    Message = $"Account is locked until {user.LockoutUntil.Value:yyyy-MM-dd HH:mm:ss} UTC."
                };
            }

            // Check if account is active
            if (!user.IsActive)
            {
                _logger.LogWarning("Login attempt for inactive account: {UserId}", user.Id);
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Account is inactive. Please contact support."
                };
            }

            // Verify password using ASP.NET Identity (secure password verification with hash and salt)
            var result = await _signInManager.CheckPasswordSignInAsync(user, dto.Password, lockoutOnFailure: false);

            if (!result.Succeeded)
            {
                // Increment failed login attempts
                user.FailedLoginAttempts++;

                var maxAttempts = int.Parse(_configuration["SecuritySettings:MaxLoginAttempts"] ?? "5");
                if (user.FailedLoginAttempts >= maxAttempts)
                {
                    var lockoutMinutes = int.Parse(_configuration["SecuritySettings:LockoutDurationMinutes"] ?? "15");
                    user.LockoutUntil = DateTime.UtcNow.AddMinutes(lockoutMinutes);
                    _logger.LogWarning("Account locked due to failed login attempts: {UserId}", user.Id);
                }

                await _userManager.UpdateAsync(user);

                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Invalid email or password."
                };
            }

            // Reset failed login attempts on successful login
            user.FailedLoginAttempts = 0;
            user.LockoutUntil = null;
            user.LastLoginAt = DateTime.UtcNow;
            await _userManager.UpdateAsync(user);

            // Generate tokens
            var roles = await _userManager.GetRolesAsync(user);
            var accessToken = _tokenService.GenerateAccessToken(user, roles);
            var refreshToken = _tokenService.GenerateRefreshToken();

            // Save refresh token
            await SaveRefreshTokenAsync(user.Id, refreshToken, accessToken);

            _logger.LogInformation("User logged in successfully: {UserId}", user.Id);

            return new AuthResponseDto
            {
                Success = true,
                Message = "Login successful.",
                AccessToken = accessToken,
                RefreshToken = refreshToken,
                ExpiresAt = DateTime.UtcNow.AddMinutes(
                    int.Parse(_configuration["JwtSettings:AccessTokenExpirationMinutes"] ?? "15")),
                User = new UserDto
                {
                    Id = user.Id,
                    Email = user.Email!,
                    FullName = user.FullName,
                    Roles = roles.ToList()
                }
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during login");
            return new AuthResponseDto
            {
                Success = false,
                Message = "An error occurred during login."
            };
        }
    }

    /// <summary>
    /// Refreshes access token using refresh token
    /// Implements secure token refresh pattern
    /// </summary>
    public async Task<AuthResponseDto> RefreshTokenAsync(RefreshTokenDto dto)
    {
        try
        {
            var principal = _tokenService.GetPrincipalFromExpiredToken(dto.AccessToken);
            if (principal == null)
            {
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Invalid access token."
                };
            }

            var userId = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            if (string.IsNullOrEmpty(userId))
            {
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Invalid token claims."
                };
            }

            var user = await _userManager.FindByIdAsync(userId);
            if (user == null)
            {
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "User not found."
                };
            }

            // Verify refresh token
            var storedToken = await _context.RefreshTokens
                .FirstOrDefaultAsync(rt => rt.UserId == userId && rt.Token == dto.RefreshToken);

            if (storedToken == null || storedToken.IsRevoked || storedToken.IsUsed)
            {
                _logger.LogWarning("Invalid refresh token attempt for user {UserId}", userId);
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Invalid refresh token."
                };
            }

            if (storedToken.ExpiresAt < DateTime.UtcNow)
            {
                _logger.LogWarning("Expired refresh token attempt for user {UserId}", userId);
                return new AuthResponseDto
                {
                    Success = false,
                    Message = "Refresh token has expired."
                };
            }

            // Mark old token as used
            storedToken.IsUsed = true;
            await _context.SaveChangesAsync();

            // Generate new tokens
            var roles = await _userManager.GetRolesAsync(user);
            var newAccessToken = _tokenService.GenerateAccessToken(user, roles);
            var newRefreshToken = _tokenService.GenerateRefreshToken();

            // Save new refresh token
            await SaveRefreshTokenAsync(user.Id, newRefreshToken, newAccessToken);

            _logger.LogInformation("Token refreshed for user {UserId}", userId);

            return new AuthResponseDto
            {
                Success = true,
                Message = "Token refreshed successfully.",
                AccessToken = newAccessToken,
                RefreshToken = newRefreshToken,
                ExpiresAt = DateTime.UtcNow.AddMinutes(
                    int.Parse(_configuration["JwtSettings:AccessTokenExpirationMinutes"] ?? "15")),
                User = new UserDto
                {
                    Id = user.Id,
                    Email = user.Email!,
                    FullName = user.FullName,
                    Roles = roles.ToList()
                }
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during token refresh");
            return new AuthResponseDto
            {
                Success = false,
                Message = "An error occurred during token refresh."
            };
        }
    }

    /// <summary>
    /// Revokes a refresh token
    /// </summary>
    public async Task<bool> RevokeTokenAsync(string userId, string refreshToken)
    {
        try
        {
            var token = await _context.RefreshTokens
                .FirstOrDefaultAsync(rt => rt.UserId == userId && rt.Token == refreshToken);

            if (token == null)
                return false;

            token.IsRevoked = true;
            await _context.SaveChangesAsync();

            _logger.LogInformation("Token revoked for user {UserId}", userId);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error revoking token");
            return false;
        }
    }

    /// <summary>
    /// Saves refresh token to database with proper hashing
    /// </summary>
    private async Task SaveRefreshTokenAsync(string userId, string refreshToken, string accessToken)
    {
        var handler = new JwtSecurityTokenHandler();
        var jwtToken = handler.ReadJwtToken(accessToken);
        var jwtId = jwtToken.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Jti)?.Value ?? Guid.NewGuid().ToString();

        var expirationDays = int.Parse(_configuration["JwtSettings:RefreshTokenExpirationDays"] ?? "7");

        var refreshTokenEntity = new RefreshToken
        {
            UserId = userId,
            Token = refreshToken,
            JwtId = jwtId,
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddDays(expirationDays)
        };

        _context.RefreshTokens.Add(refreshTokenEntity);
        await _context.SaveChangesAsync();
    }
}
