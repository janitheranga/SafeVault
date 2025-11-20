namespace SafeVault.DTOs;

/// <summary>
/// Data Transfer Object for user registration
/// </summary>
public class RegisterDto
{
    public string Email { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
}

/// <summary>
/// Data Transfer Object for user login
/// </summary>
public class LoginDto
{
    public string Email { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
}

/// <summary>
/// Data Transfer Object for authentication response
/// </summary>
public class AuthResponseDto
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public string? AccessToken { get; set; }
    public string? RefreshToken { get; set; }
    public DateTime? ExpiresAt { get; set; }
    public UserDto? User { get; set; }
}

/// <summary>
/// Data Transfer Object for user information
/// </summary>
public class UserDto
{
    public string Id { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string FullName { get; set; } = string.Empty;
    public List<string> Roles { get; set; } = new();
}

/// <summary>
/// Data Transfer Object for token refresh
/// </summary>
public class RefreshTokenDto
{
    public string AccessToken { get; set; } = string.Empty;
    public string RefreshToken { get; set; } = string.Empty;
}

/// <summary>
/// Data Transfer Object for credential operations
/// </summary>
public class CredentialDto
{
    public int? Id { get; set; }
    public string ServiceName { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string? ServiceUrl { get; set; }
    public string? Notes { get; set; }
}

/// <summary>
/// Data Transfer Object for financial record operations
/// </summary>
public class FinancialRecordDto
{
    public int? Id { get; set; }
    public string RecordType { get; set; } = string.Empty;
    public string InstitutionName { get; set; } = string.Empty;
    public string AccountNumber { get; set; } = string.Empty;
    public string? RoutingNumber { get; set; }
    public decimal Balance { get; set; }
    public string? Details { get; set; }
}
