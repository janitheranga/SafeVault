# SafeVault Security Implementation Guide

## OWASP Top 10 Implementation Details

### A01:2021 - Broken Access Control

#### Implementation

1. **Role-Based Access Control (RBAC)**

   ```csharp
   // Three roles defined: Admin, User, Guest
   [Authorize(Roles = "Admin,User")]
   public async Task<ActionResult> GetRecords()

   // Authorization policies
   options.AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));
   ```

2. **User Ownership Validation**

   ```csharp
   // Always verify user owns the resource
   var credential = await _context.Credentials
       .FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId);
   ```

3. **Authorization Attributes**
   - Controllers decorated with `[Authorize]`
   - Role-specific endpoints use `[Authorize(Roles = "...")]`
   - Anonymous access only for registration and login

#### Testing

```csharp
// Test unauthorized access
[Fact]
public void UnauthorizedUser_CannotAccessProtectedResource()
```

---

### A02:2021 - Cryptographic Failures

#### Implementation

1. **Data Encryption at Rest**

   ```csharp
   // AES-256 encryption for sensitive fields
   EncryptedPassword = _encryption.Encrypt(dto.Password);
   EncryptedAccountNumber = _encryption.Encrypt(dto.AccountNumber);
   ```

2. **Password Hashing**

   ```csharp
   // ASP.NET Identity handles hashing and salting
   await _userManager.CreateAsync(user, dto.Password);
   ```

3. **JWT Token Security**

   ```csharp
   // Short-lived access tokens
   AccessTokenExpirationMinutes: 15

   // Secure refresh token mechanism
   RefreshTokenExpirationDays: 7
   ```

4. **HTTPS Enforcement**
   ```csharp
   app.UseHttpsRedirection();
   options.RequireHttpsMetadata = true;
   ```

#### Best Practices

- ✅ Encrypt passwords before storage
- ✅ Encrypt account numbers and routing numbers
- ✅ Use cryptographically secure random number generator
- ✅ Store encryption keys securely (Azure Key Vault in production)

---

### A03:2021 - Injection

#### SQL Injection Prevention

1. **Parameterized Queries**

   ```csharp
   // Entity Framework automatically parameterizes
   var credentials = await _context.Credentials
       .Where(c => c.UserId == userId)  // Parameterized
       .ToListAsync();
   ```

2. **No Raw SQL**
   - All database operations use Entity Framework
   - No string concatenation in queries
   - Parameters passed through LINQ expressions

#### XSS Prevention

1. **Input Validation**

   ```csharp
   // Allow only safe characters
   ValidationHelper.IsValidInput(userInput); // letters, digits, @#$?
   ```

2. **Input Sanitization**

   ```csharp
   // Remove XSS patterns
   var sanitized = XssHelper.SanitizeInput(dto.ServiceName);

   // HTML encoding
   var encoded = XssHelper.HtmlEncode(content);
   ```

3. **XSS Detection**
   ```csharp
   // Detect script tags and javascript: protocol
   if (XssHelper.ContainsXssPattern(input))
       return BadRequest("XSS detected");
   ```

#### Testing

```csharp
[Theory]
[InlineData("'; DROP TABLE Users--", true)]
[InlineData("<script>alert('XSS')</script>", true)]
public void InjectionAttempts_AreDetected(string input, bool shouldDetect)
```

---

### A04:2021 - Insecure Design

#### Secure Design Principles

1. **Defense in Depth**

   - Multiple layers of security
   - Input validation at all entry points
   - Output encoding for all user data

2. **Principle of Least Privilege**

   - Users can only access their own data
   - Admins have separate elevated permissions
   - Guest role for read-only access

3. **Secure Defaults**

   - HTTPS required by default
   - Strong password policy enforced
   - Account lockout enabled

4. **Fail Securely**
   ```csharp
   try {
       // Operation
   } catch (Exception ex) {
       _logger.LogError(ex, "Error occurred");
       return StatusCode(500, "An error occurred");
       // No sensitive information in error message
   }
   ```

---

### A05:2021 - Security Misconfiguration

#### Security Headers

```csharp
// Custom middleware adds security headers
context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
context.Response.Headers.Append("X-Frame-Options", "DENY");
context.Response.Headers.Append("X-XSS-Protection", "1; mode=block");
context.Response.Headers.Append("Content-Security-Policy", "default-src 'self'");
context.Response.Headers.Append("Strict-Transport-Security", "max-age=31536000");
```

#### Remove Information Disclosure

```csharp
// Remove server headers
context.Response.Headers.Remove("Server");
context.Response.Headers.Remove("X-Powered-By");
```

#### Error Handling

- Generic error messages to clients
- Detailed errors logged server-side
- No stack traces in production

---

### A06:2021 - Vulnerable and Outdated Components

#### Package Management

```xml
<!-- Latest stable versions -->
<PackageReference Include="Microsoft.AspNetCore.Identity.EntityFrameworkCore" Version="9.0.0" />
<PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="9.0.0" />
```

#### Recommendations

- Regularly update NuGet packages
- Monitor security advisories
- Use `dotnet list package --vulnerable` to check for vulnerabilities

---

### A07:2021 - Identification and Authentication Failures

#### Strong Password Policy

```csharp
options.Password.RequireDigit = true;
options.Password.RequireLowercase = true;
options.Password.RequireUppercase = true;
options.Password.RequireNonAlphanumeric = true;
options.Password.RequiredLength = 8;
options.Password.RequiredUniqueChars = 4;
```

#### Account Lockout

```csharp
options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
options.Lockout.MaxFailedAccessAttempts = 5;
options.Lockout.AllowedForNewUsers = true;
```

#### Brute Force Protection

```csharp
// Track failed login attempts
user.FailedLoginAttempts++;
if (user.FailedLoginAttempts >= maxAttempts)
{
    user.LockoutUntil = DateTime.UtcNow.AddMinutes(15);
}
```

#### Session Management

- JWT tokens expire after 15 minutes
- Refresh tokens expire after 7 days
- Tokens are validated on every request
- Refresh tokens can be revoked

---

### A08:2021 - Software and Data Integrity Failures

#### JWT Token Integrity

```csharp
// Tokens are signed with HMAC-SHA256
var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

// Validate signature on every request
ValidateIssuerSigningKey = true
```

#### Data Integrity

- Database constraints enforce data integrity
- Foreign key relationships maintained
- Transactions used for multi-step operations

---

### A09:2021 - Security Logging and Monitoring

#### Audit Logging

```csharp
// Log all security-relevant events
await _auditService.LogAsync(
    userId: userId,
    actionType: "UserLogin",
    description: "Login attempt",
    ipAddress: ipAddress,
    userAgent: userAgent,
    isSuccessful: result.Success,
    errorMessage: result.Success ? null : result.Message
);
```

#### Events Logged

- User registration
- Login attempts (success and failure)
- Token refresh
- Data access (credentials, financial records)
- Failed authorization attempts
- Administrative actions

#### Log Contents

- User ID
- Action type
- Description
- IP address
- User agent
- Timestamp
- Success/failure status
- Error messages

#### Implementation

```csharp
// Serilog for structured logging
Log.Logger = new LoggerConfiguration()
    .WriteTo.Console()
    .WriteTo.File("logs/safevault-.txt", rollingInterval: RollingInterval.Day)
    .CreateLogger();
```

---

### A10:2021 - Server-Side Request Forgery

#### URL Validation

```csharp
// Validate all user-supplied URLs
if (!ValidationHelper.IsValidUrl(sanitizedServiceUrl))
{
    return BadRequest("Invalid service URL format.");
}

// Pattern checks for http/https only
private static readonly Regex UrlPattern = new Regex(
    @"^https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b"
);
```

---

## Common Vulnerabilities and Fixes

### 1. SQL Injection

**Vulnerable Code:**

```csharp
// NEVER DO THIS
var sql = $"SELECT * FROM Users WHERE Email = '{email}'";
```

**Secure Code:**

```csharp
// Use Entity Framework with parameterization
var user = await _context.Users
    .FirstOrDefaultAsync(u => u.Email == email);
```

### 2. Cross-Site Scripting (XSS)

**Vulnerable Code:**

```csharp
// NEVER DO THIS
<div>@Model.UserInput</div>  // Direct output without encoding
```

**Secure Code:**

```csharp
// Sanitize before storage
var sanitized = XssHelper.SanitizeInput(userInput);

// HTML encode for display
var encoded = XssHelper.HtmlEncode(userInput);
```

### 3. Insecure Password Storage

**Vulnerable Code:**

```csharp
// NEVER DO THIS
user.Password = dto.Password;  // Plain text storage
```

**Secure Code:**

```csharp
// Use ASP.NET Identity for secure hashing
await _userManager.CreateAsync(user, dto.Password);
```

### 4. Weak Authentication

**Vulnerable Code:**

```csharp
// NEVER DO THIS
if (password == "admin")  // No complexity requirements
```

**Secure Code:**

```csharp
// Enforce strong password policy
if (!ValidationHelper.IsStrongPassword(password))
{
    return BadRequest("Password must meet complexity requirements");
}
```

---

## Security Testing Checklist

### Authentication Tests

- ✅ Strong password validation
- ✅ Account lockout after failed attempts
- ✅ Token expiration enforcement
- ✅ Refresh token rotation
- ✅ Invalid credentials rejection

### Authorization Tests

- ✅ Role-based access control
- ✅ User ownership validation
- ✅ Cross-user data access prevention
- ✅ Privilege escalation prevention

### Input Validation Tests

- ✅ SQL injection prevention
- ✅ XSS attack prevention
- ✅ Input length validation
- ✅ Character set validation
- ✅ Email format validation
- ✅ URL format validation

### Encryption Tests

- ✅ Data encryption at rest
- ✅ Password hashing
- ✅ Secure token generation
- ✅ Decryption accuracy

### Audit Tests

- ✅ Login events logged
- ✅ Access events logged
- ✅ Failed attempts logged
- ✅ Administrative actions logged

---

## Production Deployment Checklist

### Before Deployment

- [ ] Change all default passwords
- [ ] Update JWT secret key (generate 256-bit random key)
- [ ] Update encryption keys
- [ ] Configure proper CORS policies
- [ ] Set up Azure Key Vault or AWS Secrets Manager
- [ ] Enable Application Insights or similar monitoring
- [ ] Configure rate limiting
- [ ] Set up SSL certificates
- [ ] Review and update security policies
- [ ] Conduct security audit
- [ ] Perform penetration testing

### Configuration

- [ ] Set `Environment` to `Production`
- [ ] Disable Swagger in production
- [ ] Configure proper database connection string
- [ ] Set up database backups
- [ ] Configure logging to centralized system
- [ ] Set up alerting for security events

### Monitoring

- [ ] Monitor failed login attempts
- [ ] Track API usage patterns
- [ ] Alert on suspicious activities
- [ ] Regular security log review
- [ ] Performance monitoring

---

## Additional Security Enhancements

### Recommended Additions for Production

1. **Multi-Factor Authentication (MFA)**

   - TOTP (Google Authenticator)
   - SMS-based verification
   - Email verification codes

2. **Rate Limiting**

   ```csharp
   // Limit login attempts per IP
   // Prevent API abuse
   ```

3. **CAPTCHA**

   - On registration
   - After failed login attempts

4. **IP Whitelisting**

   - For admin endpoints
   - For sensitive operations

5. **Database Encryption**

   - Transparent Data Encryption (TDE)
   - Column-level encryption

6. **Security Monitoring**

   - SIEM integration
   - Real-time threat detection
   - Automated incident response

7. **Compliance**
   - GDPR compliance for EU users
   - HIPAA compliance for health data
   - PCI-DSS for payment data

---

## Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Cheat Sheets](https://cheatsheetseries.owasp.org/)
- [ASP.NET Core Security](https://docs.microsoft.com/aspnet/core/security/)
- [Microsoft Security Best Practices](https://docs.microsoft.com/security/)

---

**Last Updated:** 2025-11-20
