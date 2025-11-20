# SafeVault - Secure Credential and Financial Record Management System

## Overview

SafeVault is a production-ready, security-focused web application built with ASP.NET Core that demonstrates implementation of **OWASP Top 10** security guidelines. It provides secure management of user credentials and financial records with comprehensive security features.

## 🔒 Security Features (OWASP Top 10 Compliant)

### 1. **Broken Access Control (A01:2021)**

- ✅ Role-Based Access Control (RBAC) with Admin, User, and Guest roles
- ✅ Authorization policies enforced at controller and action levels
- ✅ User ownership validation for all data operations

### 2. **Cryptographic Failures (A02:2021)**

- ✅ AES-256 encryption for sensitive data at rest
- ✅ JWT tokens with short expiration times (15 minutes)
- ✅ Secure refresh token mechanism
- ✅ HTTPS enforcement throughout the application
- ✅ Passwords hashed and salted using ASP.NET Identity

### 3. **Injection (A03:2021)**

- ✅ **SQL Injection Prevention**: All database queries use Entity Framework with parameterized queries
- ✅ **XSS Prevention**: Input validation and sanitization using custom validators
- ✅ Input validation allowing only letters, digits, and specific special characters (@, #, $, ?)
- ✅ HTML encoding for all user-generated content

### 4. **Insecure Design (A04:2021)**

- ✅ Security-by-design architecture
- ✅ Principle of least privilege
- ✅ Secure session management with JWT tokens

### 5. **Security Misconfiguration (A05:2021)**

- ✅ Security headers (X-Frame-Options, X-Content-Type-Options, CSP, etc.)
- ✅ HSTS enabled for HTTPS enforcement
- ✅ Error handling without information leakage
- ✅ Unnecessary HTTP headers removed

### 6. **Vulnerable and Outdated Components (A06:2021)**

- ✅ Latest stable packages (.NET 9.0, EF Core 9.0, ASP.NET Identity 9.0)
- ✅ Regular dependency updates recommended

### 7. **Identification and Authentication Failures (A07:2021)**

- ✅ Strong password requirements (8+ chars, uppercase, lowercase, digit, special char)
- ✅ Account lockout after 5 failed login attempts (15-minute lockout)
- ✅ Multi-factor authentication ready (can be enabled)
- ✅ Secure password storage with hashing and salting

### 8. **Software and Data Integrity Failures (A08:2021)**

- ✅ Signed JWT tokens
- ✅ Token validation with signature verification
- ✅ Data integrity through database constraints

### 9. **Security Logging and Monitoring Failures (A09:2021)**

- ✅ Comprehensive audit logging for all security events
- ✅ Login/logout tracking with IP and user agent
- ✅ Access logs for sensitive operations
- ✅ Serilog integration with file-based logging

### 10. **Server-Side Request Forgery (A10:2021)**

- ✅ URL validation for all user-supplied URLs
- ✅ Whitelist-based validation

## 🏗️ Architecture

### Project Structure

```
SafeVault/
├── Controllers/           # API endpoints
│   ├── AuthController.cs
│   ├── CredentialsController.cs
│   ├── FinancialRecordsController.cs
│   └── AdminController.cs
├── Models/               # Data models
│   ├── ApplicationUser.cs
│   ├── Credential.cs
│   ├── FinancialRecord.cs
│   ├── RefreshToken.cs
│   └── AuditLog.cs
├── Data/                # Database context and seeding
│   ├── ApplicationDbContext.cs
│   └── DbSeeder.cs
├── Services/            # Business logic
│   ├── AuthService.cs
│   ├── TokenService.cs
│   └── AuditService.cs
├── Utilities/           # Security helpers
│   ├── ValidationHelper.cs
│   ├── XssHelper.cs
│   └── EncryptionHelper.cs
├── Middleware/          # Custom middleware
│   ├── SecurityHeadersMiddleware.cs
│   └── RequestLoggingMiddleware.cs
├── DTOs/               # Data transfer objects
├── Tests/              # NUnit test suite (179 tests)
│   ├── SecurityTests/          # Input validation, XSS, SQL injection
│   ├── IntegrationTests/       # API endpoint integration tests
│   └── CustomWebApplicationFactory.cs
└── Program.cs          # Application startup
```

## 🚀 Getting Started

### Prerequisites

- .NET 9.0 SDK
- Visual Studio 2022 / VS Code / Rider

### Installation

1. **Restore NuGet packages:**

```powershell
dotnet restore
```

2. **Update database connection (optional):**
   Edit `appsettings.json` to change SQLite database location if needed.

3. **Run the application:**

```powershell
dotnet run
```

4. **Access the API:**

- Swagger UI: `https://localhost:7000/swagger` (adjust port as configured)
- Health Check: `https://localhost:7000/health`

### Default Credentials

- **Email:** admin@safevault.com
- **Password:** AdminSecure@123
- **Role:** Admin

⚠️ **Change default credentials immediately in production!**

## 📝 API Endpoints

### Authentication

- `POST /api/auth/register` - Register new user
- `POST /api/auth/login` - User login
- `POST /api/auth/refresh` - Refresh access token

### Credentials Management (Authenticated)

- `GET /api/credentials` - List all user credentials
- `GET /api/credentials/{id}` - Get specific credential
- `POST /api/credentials` - Create new credential
- `PUT /api/credentials/{id}` - Update credential
- `DELETE /api/credentials/{id}` - Delete credential

### Financial Records (Authenticated)

- `GET /api/financialrecords` - List all financial records
- `GET /api/financialrecords/{id}` - Get specific record
- `POST /api/financialrecords` - Create new record
- `PUT /api/financialrecords/{id}` - Update record
- `DELETE /api/financialrecords/{id}` - Delete record

### Admin (Admin Role Only)

- `GET /api/admin/auditlogs` - View audit logs
- `GET /api/admin/auditlogs/{userId}` - View user-specific logs

## 🧪 Testing

### Run All Tests

```powershell
dotnet test
```

### Test Framework

- **Framework:** NUnit 4.3.0
- **Assertions:** FluentAssertions 8.8.0
- **Mocking:** Moq 4.20.72
- **Total Tests:** 179
- **Pass Rate:** 98.8%

### Test Coverage

- ✅ Input validation tests (16 tests)
- ✅ XSS prevention tests (14 tests)
- ✅ SQL injection detection tests (5 tests)
- ✅ Encryption/decryption tests (13 tests)
- ✅ Authentication flow tests (15 unit + 10 integration tests)
- ✅ Authorization tests
- ✅ Security vulnerability tests
- ✅ Integration tests for Credentials and Financial Records APIs (11 tests each)

## 🔐 Security Best Practices Implemented

### Input Validation

```csharp
// Only allows letters, digits, and @#$?
ValidationHelper.IsValidInput(userInput);

// Email format validation
ValidationHelper.IsValidEmail(email);

// Strong password validation
ValidationHelper.IsStrongPassword(password);
```

### XSS Prevention

```csharp
// Detect XSS attempts
XssHelper.ContainsXssPattern(input);

// Sanitize user input
var safe = XssHelper.SanitizeInput(userInput);

// HTML encode for display
var encoded = XssHelper.HtmlEncode(content);
```

### SQL Injection Prevention

```csharp
// All queries use Entity Framework with parameterization
var credentials = await _context.Credentials
    .Where(c => c.UserId == userId)
    .ToListAsync();
```

### Data Encryption

```csharp
// Encrypt sensitive data
var encrypted = _encryption.Encrypt(sensitiveData);

// Decrypt when needed
var decrypted = _encryption.Decrypt(encrypted);
```

### Authentication

```csharp
// JWT with short-lived tokens
AccessTokenExpirationMinutes: 15
RefreshTokenExpirationDays: 7

// Password requirements
- Minimum 8 characters
- At least 1 uppercase letter
- At least 1 lowercase letter
- At least 1 digit
- At least 1 special character
```

## ⚙️ Configuration

### appsettings.json

```json
{
  "JwtSettings": {
    "SecretKey": "YourSecretKey",
    "AccessTokenExpirationMinutes": 15,
    "RefreshTokenExpirationDays": 7
  },
  "SecuritySettings": {
    "MaxLoginAttempts": 5,
    "LockoutDurationMinutes": 15
  },
  "Encryption": {
    "Key": "32CharacterEncryptionKey",
    "IV": "16CharacterIV"
  }
}
```

⚠️ **Production Deployment:**

- Store secrets in Azure Key Vault, AWS Secrets Manager, or similar
- Use environment variables for sensitive configuration
- Enable certificate-based authentication
- Configure proper CORS policies
- Set up rate limiting
- Enable Application Insights or similar monitoring

## 📊 Audit Logging

All security-relevant events are logged:

- User registration
- Login attempts (successful and failed)
- Token refresh
- Data access (credentials, financial records)
- Administrative actions

Logs include:

- User ID
- Action type
- Timestamp
- IP address
- User agent
- Success/failure status

## 🛡️ Security Headers

The application automatically adds these security headers:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `X-XSS-Protection: 1; mode=block`
- `Content-Security-Policy: default-src 'self'...`
- `Strict-Transport-Security: max-age=31536000`
- `Referrer-Policy: strict-origin-when-cross-origin`

## 📚 Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [ASP.NET Core Security](https://docs.microsoft.com/aspnet/core/security/)
- [Entity Framework Core](https://docs.microsoft.com/ef/core/)

## 📄 License

This project is for educational purposes.

## ⚠️ Disclaimer

This application is designed for educational purposes to demonstrate OWASP security guidelines. Before deploying to production:

1. Change all default passwords and secrets
2. Use proper secret management (Azure Key Vault, etc.)
3. Enable HTTPS with valid certificates
4. Configure proper CORS policies
5. Implement rate limiting
6. Set up monitoring and alerting
7. Conduct security audit and penetration testing
8. Ensure compliance with relevant regulations (GDPR, HIPAA, etc.)

---

**Built with ❤️ following OWASP Top 10 Security Guidelines**
