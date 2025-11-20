# SafeVault Quick Start Guide

## Prerequisites

- .NET 9.0 SDK
- Visual Studio 2022 / VS Code / JetBrains Rider

## Setup Instructions

### 1. Build the Application

```powershell
dotnet build
```

### 2. Run the Application

```powershell
dotnet run
```

The application will start on `https://localhost:5001` (or check console output for exact port).

### 3. Access Swagger UI

Navigate to: `https://localhost:5001/swagger`

### 4. Default Admin Credentials

- **Email**: `admin@safevault.com`
- **Password**: `AdminSecure@123`

⚠️ **Important**: Change this password immediately in production!

## Quick API Testing

### 1. Register a New User

**POST** `/api/auth/register`

```json
{
  "email": "user@example.com",
  "password": "SecurePass@123",
  "fullName": "John Doe"
}
```

### 2. Login

**POST** `/api/auth/login`

```json
{
  "email": "user@example.com",
  "password": "SecurePass@123"
}
```

Response includes `accessToken` and `refreshToken`. Copy the `accessToken`.

### 3. Authorize in Swagger

1. Click the "Authorize" button in Swagger UI
2. Enter: `Bearer YOUR_ACCESS_TOKEN_HERE`
3. Click "Authorize"

### 4. Create a Credential

**POST** `/api/credentials`

```json
{
  "serviceName": "Gmail",
  "username": "myemail@gmail.com",
  "password": "my-secure-password",
  "serviceUrl": "https://mail.google.com",
  "notes": "Personal email account"
}
```

### 5. View Your Credentials

**GET** `/api/credentials`

Returns all your encrypted credentials (automatically decrypted for you).

## Security Features Demonstrated

### ✅ Input Validation

Try entering invalid characters (e.g., `<script>`) - the API will reject them.

### ✅ SQL Injection Prevention

All queries use Entity Framework parameterization. Try SQL injection patterns - they won't work!

### ✅ XSS Prevention

Try entering XSS patterns like `<script>alert('xss')</script>` - they're detected and blocked.

### ✅ Password Security

- Minimum 8 characters
- Must contain uppercase, lowercase, digit, and special character
- Automatically hashed and salted using ASP.NET Identity

### ✅ Account Lockout

- After 5 failed login attempts, account is locked for 15 minutes
- Prevents brute force attacks

### ✅ JWT Authentication

- Access tokens expire in 15 minutes
- Refresh tokens expire in 7 days
- Can be revoked at any time

### ✅ Role-Based Authorization

- **Admin**: Full access to all endpoints + audit logs
- **User**: Access to own credentials and financial records
- **Guest**: Read-only access (if implemented)

### ✅ Data Encryption

- All sensitive fields are encrypted at rest using AES-256
- Passwords, account numbers, and notes are encrypted

### ✅ Audit Logging

- All security events are logged
- View logs with admin account: **GET** `/api/admin/auditlogs`

## Running Tests

The application includes comprehensive unit and integration tests using NUnit:

```powershell
dotnet test
```

**Test Statistics:**

- Total: 179 tests
- Framework: NUnit 4.3.0
- Coverage: Input validation, XSS prevention, SQL injection detection, encryption, authentication flows

## Common Issues

### Database Not Created

The database is automatically created on first run. If you encounter issues:

```powershell
dotnet ef database update
```

### Port Already in Use

Edit `Properties/launchSettings.json` to change the port.

### HTTPS Certificate Issues

Trust the development certificate:

```powershell
dotnet dev-certs https --trust
```

## Testing Security

### Test SQL Injection

Try: `admin' OR '1'='1` in login email field → Should be rejected

### Test XSS

Try: `<script>alert('xss')</script>` in any text field → Should be sanitized/rejected

### Test Weak Password

Try registering with `password123` → Should be rejected

### Test Brute Force Protection

Make 5 failed login attempts → Account should be locked

### Test Unauthorized Access

Try accessing `/api/credentials` without a token → Should return 401 Unauthorized

Try accessing `/api/admin/auditlogs` with User role → Should return 403 Forbidden

## API Endpoints Summary

### Authentication (Public)

- `POST /api/auth/register` - Register new user
- `POST /api/auth/login` - Login
- `POST /api/auth/refresh` - Refresh access token

### Credentials (Authenticated)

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

- `GET /api/admin/auditlogs` - View all audit logs
- `GET /api/admin/auditlogs/{userId}` - View user-specific logs

### Utility

- `GET /health` - Health check endpoint

## Configuration

Edit `appsettings.json` to configure:

- JWT token expiration times
- Account lockout settings
- Database connection string
- Encryption keys (use secure storage in production!)

## Next Steps

1. ✅ Change default admin password
2. ✅ Update JWT secret key
3. ✅ Update encryption keys
4. ✅ Configure proper CORS policies for your frontend
5. ✅ Set up proper secret management (Azure Key Vault, AWS Secrets Manager)
6. ✅ Enable HTTPS in production
7. ✅ Set up centralized logging
8. ✅ Implement rate limiting
9. ✅ Add multi-factor authentication
10. ✅ Conduct security audit

## Support & Documentation

- Full Documentation: `README.md`
- Security Details: `SECURITY.md`
- OWASP Guidelines: https://owasp.org/www-project-top-ten/

---

**Happy Secure Coding! 🔒**
