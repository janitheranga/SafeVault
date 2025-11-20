using SafeVault.Services;
using System.Security.Claims;

namespace SafeVault.Middleware;

/// <summary>
/// Middleware for logging all HTTP requests and responses
/// Implements OWASP logging guidelines for security monitoring
/// </summary>
public class RequestLoggingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<RequestLoggingMiddleware> _logger;

    public RequestLoggingMiddleware(RequestDelegate next, ILogger<RequestLoggingMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context, IAuditService auditService)
    {
        var startTime = DateTime.UtcNow;
        var requestPath = context.Request.Path;
        var requestMethod = context.Request.Method;
        var ipAddress = context.Connection.RemoteIpAddress?.ToString();
        var userAgent = context.Request.Headers["User-Agent"].ToString();
        var userId = context.User?.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        try
        {
            // Call the next middleware
            await _next(context);

            var duration = DateTime.UtcNow - startTime;
            var statusCode = context.Response.StatusCode;

            // Log successful requests
            _logger.LogInformation(
                "HTTP {Method} {Path} responded {StatusCode} in {Duration}ms. User: {UserId}, IP: {IpAddress}",
                requestMethod, requestPath, statusCode, duration.TotalMilliseconds, userId ?? "Anonymous", ipAddress);

            // Log to audit service for important endpoints
            if (IsAuditableEndpoint(requestPath))
            {
                await auditService.LogAsync(
                    userId: userId,
                    actionType: "HttpRequest",
                    description: $"{requestMethod} {requestPath}",
                    ipAddress: ipAddress,
                    userAgent: userAgent,
                    isSuccessful: statusCode >= 200 && statusCode < 400
                );
            }
        }
        catch (Exception ex)
        {
            var duration = DateTime.UtcNow - startTime;

            _logger.LogError(ex,
                "HTTP {Method} {Path} failed after {Duration}ms. User: {UserId}, IP: {IpAddress}",
                requestMethod, requestPath, duration.TotalMilliseconds, userId ?? "Anonymous", ipAddress);

            // Log to audit service
            await auditService.LogAsync(
                userId: userId,
                actionType: "HttpRequestError",
                description: $"{requestMethod} {requestPath}",
                ipAddress: ipAddress,
                userAgent: userAgent,
                isSuccessful: false,
                errorMessage: ex.Message
            );

            throw;
        }
    }

    /// <summary>
    /// Determines if an endpoint should be logged to audit trail
    /// </summary>
    private static bool IsAuditableEndpoint(PathString path)
    {
        var auditPaths = new[]
        {
            "/api/auth/login",
            "/api/auth/register",
            "/api/auth/refresh",
            "/api/credentials",
            "/api/financialrecords",
            "/api/admin"
        };

        return auditPaths.Any(p => path.StartsWithSegments(p, StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>
/// Extension method for registering RequestLoggingMiddleware
/// </summary>
public static class RequestLoggingMiddlewareExtensions
{
    public static IApplicationBuilder UseRequestLogging(this IApplicationBuilder builder)
    {
        return builder.UseMiddleware<RequestLoggingMiddleware>();
    }
}
