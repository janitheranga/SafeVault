using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using SafeVault.Data;
using SafeVault.Middleware;
using SafeVault.Models;
using SafeVault.Services;
using Serilog;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

// =============================================================================
// LOGGING CONFIGURATION (OWASP A09:2021 - Security Logging and Monitoring)
// =============================================================================
Log.Logger = new LoggerConfiguration()
    .ReadFrom.Configuration(builder.Configuration)
    .WriteTo.Console()
    .WriteTo.File("logs/safevault-.txt", rollingInterval: RollingInterval.Day)
    .CreateLogger();

builder.Host.UseSerilog();

// =============================================================================
// DATABASE CONFIGURATION - SQLite with Entity Framework Core
// Use InMemory database for testing
// =============================================================================
if (builder.Environment.EnvironmentName == "Testing")
{
    builder.Services.AddDbContext<ApplicationDbContext>(options =>
        options.UseInMemoryDatabase("TestDb"));
}
else
{
    builder.Services.AddDbContext<ApplicationDbContext>(options =>
        options.UseSqlite(builder.Configuration.GetConnectionString("DefaultConnection")));
}

// =============================================================================
// IDENTITY CONFIGURATION (OWASP A07:2021 - Identification and Authentication Failures)
// ASP.NET Identity provides secure password hashing and salting
// =============================================================================
builder.Services.AddIdentity<ApplicationUser, IdentityRole>(options =>
{
    // Password requirements - enforce strong passwords
    options.Password.RequireDigit = true;
    options.Password.RequireLowercase = true;
    options.Password.RequireUppercase = true;
    options.Password.RequireNonAlphanumeric = true;
    options.Password.RequiredLength = 8;
    options.Password.RequiredUniqueChars = 4;

    // Lockout settings - brute force protection
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.AllowedForNewUsers = true;

    // User settings
    options.User.RequireUniqueEmail = true;
    options.SignIn.RequireConfirmedEmail = false; // Set to true in production with email service
})
.AddEntityFrameworkStores<ApplicationDbContext>()
.AddDefaultTokenProviders();

// =============================================================================
// JWT AUTHENTICATION CONFIGURATION (OWASP A02:2021 - Cryptographic Failures)
// Implements token-based authentication with short-lived access tokens
// =============================================================================
var jwtSettings = builder.Configuration.GetSection("JwtSettings");
var secretKey = jwtSettings["SecretKey"] ?? throw new InvalidOperationException("JWT SecretKey not configured");

builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.SaveToken = true;
    options.RequireHttpsMetadata = true; // Enforce HTTPS
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        ClockSkew = TimeSpan.Zero, // No tolerance for expired tokens
        ValidIssuer = jwtSettings["Issuer"],
        ValidAudience = jwtSettings["Audience"],
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(secretKey))
    };

    // Enhanced security event handling
    options.Events = new JwtBearerEvents
    {
        OnAuthenticationFailed = context =>
        {
            Log.Warning("Authentication failed: {Error}", context.Exception.Message);
            return Task.CompletedTask;
        },
        OnTokenValidated = context =>
        {
            Log.Information("Token validated for user: {User}",
                context.Principal?.Identity?.Name ?? "Unknown");
            return Task.CompletedTask;
        }
    };
});

// =============================================================================
// AUTHORIZATION CONFIGURATION (OWASP A01:2021 - Broken Access Control)
// Role-Based Access Control (RBAC) with authorization policies
// =============================================================================
builder.Services.AddAuthorization(options =>
{
    // Admin-only policy
    options.AddPolicy("AdminOnly", policy =>
        policy.RequireRole("Admin"));

    // User and Admin policy
    options.AddPolicy("UserOrAdmin", policy =>
        policy.RequireRole("User", "Admin"));

    // Authenticated users policy
    options.AddPolicy("AuthenticatedUsers", policy =>
        policy.RequireAuthenticatedUser());
});

// =============================================================================
// CORS CONFIGURATION (OWASP A05:2021 - Security Misconfiguration)
// Configure CORS restrictively in production
// =============================================================================
builder.Services.AddCors(options =>
{
    options.AddPolicy("SecurePolicy", policy =>
    {
        policy.WithOrigins("https://localhost:7000") // Update with your frontend URL
              .AllowAnyHeader()
              .AllowAnyMethod()
              .AllowCredentials();
    });
});

// =============================================================================
// SERVICE REGISTRATION
// Dependency injection for custom services
// =============================================================================
builder.Services.AddScoped<ITokenService, TokenService>();
builder.Services.AddScoped<IAuthService, AuthService>();
builder.Services.AddScoped<IAuditService, AuditService>();

// =============================================================================
// API CONTROLLERS AND SWAGGER CONFIGURATION
// =============================================================================
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "SafeVault API",
        Version = "v1",
        Description = "Secure API for managing credentials and financial records - OWASP Compliant"
    });

    // JWT Bearer authentication in Swagger
    c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Description = "JWT Authorization header using the Bearer scheme. Enter 'Bearer' [space] and then your token.",
        Name = "Authorization",
        In = ParameterLocation.Header,
        Type = SecuritySchemeType.ApiKey,
        Scheme = "Bearer"
    });

    c.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme
            {
                Reference = new OpenApiReference
                {
                    Type = ReferenceType.SecurityScheme,
                    Id = "Bearer"
                }
            },
            Array.Empty<string>()
        }
    });
});

// =============================================================================
// BUILD APPLICATION
// =============================================================================
var app = builder.Build();

// =============================================================================
// DATABASE INITIALIZATION AND SEEDING
// Create database and seed roles
// Skip database initialization when running integration tests
// =============================================================================
if (app.Environment.EnvironmentName != "Testing")
{
    using (var scope = app.Services.CreateScope())
    {
        var services = scope.ServiceProvider;
        try
        {
            var context = services.GetRequiredService<ApplicationDbContext>();
            await context.Database.EnsureCreatedAsync(); // Creates database if it doesn't exist
            await DbSeeder.SeedRolesAndAdminAsync(services);
            Log.Information("Database initialized and seeded successfully");
        }
        catch (Exception ex)
        {
            Log.Error(ex, "An error occurred while initializing the database");
        }
    }
}

// =============================================================================
// MIDDLEWARE PIPELINE CONFIGURATION
// Order matters! Configure security middleware carefully
// =============================================================================

// HSTS - HTTP Strict Transport Security (OWASP A05:2021)
if (app.Environment.IsProduction())
{
    app.UseHsts();
}

// Development tools
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(c =>
    {
        c.SwaggerEndpoint("/swagger/v1/swagger.json", "SafeVault API V1");
    });
}

// Force HTTPS redirection (OWASP A02:2021 - Cryptographic Failures)
app.UseHttpsRedirection();

// Custom security headers middleware
app.UseSecurityHeaders();

// Request logging middleware for audit trail
app.UseRequestLogging();

// CORS policy
app.UseCors("SecurePolicy");

// Authentication & Authorization
app.UseAuthentication();
app.UseAuthorization();

// Map controllers
app.MapControllers();

// Health check endpoint
app.MapGet("/health", () => Results.Ok(new
{
    status = "Healthy",
    timestamp = DateTime.UtcNow,
    version = "1.0.0"
}))
.WithName("HealthCheck")
.AllowAnonymous();

// =============================================================================
// RUN APPLICATION
// =============================================================================
Log.Information("SafeVault application starting...");
app.Run();
Log.Information("SafeVault application stopped");

// Make Program class accessible to integration tests
public partial class Program { }
