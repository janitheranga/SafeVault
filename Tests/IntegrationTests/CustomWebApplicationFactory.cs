using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using SafeVault.Data;

namespace SafeVault.Tests.IntegrationTests;

/// <summary>
/// Custom WebApplicationFactory for integration tests
/// Program.cs will use InMemory database when environment is "Testing"
/// </summary>
public class CustomWebApplicationFactory<TProgram> : WebApplicationFactory<TProgram> where TProgram : class
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
    }

    /// <summary>
    /// Initialize database with required roles by directly adding to EF Core context
    /// </summary>
    public async Task InitializeDbForTestsAsync()
    {
        using var scope = Services.CreateScope();
        var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        // Directly add roles to the database using EF Core
        var roles = new[] { "Admin", "User", "Guest" };
        foreach (var roleName in roles)
        {
            if (!context.Roles.Any(r => r.Name == roleName))
            {
                context.Roles.Add(new IdentityRole
                {
                    Id = Guid.NewGuid().ToString(),
                    Name = roleName,
                    NormalizedName = roleName.ToUpper(),
                    ConcurrencyStamp = Guid.NewGuid().ToString()
                });
            }
        }

        await context.SaveChangesAsync();
    }
}
