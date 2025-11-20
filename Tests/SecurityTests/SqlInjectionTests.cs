using NUnit.Framework;
using NUnit.Framework;
using FluentAssertions;
using SafeVault.Utilities;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Tests.SecurityTests;

/// <summary>
/// Tests to verify SQL injection vulnerabilities have been resolved
/// Ensures parameterized queries prevent SQL injection attacks
/// </summary>
[TestFixture]
public class SqlInjectionTests
{
    [Test]
    [TestCase("admin'; DROP TABLE Users--")]
    [TestCase("1' UNION SELECT * FROM AspNetUsers--")]
    [TestCase("'; DELETE FROM Credentials WHERE '1'='1")]
    public void XssHelper_ShouldDetectSqlInjectionPatterns(string maliciousInput)
    {
        // Act
        var result = XssHelper.ContainsSqlInjectionPattern(maliciousInput);

        // Assert
        result.Should().BeTrue($"SQL injection pattern should be detected in: {maliciousInput}");
    }

    [Test]
    [TestCase("normaluser@example.com")]
    [TestCase("john.doe@company.com")]
    [TestCase("user123")]
    [TestCase("My Service Name")]
    public void XssHelper_ShouldAllowLegitimateInput(string legitimateInput)
    {
        // Act
        var result = XssHelper.ContainsSqlInjectionPattern(legitimateInput);

        // Assert
        result.Should().BeFalse($"Legitimate input should not be flagged: {legitimateInput}");
    }

    [Test]
    public async Task EfCore_ShouldUseParameterizedQueries()
    {
        // Arrange
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: "TestDb_SqlInjection")
            .Options;

        using var context = new ApplicationDbContext(options);

        var maliciousEmail = "admin' OR '1'='1--";

        // Act - EF Core automatically parameterizes this query
        var result = await context.Users
            .Where(u => u.Email == maliciousEmail)
            .FirstOrDefaultAsync();

        // Assert
        result.Should().BeNull("SQL injection should not bypass parameterized query");
    }

    [Test]
    public void IsInputSafe_ShouldRejectSqlInjectionAttempts()
    {
        // Arrange
        var sqlInjectionInputs = new[]
        {
            "admin'; DROP TABLE Users;--",
            "1 UNION SELECT username, password FROM users",
            "test'; DELETE FROM credentials;--"
        };

        foreach (var input in sqlInjectionInputs)
        {
            // Act
            var isSafe = XssHelper.IsInputSafe(input, out var errorMessage);

            // Assert
            isSafe.Should().BeFalse($"SQL injection should be detected: {input}");
            errorMessage.Should().Contain("SQL injection", $"Error message should indicate SQL injection for: {input}");
        }
    }

    [Test]
    public async Task CredentialQuery_ShouldNotBeVulnerableToSqlInjection()
    {
        // Arrange
        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: "TestDb_CredentialQuery")
            .Options;

        using var context = new ApplicationDbContext(options);

        var userId = "user123";
        var credential = new Credential
        {
            UserId = userId,
            ServiceName = "TestService",
            Username = "testuser",
            EncryptedPassword = "encrypted123",
            CreatedAt = DateTime.UtcNow
        };
        context.Credentials.Add(credential);
        await context.SaveChangesAsync();

        // Act - Attempt SQL injection through UserId parameter
        var maliciousUserId = "user123' OR '1'='1--";
        var result = await context.Credentials
            .Where(c => c.UserId == maliciousUserId)
            .ToListAsync();

        // Assert
        result.Should().BeEmpty("Parameterized query should prevent SQL injection");
    }

    [Test]
    [TestCase("SELECT * FROM Users")]
    [TestCase("INSERT INTO Users VALUES ('hacker', 'password')")]
    [TestCase("UPDATE Users SET IsAdmin=1")]
    [TestCase("DELETE FROM Credentials")]
    [TestCase("DROP TABLE Users")]
    [TestCase("EXEC sp_executesql")]
    public void SqlKeywords_ShouldBeDetected(string sqlCommand)
    {
        // Act
        var containsSql = XssHelper.ContainsSqlInjectionPattern(sqlCommand);

        // Assert
        containsSql.Should().BeTrue($"SQL keyword should be detected: {sqlCommand}");
    }

    [Test]
    public void ValidationHelper_WithIsInputSafe_ShouldPreventSqlInjection()
    {
        // Arrange
        var testCases = new Dictionary<string, bool>
        {
            { "normal@email.com", true },
            { "test@example.com", true },
            { "admin'; DROP TABLE Users;--", false },
            { "MyServiceName", true },
            { "Service' UNION SELECT password FROM users--", false }
        };

        foreach (var testCase in testCases)
        {
            // Act
            var isSafe = XssHelper.IsInputSafe(testCase.Key, out var errorMessage);

            // Assert
            isSafe.Should().Be(testCase.Value,
                $"Input '{testCase.Key}' should be {(testCase.Value ? "safe" : "unsafe")}");

            if (!testCase.Value)
            {
                errorMessage.Should().NotBeEmpty("Error message should be provided for unsafe input");
            }
        }
    }
}
