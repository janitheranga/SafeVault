using NUnit.Framework;
using FluentAssertions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using SafeVault.DTOs;
using System.Net;
using System.Net.Http.Json;
using System.Net.Http.Headers;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using Microsoft.AspNetCore.Hosting;

namespace SafeVault.Tests.IntegrationTests;

/// <summary>
/// Integration tests for Authentication API endpoints
/// Tests end-to-end authentication flows
/// </summary>
[TestFixture]
public class AuthenticationIntegrationTests
{
    private CustomWebApplicationFactory<Program> _factory = null!;

    [SetUp]
    public async Task SetUp()
    {
        _factory = new CustomWebApplicationFactory<Program>();
        await _factory.InitializeDbForTestsAsync();
    }

    [TearDown]
    public void TearDown()
    {
        _factory?.Dispose();
    }
    [Test]
    public async Task Register_WithValidData_ShouldReturnSuccess()
    {
        // Arrange
        var client = _factory.CreateClient();
        var registerDto = new RegisterDto
        {
            Email = $"testuser{Guid.NewGuid()}@example.com",
            Password = "StrongP@ss123!",
            FullName = "Test User"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/auth/register", registerDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var result = await response.Content.ReadFromJsonAsync<AuthResponseDto>();
        result.Should().NotBeNull();
        result!.Success.Should().BeTrue();
        result.AccessToken.Should().NotBeNullOrEmpty();
        result.RefreshToken.Should().NotBeNullOrEmpty();
    }

    [Test]
    public async Task Register_WithWeakPassword_ShouldReturnError()
    {
        // Arrange
        var client = _factory.CreateClient();
        var registerDto = new RegisterDto
        {
            Email = $"testuser{Guid.NewGuid()}@example.com",
            Password = "weak",
            FullName = "Test User"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/auth/register", registerDto);

        // Assert
        var result = await response.Content.ReadFromJsonAsync<AuthResponseDto>();
        result.Should().NotBeNull();
        result!.Success.Should().BeFalse();
    }

    [Test]
    public async Task Register_WithInvalidEmail_ShouldReturnError()
    {
        // Arrange
        var client = _factory.CreateClient();
        var registerDto = new RegisterDto
        {
            Email = "not-an-email",
            Password = "StrongP@ss123!",
            FullName = "Test User"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/auth/register", registerDto);

        // Assert
        var result = await response.Content.ReadFromJsonAsync<AuthResponseDto>();
        result.Should().NotBeNull();
        result!.Success.Should().BeFalse();
        result.Message.Should().Contain("email");
    }

    [Test]
    public async Task Login_WithValidCredentials_ShouldReturnToken()
    {
        // Arrange
        var client = _factory.CreateClient();
        var email = $"testuser{Guid.NewGuid()}@example.com";
        var password = "StrongP@ss123!";

        // Register first
        var registerDto = new RegisterDto
        {
            Email = email,
            Password = password,
            FullName = "Test User"
        };
        await client.PostAsJsonAsync("/api/auth/register", registerDto);

        // Act - Login
        var loginDto = new LoginDto
        {
            Email = email,
            Password = password
        };
        var response = await client.PostAsJsonAsync("/api/auth/login", loginDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var result = await response.Content.ReadFromJsonAsync<AuthResponseDto>();
        result.Should().NotBeNull();
        result!.Success.Should().BeTrue();
        result.AccessToken.Should().NotBeNullOrEmpty();
        result.RefreshToken.Should().NotBeNullOrEmpty();
    }

    [Test]
    public async Task Login_WithInvalidPassword_ShouldReturnError()
    {
        // Arrange
        var client = _factory.CreateClient();
        var email = $"testuser{Guid.NewGuid()}@example.com";
        var password = "StrongP@ss123!";

        // Register first
        var registerDto = new RegisterDto
        {
            Email = email,
            Password = password,
            FullName = "Test User"
        };
        await client.PostAsJsonAsync("/api/auth/register", registerDto);

        // Act - Login with wrong password
        var loginDto = new LoginDto
        {
            Email = email,
            Password = "WrongPassword123!"
        };
        var response = await client.PostAsJsonAsync("/api/auth/login", loginDto);

        // Assert
        var result = await response.Content.ReadFromJsonAsync<AuthResponseDto>();
        result.Should().NotBeNull();
        result!.Success.Should().BeFalse();
        result.Message.Should().Contain("Invalid");
    }

    [Test]
    public async Task Login_WithNonExistentUser_ShouldReturnError()
    {
        // Arrange
        var client = _factory.CreateClient();
        var loginDto = new LoginDto
        {
            Email = "nonexistent@example.com",
            Password = "Password123!"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/auth/login", loginDto);

        // Assert
        var result = await response.Content.ReadFromJsonAsync<AuthResponseDto>();
        result.Should().NotBeNull();
        result!.Success.Should().BeFalse();
    }

    [Test]
    public async Task ProtectedEndpoint_WithoutToken_ShouldReturnUnauthorized()
    {
        // Arrange
        var client = _factory.CreateClient();

        // Act
        var response = await client.GetAsync("/api/credentials");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task ProtectedEndpoint_WithValidToken_ShouldReturnSuccess()
    {
        // Arrange
        var client = _factory.CreateClient();
        var email = $"testuser{Guid.NewGuid()}@example.com";
        var password = "StrongP@ss123!";

        // Register and login
        var registerDto = new RegisterDto
        {
            Email = email,
            Password = password,
            FullName = "Test User"
        };
        await client.PostAsJsonAsync("/api/auth/register", registerDto);

        var loginDto = new LoginDto
        {
            Email = email,
            Password = password
        };
        var loginResponse = await client.PostAsJsonAsync("/api/auth/login", loginDto);
        var authResult = await loginResponse.Content.ReadFromJsonAsync<AuthResponseDto>();

        // Act - Access protected endpoint with token
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", authResult!.AccessToken);
        var response = await client.GetAsync("/api/credentials");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Test]
    public async Task Register_DuplicateEmail_ShouldReturnError()
    {
        // Arrange
        var client = _factory.CreateClient();
        var email = $"duplicate{Guid.NewGuid()}@example.com";
        var registerDto = new RegisterDto
        {
            Email = email,
            Password = "StrongP@ss123!",
            FullName = "Test User"
        };

        // Register first time
        await client.PostAsJsonAsync("/api/auth/register", registerDto);

        // Act - Try to register again with same email
        var response = await client.PostAsJsonAsync("/api/auth/register", registerDto);

        // Assert
        var result = await response.Content.ReadFromJsonAsync<AuthResponseDto>();
        result.Should().NotBeNull();
        result!.Success.Should().BeFalse();
        result.Message.Should().Contain("already");
    }

    [Test]
    public async Task RefreshToken_WithValidToken_ShouldReturnNewTokens()
    {
        // Arrange
        var client = _factory.CreateClient();
        var email = $"testuser{Guid.NewGuid()}@example.com";
        var password = "StrongP@ss123!";

        // Register and login
        var registerDto = new RegisterDto
        {
            Email = email,
            Password = password,
            FullName = "Test User"
        };
        await client.PostAsJsonAsync("/api/auth/register", registerDto);

        var loginDto = new LoginDto
        {
            Email = email,
            Password = password
        };
        var loginResponse = await client.PostAsJsonAsync("/api/auth/login", loginDto);
        var authResult = await loginResponse.Content.ReadFromJsonAsync<AuthResponseDto>();

        // Act - Refresh token
        var refreshDto = new RefreshTokenDto
        {
            AccessToken = authResult!.AccessToken!,
            RefreshToken = authResult.RefreshToken!
        };
        var response = await client.PostAsJsonAsync("/api/auth/refresh", refreshDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var result = await response.Content.ReadFromJsonAsync<AuthResponseDto>();
        result.Should().NotBeNull();
        result!.Success.Should().BeTrue();
        result.AccessToken.Should().NotBeNullOrEmpty();
        result.RefreshToken.Should().NotBeNullOrEmpty();
    }
}
