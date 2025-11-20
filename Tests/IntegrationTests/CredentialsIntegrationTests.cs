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
/// Integration tests for Credentials API endpoints
/// Tests CRUD operations with security validations
/// </summary>
[TestFixture]
public class CredentialsIntegrationTests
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
    private async Task<string> GetAuthTokenAsync(HttpClient client)
    {
        var email = $"testuser{Guid.NewGuid()}@example.com";
        var password = "StrongP@ss123!";

        var registerDto = new RegisterDto
        {
            Email = email,
            Password = password,
            FullName = "Test User"
        };
        var registerResponse = await client.PostAsJsonAsync("/api/auth/register", registerDto);
        registerResponse.EnsureSuccessStatusCode();

        var loginDto = new LoginDto
        {
            Email = email,
            Password = password
        };
        var loginResponse = await client.PostAsJsonAsync("/api/auth/login", loginDto);
        loginResponse.EnsureSuccessStatusCode();

        var authResult = await loginResponse.Content.ReadFromJsonAsync<AuthResponseDto>();
        if (authResult == null || string.IsNullOrEmpty(authResult.AccessToken))
        {
            throw new InvalidOperationException("Failed to get access token");
        }

        return authResult.AccessToken;
    }

    [Test]
    public async Task CreateCredential_WithValidData_ShouldSucceed()
    {
        // Arrange
        var client = _factory!.CreateClient();
        var token = await GetAuthTokenAsync(client);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var credentialDto = new CredentialDto
        {
            ServiceName = "Gmail",
            Username = "myemail@gmail.com",
            Password = "my-secure-password",
            ServiceUrl = "https://mail.google.com",
            Notes = "Personal email account"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/credentials", credentialDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Created);
        var result = await response.Content.ReadFromJsonAsync<CredentialDto>();
        result.Should().NotBeNull();
        result!.Id.Should().BeGreaterThan(0);
        result.ServiceName.Should().Be(credentialDto.ServiceName);
    }

    [Test]
    public async Task CreateCredential_WithXssAttempt_ShouldReject()
    {
        // Arrange
        var client = _factory!.CreateClient();
        var token = await GetAuthTokenAsync(client);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var credentialDto = new CredentialDto
        {
            ServiceName = "<script>alert('XSS')</script>",
            Username = "test@example.com",
            Password = "password123",
            ServiceUrl = "https://test.com",
            Notes = "Test"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/credentials", credentialDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var content = await response.Content.ReadAsStringAsync();
        content.Should().Contain("XSS");
    }

    [Test]
    public async Task CreateCredential_WithSqlInjectionAttempt_ShouldReject()
    {
        // Arrange
        var client = _factory!.CreateClient();
        var token = await GetAuthTokenAsync(client);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var credentialDto = new CredentialDto
        {
            ServiceName = "Test'; DROP TABLE Users--",  // Clear SQL injection pattern
            Username = "test@example.com",
            Password = "password123",
            ServiceUrl = "https://test.com",
            Notes = "Test"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/credentials", credentialDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var content = await response.Content.ReadAsStringAsync();
        content.Should().Contain("SQL injection");
    }

    [Test]
    public async Task CreateCredential_WithoutAuthentication_ShouldReturnUnauthorized()
    {
        // Arrange
        var client = _factory.CreateClient();
        var credentialDto = new CredentialDto
        {
            ServiceName = "Test Service",
            Username = "test@example.com",
            Password = "password123",
            ServiceUrl = "https://test.com"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/credentials", credentialDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task GetCredentials_WithAuthentication_ShouldReturnUserCredentials()
    {
        // Arrange
        var client = _factory.CreateClient();
        var token = await GetAuthTokenAsync(client);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token!);

        // Create a credentialirst
        var credentialDto = new CredentialDto
        {
            ServiceName = "TestService",
            Username = "test@example.com",
            Password = "password123",
            ServiceUrl = "https://test.com"
        };
        await client.PostAsJsonAsync("/api/credentials", credentialDto);

        // Act
        var response = await client.GetAsync("/api/credentials");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var result = await response.Content.ReadFromJsonAsync<List<CredentialDto>>();
        result.Should().NotBeNull();
        result.Should().HaveCountGreaterThan(0);
    }

    [Test]
    public async Task GetCredential_ByIdWithOwnership_ShouldSucceed()
    {
        // Arrange
        var client = _factory.CreateClient();
        var token = await GetAuthTokenAsync(client);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var credentialDto = new CredentialDto
        {
            ServiceName = "TestService",
            Username = "test@example.com",
            Password = "password123",
            ServiceUrl = "https://test.com"
        };
        var createResponse = await client.PostAsJsonAsync("/api/credentials", credentialDto);
        var created = await createResponse.Content.ReadFromJsonAsync<CredentialDto>();

        // Act
        var response = await client.GetAsync($"/api/credentials/{created!.Id}");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var result = await response.Content.ReadFromJsonAsync<CredentialDto>();
        result.Should().NotBeNull();
        result!.Id.Should().Be(created.Id);
    }

    [Test]
    public async Task UpdateCredential_WithValidData_ShouldSucceed()
    {
        // Arrange
        var client = _factory.CreateClient();
        var token = await GetAuthTokenAsync(client);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token!);

        // Create credential
        var credentialDto = new CredentialDto
        {
            ServiceName = "OriginalService",
            Username = "original@example.com",
            Password = "password123",
            ServiceUrl = "https://original.com"
        };
        var createResponse = await client.PostAsJsonAsync("/api/credentials", credentialDto);
        var created = await createResponse.Content.ReadFromJsonAsync<CredentialDto>();

        // Update credential
        var updatedDto = new CredentialDto
        {
            ServiceName = "UpdatedService",
            Username = "updated@example.com",
            Password = "newpassword123",
            ServiceUrl = "https://updated.com",
            Notes = "Updated notes"
        };

        // Act
        var response = await client.PutAsJsonAsync($"/api/credentials/{created!.Id}", updatedDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Test]
    public async Task DeleteCredential_WithOwnership_ShouldSucceed()
    {
        // Arrange
        var client = _factory.CreateClient();
        var token = await GetAuthTokenAsync(client);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token!);

        // Create credential
        var credentialDto = new CredentialDto
        {
            ServiceName = "ToDelete",
            Username = "delete@example.com",
            Password = "password123",
            ServiceUrl = "https://delete.com"
        };
        var createResponse = await client.PostAsJsonAsync("/api/credentials", credentialDto);
        var created = await createResponse.Content.ReadFromJsonAsync<CredentialDto>();

        // Act
        var response = await client.DeleteAsync($"/api/credentials/{created!.Id}");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify it's deleted
        var getResponse = await client.GetAsync($"/api/credentials/{created.Id}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Test]
    public async Task CreateCredential_WithInvalidUrl_ShouldReject()
    {
        // Arrange
        var client = _factory.CreateClient();
        var token = await GetAuthTokenAsync(client);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var credentialDto = new CredentialDto
        {
            ServiceName = "TestService",
            Username = "test@example.com",
            Password = "password123",
            ServiceUrl = "not-a-valid-url",
            Notes = "Test"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/credentials", credentialDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var content = await response.Content.ReadAsStringAsync();
        content.Should().Contain("URL");
    }

    [Test]
    public async Task CreateCredential_WithoutRequiredFields_ShouldReject()
    {
        // Arrange
        var client = _factory.CreateClient();
        var token = await GetAuthTokenAsync(client);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var credentialDto = new CredentialDto
        {
            ServiceName = "TestService",
            Username = "test@example.com",
            Password = "", // Empty password
            ServiceUrl = "https://test.com"
        };

        // Act
        var response = await client.PostAsJsonAsync("/api/credentials", credentialDto);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Test]
    public async Task Credentials_ShouldBeIsolatedPerUser()
    {
        // Arrange
        var client1 = _factory.CreateClient();
        var client2 = _factory.CreateClient();

        var token1 = await GetAuthTokenAsync(client1);
        var token2 = await GetAuthTokenAsync(client2);

        client1.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token1!);
        client2.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token2!);

        // User 1 creates credential
        var credentialDto = new CredentialDto
        {
            ServiceName = "User1Service",
            Username = "user1@example.com",
            Password = "password123",
            ServiceUrl = "https://user1.com"
        };
        await client1.PostAsJsonAsync("/api/credentials", credentialDto);

        // Act - User 2 tries to get all credentials
        var response = await client2.GetAsync("/api/credentials");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var credentials = await response.Content.ReadFromJsonAsync<List<CredentialDto>>();
        credentials.Should().NotBeNull();
        credentials.Should().NotContain(c => c.ServiceName == "User1Service",
            "User 2 should not see User 1's credentials");
    }
}
