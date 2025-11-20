using NUnit.Framework;
using FluentAssertions;
using Moq;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using SafeVault.Services;
using SafeVault.Models;
using SafeVault.DTOs;
using SafeVault.Utilities;
using Microsoft.EntityFrameworkCore;
using SafeVault.Data;

namespace SafeVault.Tests.SecurityTests;

/// <summary>
/// Tests to verify authentication mechanisms are secure
/// Ensures password policies, brute force protection, and token security
/// </summary>
[TestFixture]
public class AuthenticationTests
{
    private Mock<UserManager<ApplicationUser>> _userManagerMock = null!;
    private Mock<SignInManager<ApplicationUser>> _signInManagerMock = null!;
    private Mock<IConfiguration> _configurationMock = null!;
    private Mock<ILogger<AuthService>> _loggerMock = null!;
    private Mock<ITokenService> _tokenServiceMock = null!;
    private ApplicationDbContext _context = null!;

    [SetUp]
    public void Setup()
    {
        var store = new Mock<IUserStore<ApplicationUser>>();
        _userManagerMock = new Mock<UserManager<ApplicationUser>>(
            store.Object, null!, null!, null!, null!, null!, null!, null!, null!);

        var contextAccessor = new Mock<Microsoft.AspNetCore.Http.IHttpContextAccessor>();
        var userPrincipalFactory = new Mock<IUserClaimsPrincipalFactory<ApplicationUser>>();
        _signInManagerMock = new Mock<SignInManager<ApplicationUser>>(
            _userManagerMock.Object, contextAccessor.Object, userPrincipalFactory.Object,
            null!, null!, null!, null!);

        _tokenServiceMock = new Mock<ITokenService>();
        _configurationMock = new Mock<IConfiguration>();
        _configurationMock.Setup(x => x["JwtSettings:AccessTokenExpirationMinutes"]).Returns("15");
        _loggerMock = new Mock<ILogger<AuthService>>();

        var options = new DbContextOptionsBuilder<ApplicationDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;
        _context = new ApplicationDbContext(options);
    }

    [Test]
    [TestCase("weak")]
    [TestCase("12345678")]
    [TestCase("password")]
    [TestCase("abcdefgh")]
    [TestCase("ABCDEFGH")]
    public async Task Register_ShouldRejectWeakPasswords(string weakPassword)
    {
        // Arrange
        var authService = new AuthService(
            _userManagerMock.Object,
            _signInManagerMock.Object,
            _tokenServiceMock.Object,
            _context,
            _configurationMock.Object,
            _loggerMock.Object);

        var registerDto = new RegisterDto
        {
            Email = "test@example.com",
            Password = weakPassword,
            FullName = "Test User"
        };

        // Act
        var result = await authService.RegisterAsync(registerDto);

        // Assert
        result.Success.Should().BeFalse("Weak passwords should be rejected");
        result.Message.Should().Contain("Password", "Error message should mention password requirements");
    }

    [Test]
    public async Task Register_ShouldRequireStrongPassword()
    {
        // Arrange
        var authService = new AuthService(
            _userManagerMock.Object,
            _signInManagerMock.Object,
            _tokenServiceMock.Object,
            _context,
            _configurationMock.Object,
            _loggerMock.Object);

        var strongPassword = "StrongP@ss123!";
        var registerDto = new RegisterDto
        {
            Email = "test@example.com",
            Password = strongPassword,
            FullName = "Test User"
        };

        _userManagerMock.Setup(x => x.FindByEmailAsync(It.IsAny<string>()))
            .ReturnsAsync((ApplicationUser?)null);
        _userManagerMock.Setup(x => x.CreateAsync(It.IsAny<ApplicationUser>(), strongPassword))
            .ReturnsAsync(IdentityResult.Success);
        _userManagerMock.Setup(x => x.AddToRoleAsync(It.IsAny<ApplicationUser>(), "User"))
            .ReturnsAsync(IdentityResult.Success);
        _userManagerMock.Setup(x => x.GetRolesAsync(It.IsAny<ApplicationUser>()))
            .ReturnsAsync(new List<string> { "User" });
        _tokenServiceMock.Setup(x => x.GenerateAccessToken(It.IsAny<ApplicationUser>(), It.IsAny<IList<string>>()))
            .Returns("valid_access_token");
        _tokenServiceMock.Setup(x => x.GenerateRefreshToken())
            .Returns("valid_refresh_token");

        // Act
        var result = await authService.RegisterAsync(registerDto);

        // Assert - Strong password should be accepted
        _userManagerMock.Verify(x => x.CreateAsync(It.IsAny<ApplicationUser>(), strongPassword), Times.Once);
    }

    [Test]
    public async Task Login_ShouldFailForNonExistentUser()
    {
        // Arrange
        var authService = new AuthService(
            _userManagerMock.Object,
            _signInManagerMock.Object,
            _tokenServiceMock.Object,
            _context,
            _configurationMock.Object,
            _loggerMock.Object);

        var loginDto = new LoginDto
        {
            Email = "nonexistent@example.com",
            Password = "Password123!"
        };

        _userManagerMock.Setup(x => x.FindByEmailAsync(It.IsAny<string>()))
            .ReturnsAsync((ApplicationUser?)null);

        // Act
        var result = await authService.LoginAsync(loginDto);

        // Assert
        result.Success.Should().BeFalse("Login should fail for non-existent user");
    }

    [Test]
    public async Task Login_ShouldFailForIncorrectPassword()
    {
        // Arrange
        var authService = new AuthService(
            _userManagerMock.Object,
            _signInManagerMock.Object,
            _tokenServiceMock.Object,
            _context,
            _configurationMock.Object,
            _loggerMock.Object);

        var user = new ApplicationUser
        {
            Id = "user123",
            Email = "test@example.com",
            UserName = "test@example.com",
            IsActive = true
        };

        var loginDto = new LoginDto
        {
            Email = "test@example.com",
            Password = "WrongPassword123!"
        };

        _userManagerMock.Setup(x => x.FindByEmailAsync(It.IsAny<string>()))
            .ReturnsAsync(user);
        _signInManagerMock.Setup(x => x.CheckPasswordSignInAsync(user, It.IsAny<string>(), false))
            .ReturnsAsync(Microsoft.AspNetCore.Identity.SignInResult.Failed);

        // Act
        var result = await authService.LoginAsync(loginDto);

        // Assert
        result.Success.Should().BeFalse("Login should fail with incorrect password");
    }

    [Test]
    public async Task Login_ShouldSucceedWithCorrectCredentials()
    {
        // Arrange
        var authService = new AuthService(
            _userManagerMock.Object,
            _signInManagerMock.Object,
            _tokenServiceMock.Object,
            _context,
            _configurationMock.Object,
            _loggerMock.Object);

        var user = new ApplicationUser
        {
            Id = "user123",
            Email = "test@example.com",
            UserName = "test@example.com",
            IsActive = true
        };

        var loginDto = new LoginDto
        {
            Email = "test@example.com",
            Password = "CorrectPassword123!"
        };

        _userManagerMock.Setup(x => x.FindByEmailAsync(It.IsAny<string>()))
            .ReturnsAsync(user);
        _signInManagerMock.Setup(x => x.CheckPasswordSignInAsync(user, It.IsAny<string>(), false))
            .ReturnsAsync(Microsoft.AspNetCore.Identity.SignInResult.Success);
        _userManagerMock.Setup(x => x.GetRolesAsync(user))
            .ReturnsAsync(new List<string> { "User" });
        _tokenServiceMock.Setup(x => x.GenerateAccessToken(It.IsAny<ApplicationUser>(), It.IsAny<IList<string>>()))
            .Returns("valid_access_token");
        _tokenServiceMock.Setup(x => x.GenerateRefreshToken())
            .Returns("valid_refresh_token");

        // Act
        var result = await authService.LoginAsync(loginDto);

        // Assert
        result.Success.Should().BeTrue("Login should succeed with correct credentials");
    }

    [Test]
    public async Task Login_ShouldRejectInactiveUsers()
    {
        // Arrange
        var authService = new AuthService(
            _userManagerMock.Object,
            _signInManagerMock.Object,
            _tokenServiceMock.Object,
            _context,
            _configurationMock.Object,
            _loggerMock.Object);

        var user = new ApplicationUser
        {
            Id = "user123",
            Email = "test@example.com",
            UserName = "test@example.com",
            IsActive = false // User is deactivated
        };

        var loginDto = new LoginDto
        {
            Email = "test@example.com",
            Password = "CorrectPassword123!"
        };

        _userManagerMock.Setup(x => x.FindByEmailAsync(It.IsAny<string>()))
            .ReturnsAsync(user);

        // Act
        var result = await authService.LoginAsync(loginDto);

        // Assert
        result.Success.Should().BeFalse("Inactive users should not be able to login");
    }

    [Test]
    public void PasswordValidation_ShouldRequireMinimumLength()
    {
        // Arrange
        var shortPassword = "Pass1!";

        // Act
        var isStrong = ValidationHelper.IsStrongPassword(shortPassword);

        // Assert
        isStrong.Should().BeFalse("Password less than 8 characters should be rejected");
    }

    [Test]
    public void PasswordValidation_ShouldRequireUppercase()
    {
        // Arrange
        var noUppercase = "password123!";

        // Act
        var isStrong = ValidationHelper.IsStrongPassword(noUppercase);

        // Assert
        isStrong.Should().BeFalse("Password without uppercase should be rejected");
    }

    [Test]
    public void PasswordValidation_ShouldRequireLowercase()
    {
        // Arrange
        var noLowercase = "PASSWORD123!";

        // Act
        var isStrong = ValidationHelper.IsStrongPassword(noLowercase);

        // Assert
        isStrong.Should().BeFalse("Password without lowercase should be rejected");
    }

    [Test]
    public void PasswordValidation_ShouldRequireDigit()
    {
        // Arrange
        var noDigit = "Password!@#";

        // Act
        var isStrong = ValidationHelper.IsStrongPassword(noDigit);

        // Assert
        isStrong.Should().BeFalse("Password without digit should be rejected");
    }

    [Test]
    public void PasswordValidation_ShouldRequireSpecialCharacter()
    {
        // Arrange
        var noSpecial = "Password123";

        // Act
        var isStrong = ValidationHelper.IsStrongPassword(noSpecial);

        // Assert
        isStrong.Should().BeFalse("Password without special character should be rejected");
    }

    [Test]
    [TestCase("StrongP@ss123")]
    [TestCase("MySecure#Pass1")]
    [TestCase("C0mpl3x$Pass")]
    [TestCase("Test@123Pass")]
    public void PasswordValidation_ShouldAcceptStrongPasswords(string strongPassword)
    {
        // Act
        var isStrong = ValidationHelper.IsStrongPassword(strongPassword);

        // Assert
        isStrong.Should().BeTrue($"Strong password should be accepted: {strongPassword}");
    }
}
