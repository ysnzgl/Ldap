using Microsoft.AspNetCore.Identity.Data;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/[controller]")]
public sealed class AuthController : ControllerBase
{
    private readonly LdapAuthService _ldap;

    public AuthController(LdapAuthService ldap) => _ldap = ldap;

    /// <summary>LDAP ile kullanýcý-þifre doðrula.</summary>
    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequest req, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password))
            return BadRequest(new { error = "username ve password zorunlu" });

        var result = await _ldap.TryAuthenticateAsync(req.Username, req.Password, ct);
        if (!result.Success) return Unauthorized();

        return Ok(new
        {
            authenticated = true,
            dn = result.DistinguishedName,
            groups = result.Groups
        });
    }
}
