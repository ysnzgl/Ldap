namespace LdapTest.Models
{
    public sealed record AuthResult(bool Success, string? DistinguishedName, string[] Groups)
    {
        public static AuthResult Ok(string? dn, string[] groups) => new(true, dn, groups);
        public static AuthResult Fail() => new(false, null, Array.Empty<string>());
    }

}
