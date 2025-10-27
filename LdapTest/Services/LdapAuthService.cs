using System.DirectoryServices.Protocols;
using System.Net;
using LdapTest;
using LdapTest.Models;
using Microsoft.Extensions.Options;

public sealed class LdapAuthService
{
    private readonly LdapOptions _opt;

    public LdapAuthService(IOptions<LdapOptions> options) => _opt = options.Value;

    public async Task<AuthResult> TryAuthenticateAsync(string username, string password, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
            return AuthResult.Fail();

        using var conn = BuildConnection();

        // 1) (Opsiyonel) servis hesabıyla bind + kullanıcıyı ara
        LdapEntry? userEntry = null;
        if (!string.IsNullOrWhiteSpace(_opt.BindUserDn) && !string.IsNullOrWhiteSpace(_opt.BindPassword))
        {
            try
            {
                conn.Bind(new NetworkCredential(_opt.BindUserDn, _opt.BindPassword));
            }
            catch (LdapException ex)
            {
                // TODO: logger.LogError(ex, "Service bind failed: {Msg}", ex.ServerErrorMessage);
                return AuthResult.Fail();
            }

            userEntry = SearchUser(conn, username);
            if (userEntry is null)
                return AuthResult.Fail();
        }

        // 2) Kullanıcı kimliği için aday listesi oluştur (AD vs OpenLDAP)
        var candidates = BuildBindCandidates(username, password, userEntry);

        // 3) Kullanıcı bind denemeleri (sıralı)
        foreach (var cred in candidates)
        {
            try
            {               
                await Task.Run(() => conn.Bind(cred), ct);             
                var dn = userEntry?.DistinguishedName ?? ResolveDnAfterBind(conn, username);
                var groups = TryGetGroups(conn, username);
                return AuthResult.Ok(dn, groups);
            }
            catch (LdapException ex) when (ex.ErrorCode == 49)
            {
                // Alt kod log'lanabilir: ex.ServerErrorMessage (data 52e/775/…)
                continue;
            }
            catch (Exception)
            {
                continue;
            }
        }
        return AuthResult.Fail();
    }


    private LdapConnection BuildConnection()
    {
        var id = new LdapDirectoryIdentifier(_opt.Host, _opt.Port, true, false);
        var conn = new LdapConnection(id)
        {
            AuthType = _opt.AuthType,
            Timeout = TimeSpan.FromSeconds(_opt.TimeoutSeconds)
        };

        conn.SessionOptions.ProtocolVersion = 3;
        conn.SessionOptions.SecureSocketLayer = _opt.UseLdaps;           // 636 için true
        conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;

        if (_opt.UseLdaps || _opt.UseStartTls)
        {
            conn.SessionOptions.VerifyServerCertificate += (_, cert) =>
            {
                if (_opt.ValidateCertificates) return cert is { } && cert.GetRawCertData().Length > 0;
                return true;
            };
        }

        if (_opt.UseStartTls && !_opt.UseLdaps)
        {
            try { conn.SessionOptions.StartTransportLayerSecurity(null); }
            catch { /* StartTLS başarısızsa fail etme; bind sırasında anlaşılır */ }
        }

        return conn;
    }

    private LdapEntry? SearchUser(LdapConnection conn, string username)
    {
        if (string.IsNullOrWhiteSpace(_opt.BaseDn))
            return null;

        var filter = string.Format(_opt.UserFilter ?? "(sAMAccountName={0})", username);
        var req = new SearchRequest(
            _opt.BaseDn!,
            filter,
            SearchScope.Subtree,
            "distinguishedName",
            "userPrincipalName",
            "sAMAccountName",
            _opt.GroupAttribute ?? "memberOf"
        )
        {
            SizeLimit = 5,
            TimeLimit = TimeSpan.FromSeconds(5)
        };

        try
        {
            var resp = (SearchResponse)conn.SendRequest(req);
            return resp.Entries.Count > 0 ? new LdapEntry(resp.Entries[0]) : null;
        }
        catch
        {
            return null;
        }
    }

    private string[] TryGetGroups(LdapConnection conn, string username)
    {
        if (string.IsNullOrWhiteSpace(_opt.BaseDn))
            return Array.Empty<string>();

        try
        {
            var filter = string.Format(_opt.UserFilter ?? "(sAMAccountName={0})", username);
            var req = new SearchRequest(
                _opt.BaseDn!,
                filter,
                SearchScope.Subtree,
                _opt.GroupAttribute ?? "memberOf"
            )
            {
                SizeLimit = 2,
                TimeLimit = TimeSpan.FromSeconds(5)
            };

            var resp = (SearchResponse)conn.SendRequest(req);
            if (resp.Entries.Count == 0) return Array.Empty<string>();

            var entry = resp.Entries[0];
            var attrName = _opt.GroupAttribute ?? "memberOf";
            if (!entry.Attributes.Contains(attrName))
                return Array.Empty<string>();

            var attr = entry.Attributes[attrName];
            return attr.GetValues(typeof(string)).Cast<string>().ToArray();
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    private string? ResolveDnAfterBind(LdapConnection conn, string username)
    {
        var entry = SearchUser(conn, username);
        return entry?.DistinguishedName;
    }

    private IEnumerable<NetworkCredential> BuildBindCandidates(string username, string password, LdapEntry? entry)
    {

        if (_opt.AuthType == AuthType.Basic)
        {
            var dn = entry?.DistinguishedName;
            if (!string.IsNullOrWhiteSpace(dn))
                yield return new NetworkCredential(dn, password);
            else
            {
                var id = string.Format(_opt.BindDnFormat ?? "{0}", username);
                yield return new NetworkCredential(id, password);
            }
            yield break;
        }

        // AD: Negotiate → UPN / DOMAIN\sam / fallback sırası
        // 1) Entry geldiyse UPN varsa onu dene
        var upn = entry?.UserPrincipalName;
        if (!string.IsNullOrWhiteSpace(upn))
            yield return new NetworkCredential(upn, password);

        // 2) NetBIOS DOMAIN\sam
        if (!string.IsNullOrWhiteSpace(_opt.NetbiosDomain) && !string.IsNullOrWhiteSpace(entry?.SamAccountName))
            yield return new NetworkCredential($"{_opt.NetbiosDomain}\\{entry!.SamAccountName}", password);

        // 3) App config UPN suffix ile (username çıplak geldiyse)
        if (!string.IsNullOrWhiteSpace(_opt.UpnSuffix))
            yield return new NetworkCredential($"{username}@{_opt.UpnSuffix}", password);

        // 4) Fallback: BindDnFormat
        if (!string.IsNullOrWhiteSpace(_opt.BindDnFormat))
        {
            var id = string.Format(_opt.BindDnFormat!, username);
            yield return new NetworkCredential(id, password);
        }

        // 5) Son çare: Kullanıcının yazdığı hal (user@domain veya DOMAIN\user olabilir)
        yield return new NetworkCredential(username, password);
    }

    // Basit bir entry adapter
    private sealed class LdapEntry
    {
        public string DistinguishedName { get; }
        public string? UserPrincipalName { get; }
        public string? SamAccountName { get; }

        public LdapEntry(SearchResultEntry e)
        {
            DistinguishedName = e.DistinguishedName;
            UserPrincipalName = e.Attributes["userPrincipalName"]?.GetValues(typeof(string))?.Cast<string>().FirstOrDefault();
            SamAccountName = e.Attributes["sAMAccountName"]?.GetValues(typeof(string))?.Cast<string>().FirstOrDefault();
        }
    }
}
