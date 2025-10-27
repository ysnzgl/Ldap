using System.DirectoryServices.Protocols;

namespace LdapTest
{
    public sealed class LdapOptions
    {
        public string Host { get; set; }
        public int Port { get; set; }          
        public bool UseLdaps { get; set; } = true;          
        public bool UseStartTls { get; set; } = false;

        public string? BaseDn { get; set; }

        public string? BindUserDn { get; set; }                
        public string? BindPassword { get; set; }       

        public string? UpnSuffix { get; set; }
        public string? NetbiosDomain { get; set; }
        public string? BindDnFormat { get; set; }

        // Arama ve grup
        public string? UserFilter { get; set; }
        public string? GroupAttribute { get; set; }

        // Bağlantı
        public AuthType AuthType { get; set; } = AuthType.Negotiate;
        public int TimeoutSeconds { get; set; } = 10;
        public bool ValidateCertificates { get; set; } = true;
    }

}
