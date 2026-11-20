using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Azure.Identity;
using Azure.Security.KeyVault.Certificates;
using Certify.Models;
using Certify.Models.Config;
using Certify.Providers.DeploymentTasks;

namespace Plugin.DeploymentTasks.Azure
{

    public class AzureKeyVault : IDeploymentTaskProvider
    {
        public static DeploymentProviderDefinition Definition { get; }
        public DeploymentProviderDefinition GetDefinition(DeploymentProviderDefinition currentDefinition = null) => (currentDefinition ?? Definition);

        private readonly IdnMapping _idnMapping = new();

        static AzureKeyVault()
        {
            Definition = new DeploymentProviderDefinition
            {
                Id = "Certify.Providers.DeploymentTasks.AzureKeyVault",
                Title = "Deploy to Azure Key Vault",
                ProviderCategoryId = DeploymentTaskProviderCategories.Vaults,
                Icon = "azure",
                IsExperimental = false,
                UsageType = DeploymentProviderUsage.PostRequest,
                SupportedContexts = DeploymentContextType.ExternalCredential,
                ExternalCredentialType = "ExternalAuth.Azure.ClientSecret",
                Description = "Store a certificate in a Microsoft Azure Key Vault",
                ProviderParameters = new List<ProviderParameter>
                {
                    new() { Key="vault_uri", Name="Azure Vault Uri", IsRequired=true, IsCredential=false,  Description="e.g. https://<vault-name>.vault.azure.net/", Type= OptionType.String },
                    new() { Key="cert_name", Name="Certificate Name", IsRequired=false, IsCredential=false,  Description="(optional, alphanumeric characters 0-9a-Z or -)", Type= OptionType.String },
                    new() { Key="friendly_name", Name="PFX Friendly Name", IsRequired=false, IsCredential=false, Description="(optional) custom friendly name for the certificate in the PFX", Type= OptionType.String },
                    new() { Key="azure_service",Name="Azure Service", IsRequired=true, IsPassword=false, IsCredential=false, Value="global", OptionsList="global=Azure Cloud; china=Azure China; usgov=Azure US Government" },
                }
            };
        }

        /// <summary>
        /// Deploy current cert to Azure Key Vault
        /// </summary>
        /// <param name="log"></param>
        /// <param name="managedCert"></param>
        /// <param name="settings"></param>
        /// <param name="credentials"></param>
        /// <param name="isPreviewOnly"></param>
        /// <returns></returns>
        public async Task<List<ActionResult>> Execute(DeploymentTaskExecutionParams execParams)
        {

            var definition = GetDefinition(execParams.Definition);

            var results = await Validate(execParams);

            if (results.Any())
            {
                return results;
            }

            var managedCert = ManagedCertificate.GetManagedCertificate(execParams.Subject);

            if (string.IsNullOrEmpty(managedCert.CertificatePath))
            {
                results.Add(new ActionResult("No certificate to deploy.", false));
                return results;
            }

            var keyVaultUri = new Uri(execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "vault_uri")?.Value);

            var pfxData = File.ReadAllBytes(managedCert.CertificatePath);

            // from application user details in Azure AD
            var azureservice = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "azure_service")?.Value;

            var cred = new ClientSecretCredential(execParams.Credentials["tenantid"], execParams.Credentials["clientid"], execParams.Credentials["secret"], new ClientSecretCredentialOptions { AuthorityHost = AzureUtils.MapServiceToAuthorityHost(azureservice) });

            var client = new CertificateClient(keyVaultUri, cred);

            var customName = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "cert_name")?.Value;

            var certName = GetStringAsKeyVaultName(string.IsNullOrWhiteSpace(customName) ? managedCert.Name : customName.Trim());

            var certPwd = "";

            // get PFX password if in use
            if (!string.IsNullOrWhiteSpace(managedCert.CertificatePasswordCredentialId))
            {
                var pwdCred = await execParams.CredentialsManager.GetUnlockedCredentialsDictionary(managedCert.CertificatePasswordCredentialId);
                if (pwdCred != null)
                {
                    certPwd = pwdCred["password"];
                }
            }

            // optionally set a custom friendly name on the PFX before import
            var friendlyName = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "friendly_name")?.Value;

            if (!string.IsNullOrWhiteSpace(friendlyName))
            {
                pfxData = Certify.Management.CertificateManager.GetPfxDataWithNewFriendlyName(friendlyName, pfxData, certPwd);
            }

            var importOptions = new ImportCertificateOptions(certName, pfxData);

            if (!string.IsNullOrWhiteSpace(certPwd))
            {
                importOptions.Password = certPwd;
            }

            try
            {
                await client.ImportCertificateAsync(importOptions);

                execParams.Log.Information($"Deployed certificate [{certName}] to Azure Key Vault");

                results.Add(new ActionResult("Certificate Deployed to Azure Key Vault", true));
            }
            catch (AuthenticationFailedException exp)
            {
                execParams.Log.Error($"Azure Authentication error: {exp.InnerException?.Message ?? exp.Message} The stored credential has Directory (tenant) Id [{execParams.Credentials["tenantid"]}] and Application (client) Id [{execParams.Credentials["clientid"]}].");
                results.Add(new ActionResult("Key Vault Deployment Failed", false));
            }
            catch (Exception exp)
            {
                execParams.Log.Error($"Failed to deploy certificate [{certName}] to Azure Key Vault :{exp}");
                results.Add(new ActionResult("Key Vault Deployment Failed", false));
            }

            return results;
        }

        /// <summary>
        /// prepare version of string that is compatible with azure keyvault names
        /// https://docs.microsoft.com/en-us/rest/api/keyvault/ImportCertificate/ImportCertificate
        /// </summary>
        /// <param name="name"></param>
        /// <returns></returns>
        private string GetStringAsKeyVaultName(string name)
        {
            if (name == null)
            {
                return null;
            }

            var ascii = _idnMapping.GetAscii(name);

            // ^[0-9a-zA-Z-]+$ : alphanumeric or '-'
            ascii = ascii.Replace(".", "-");

            return ascii;
        }

        public async Task<List<ActionResult>> Validate(DeploymentTaskExecutionParams execParams)
        {
            var results = new List<ActionResult> { };

            var uri = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "vault_uri")?.Value;
            if (string.IsNullOrEmpty(uri))
            {
                results.Add(new ActionResult("Vault URI is required e.g. https://<vault-name>.vault.azure.net/", false));
            }

            var azureservice = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "azure_service")?.Value;
            if (!AzureUtils.IsSupportedAuthorityService(azureservice))
            {
                results.Add(new ActionResult($"Azure Service [{azureservice}] is not supported. Azure Germany has closed, choose Azure Cloud, Azure China or Azure US Government.", false));
            }

            var cert_name = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "cert_name")?.Value?.Trim();
            if (!string.IsNullOrEmpty(cert_name))
            {
                if (!Regex.IsMatch(cert_name, "^[0-9a-zA-Z-]+$"))
                {
                    results.Add(new ActionResult("Certificate name can only be alphanumeric.", false));
                }
            }

            return await Task.FromResult(results);
        }
    }
}
