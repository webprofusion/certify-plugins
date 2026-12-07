
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Certify.Config;
using Certify.Models;
using Certify.Models.Config;

namespace Certify.Providers.DeploymentTasks
{
    /// <summary>
    /// Apache specific version of certificate export deployment task
    /// </summary>
    public class Apache : CertificateExport, IDeploymentTaskProvider
    {
        public static new DeploymentProviderDefinition Definition { get; }
        public new DeploymentProviderDefinition GetDefinition(DeploymentProviderDefinition currentDefinition = null) => (currentDefinition ?? Definition);

        static Apache()
        {
            // https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslcertificatefile

            // SSLCertificateFile : e.g. server.crt - pem encoded certificate(s). At a minimum, the file must include an end-entity (leaf) certificate. Can include intermediates sorted from leaf to root (apache 2.4.8 and higher)
            // SSLCertificateChainFile: e.g. ca.crt - (not required if intermediates etc included in SSLCertificateFile) crt concatentated PEM format, intermediate to root CA certificate
            // SSLCertificateKeyFile : e.g. server.key - pem encoded private key

            Definition = new DeploymentProviderDefinition
            {
                Id = "Certify.Providers.DeploymentTasks.Apache",
                Title = "Deploy to Apache",
                ProviderCategoryId = DeploymentTaskProviderCategories.WebServers,
                Icon = "apache",
                Description = "Deploy latest certificate to Local or Remote Apache Server",
                IsExperimental = false,
                UsageType = DeploymentProviderUsage.PostRequest,
                SupportedContexts = DeploymentContextType.LocalAsService | DeploymentContextType.LocalAsUser | DeploymentContextType.WindowsNetwork | DeploymentContextType.SSH,
                SupportsRemoteTarget = true,
                ProviderParameters = new System.Collections.Generic.List<ProviderParameter>
                {
                     new ProviderParameter{ Key="path_cert", Name="Output filepath for cert", IsRequired=false, IsCredential=false, Description="(Optional) e.g. /somewhere/cert.pem" },
                     new ProviderParameter{ Key="path_key", Name="Output filepath for key", IsRequired=false, IsCredential=false, Description="(Optional) e.g. /somewhere/privkey.pem"  },
                     new ProviderParameter{ Key="path_fullchain", Name="Output filepath for full chain", IsRequired=false, IsCredential=false, Description="(Optional) e.g. /somewhere/fullchain.pem"  },
                     new ProviderParameter{ Key="path_chain", Name="Output filepath for CA chain", IsRequired=false, IsCredential=false, Description="(Optional) e.g. /somewhere/chain.pem"  },
                }
            };

        }

        /// <summary>
        /// Output file parameters and the export type each one writes, in export order
        /// </summary>
        private static readonly (string Key, string ExportType, string Label)[] _outputs =
        [
            ("path_cert", "pemcrt", "certificate file"),
            ("path_key", "pemkey", "key file"),
            ("path_chain", "pemintermediates", "CA chain file (intermediates)"),
            ("path_fullchain", "pemcrtpartialchain", "full chain file (excluding root)"),
        ];

        private static string GetOutputPath(DeploymentTaskConfig settings, string key)
            => settings.Parameters?.FirstOrDefault(p => p.Key == key)?.Value?.Trim();

        public new async Task<List<ActionResult>> Execute(DeploymentTaskExecutionParams execParams)
        {
            var definition = GetDefinition(execParams.Definition);

            var results = await Validate(execParams);

            if (results.Any(r => r.IsSuccess == false))
            {
                return results;
            }

            // export each file which has an output path, stopping at the first failure
            foreach (var output in _outputs)
            {
                var path = GetOutputPath(execParams.Settings, output.Key);

                if (!string.IsNullOrWhiteSpace(path))
                {
                    execParams.Log.Information($"{definition.Title}:: Exporting PEM format {output.Label}");
                    results.AddRange(await base.Execute(new DeploymentTaskExecutionParams(execParams, definition), path, output.ExportType));

                    if (results.Any(r => r.IsSuccess == false))
                    {
                        break;
                    }
                }
            }

            return results;
        }

        public new async Task<List<ActionResult>> Validate(DeploymentTaskExecutionParams execParams)
        {
            var results = new List<ActionResult>();

            var settings = execParams?.Settings;

            if (settings == null)
            {
                results.Add(new ActionResult { IsSuccess = false, Message = "Deployment settings are missing." });
                return results;
            }

            var outputs = _outputs
                .Select(o => (o.ExportType, Path: GetOutputPath(settings, o.Key)))
                .Where(o => !string.IsNullOrWhiteSpace(o.Path))
                .ToList();

            // any of the files can be left out, but there has to be something to export
            if (outputs.Count == 0)
            {
                results.Add(new ActionResult { IsSuccess = false, Message = "At least one output filepath is required." });
                return results;
            }

            foreach (var output in outputs)
            {
                results.AddRange(await base.Validate(execParams, output.Path, output.ExportType));

                if (results.Any(r => r.IsSuccess == false))
                {
                    break;
                }
            }

            return results;
        }
    }
}
