using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Certify.Models;
using Certify.Models.Config;
using Certify.Providers.Deployment.Core.Shared;
using Certify.Shared.Core.Utils.PKI;
using Plugin.DeploymentTasks.Shared;
using SimpleImpersonation;

namespace Certify.Providers.DeploymentTasks
{
    // For formats see: https://serverfault.com/questions/9708/what-is-a-pem-file-and-how-does-it-differ-from-other-openssl-generated-key-file
    public class CertificateExport : IDeploymentTaskProvider
    {
        public static DeploymentProviderDefinition Definition { get; }
        public DeploymentProviderDefinition GetDefinition(DeploymentProviderDefinition currentDefinition = null) => (currentDefinition ?? Definition);

        static private Dictionary<string, string> ExportTypes = new Dictionary<string, string> {
            {"pemcrt", "PEM - Primary Certificate (e.g. .crt)" },
            {"pemchain", "PEM - Intermediate Certificate Chain + Root CA Cert (e.g. .chain)" },
            {"pemintermediates", "PEM - Intermediate Certificate Chain (e.g. .pem)" },
            {"pemkey", "PEM - Private Key (e.g. .key)" },
            {"pemfullnokey", "PEM - Full Certificate Chain (Excluding Key)" },
            {"pemfull", "PEM - Full Certificate Chain (Including Key)" },
            {"pemcrtpartialchain", "PEM - Primary Certificate + Intermediate Certificate Chain (e.g. .crt)" },
            {"pfxfull", "PFX (PKCS#12), Full certificate including private key" }
        };

        /// <summary>
        /// Export types which include the private key, so can be protected by the optional export password
        /// </summary>
        static private readonly string[] PrivateKeyExportTypes = ["pfxfull", "pemkey", "pemfull"];

        static CertificateExport()
        {
            var optionsList = string.Join(";", ExportTypes.Select(e => e.Key + "=" + e.Value));

            Definition = new DeploymentProviderDefinition
            {
                Id = "Certify.Providers.DeploymentTasks.CertificateExport",
                Title = "Export Certificate",
                ProviderCategoryId = DeploymentTaskProviderCategories.Files,
                Icon = "file-export",
                IsExperimental = false,
                UsageType = DeploymentProviderUsage.PostRequest,
                SupportedContexts = DeploymentContextType.LocalAsService | DeploymentContextType.LocalAsUser | DeploymentContextType.WindowsNetwork | DeploymentContextType.SSH,
                SupportsRemoteTarget = true,
                Description = "Deploy latest certificate to a file (locally or remote)",
                ProviderParameters =

                    new List<ProviderParameter> {
                        new ProviderParameter { Key = "path", Name = "Destination File Path", IsRequired = true, IsCredential = false, Description="output file, e.g. C:\\CertifyCerts\\mycert.ext" },
                        new ProviderParameter { Key = "type", Name = "Export As", IsRequired = true, IsCredential = false, Value = "pfxfull", Type=OptionType.Select, OptionsList = optionsList },
                        new ProviderParameter { Key = "strict", Name = "Strict Export", IsRequired = false, IsCredential = false, Type=OptionType.Boolean, Description="If enabled, only export intermediate certificates from the built PFX file, do not include certificates resolved from the local certificate store", Value = "false" },
                        ExportPassword.GetParameter(dependsOnKey: "type", dependsOnValues: PrivateKeyExportTypes),
                        }
            };
        }

        public Task<List<ActionResult>> Validate(DeploymentTaskExecutionParams execParams)
        {
            return Validate(execParams, specificPath: null, specificType: null);
        }

        public Task<List<ActionResult>> Validate(DeploymentTaskExecutionParams execParams, string specificPath = null, string specificType = null)
        {
            var results = new List<ActionResult> { };

            var settings = execParams?.Settings;

            if (settings == null)
            {
                results.Add(new ActionResult { IsSuccess = false, Message = "Deployment settings are missing." });
                return Task.FromResult(results);
            }

            var destPath = specificPath?.Trim() ?? settings.Parameters?.FirstOrDefault(c => c?.Key == "path")?.Value?.Trim();

            if (string.IsNullOrWhiteSpace(destPath))
            {
                results.Add(new ActionResult { IsSuccess = false, Message = "A destination file path is required for certificate export." });
                return Task.FromResult(results);
            }

            if (settings.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_LOCAL || settings.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_LOCAL_AS_USER)
            {
                //
            }
            else if (settings.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_WINDOWS)
            {
                //if windows network and paths are not UNC, fail validation

                if (string.IsNullOrWhiteSpace(destPath) || !destPath.StartsWith("\\\\"))
                {
                    results.Add(new ActionResult { IsSuccess = false, Message = "UNC Path (e.g. \\\\SERVERNAME\\Share) is expected for Windows Network resource paths" });
                }
            }

            return Task.FromResult(results);
        }

        public async Task<List<ActionResult>> Execute(DeploymentTaskExecutionParams execParams)
        {
            return await Execute(execParams, specificPath: null, specificType: null);
        }

        public async Task<List<ActionResult>> Execute(
               DeploymentTaskExecutionParams execParams,
               string specificPath = null,
               string specificType = null
            )
        {
            var definition = execParams.Definition;

            if (definition == null)
            {
                definition = CertificateExport.Definition;
            }

            var results = await Validate(execParams, specificPath, specificType);

            var managedCert = ManagedCertificate.GetManagedCertificate(execParams.Subject);

            if (string.IsNullOrEmpty(managedCert.CertificatePath) || !File.Exists(managedCert.CertificatePath))
            {
                results.Add(new ActionResult("Source certificate file is not present. Export cannot continue.", false));
            }

            if (results.Any())
            {
                // failed validation
                return results;
            }

            try
            {

                var settings = execParams.Settings;
                var log = execParams.Log;

                // prepare collection of files in the required formats

                // copy files to the required destination (local, UNC or SFTP)

                var pfxData = File.ReadAllBytes(managedCert.CertificatePath);

                // prepare list of files to copy

                var destPath = specificPath?.Trim() ?? settings.Parameters.FirstOrDefault(c => c.Key == "path")?.Value?.Trim();

                if (string.IsNullOrEmpty(destPath))
                {
                    return new List<ActionResult> { new ActionResult("Empty export file path provided. Cannot perform export", false) };
                }

                var exportType = specificType?.Trim() ?? settings.Parameters.FirstOrDefault(c => c.Key == "type")?.Value.Trim();

                var strictExport = false;
                var strictParam = settings.Parameters.FirstOrDefault(c => c.Key == "strict")?.Value?.Trim();
                if (!string.IsNullOrWhiteSpace(strictParam) && bool.TryParse(strictParam, out var strictVal))
                {
                    strictExport = strictVal;
                }

                var files = new Dictionary<string, byte[]>();

                // optional new password to protect the exported private key, only applies to export types which include the key
                string exportPwd = null;

                if (PrivateKeyExportTypes.Contains(exportType))
                {
                    var newPwd = await ExportPassword.GetNewPassword(execParams);
                    if (!newPwd.IsSuccess)
                    {
                        results.Add(newPwd);
                        return results;
                    }

                    exportPwd = newPwd.Result;
                }

                var certPwd = "";

                // if credential used for private key, check if we can decrypt that (unless we are exporting PFX as-is, which is just a file copy)
                if (exportType != "pfxfull" || exportPwd != null)
                {
                    var sourcePwd = await ExportPassword.GetCertificatePassword(execParams, managedCert);
                    if (!sourcePwd.IsSuccess)
                    {
                        results.Add(sourcePwd);
                        return results;
                    }

                    certPwd = sourcePwd.Result;
                }

                if (exportType == "pfxfull")
                {
                    files.Add(destPath, exportPwd != null ? CertUtils.GetPfxWithNewPassword(pfxData, certPwd, exportPwd, execParams.Context?.UseModernPFXAlgs == true) : pfxData);
                }
                else if (exportType == "pemkey")
                {
                    files.Add(destPath, CertUtils.GetCertComponentsAsPEMBytes(pfxData, certPwd, ExportFlags.PrivateKey, strictExport, exportPwd));
                }
                else if (exportType == "pemchain")
                {
                    files.Add(destPath, CertUtils.GetCertComponentsAsPEMBytes(pfxData, certPwd, ExportFlags.IntermediateCertificates | ExportFlags.RootCertificate, strictExport));
                }
                else if (exportType == "pemintermediates")
                {
                    files.Add(destPath, CertUtils.GetCertComponentsAsPEMBytes(pfxData, certPwd, ExportFlags.IntermediateCertificates, strictExport));
                }
                else if (exportType == "pemcrt")
                {
                    files.Add(destPath, CertUtils.GetCertComponentsAsPEMBytes(pfxData, certPwd, ExportFlags.EndEntityCertificate, strictExport));
                }
                else if (exportType == "pemcrtpartialchain")
                {
                    files.Add(destPath, CertUtils.GetCertComponentsAsPEMBytes(pfxData, certPwd, ExportFlags.EndEntityCertificate | ExportFlags.IntermediateCertificates, strictExport));
                }
                else if (exportType == "pemfull")
                {
                    files.Add(destPath, CertUtils.GetCertComponentsAsPEMBytes(pfxData, certPwd, ExportFlags.PrivateKey | ExportFlags.EndEntityCertificate | ExportFlags.IntermediateCertificates | ExportFlags.RootCertificate, strictExport, exportPwd));
                }
                else if (exportType == "pemfullnokey")
                {
                    files.Add(destPath, CertUtils.GetCertComponentsAsPEMBytes(pfxData, certPwd, ExportFlags.EndEntityCertificate | ExportFlags.IntermediateCertificates | ExportFlags.RootCertificate, strictExport));
                }

                if (!files.Any())
                {
                    results.Add(new ActionResult($"Export - no files where selected for export or export could not be applied for source certificate.", false));
                    return results;
                }

                // copy to destination

                var copiedOk = false;
                var msg = "";
                if (settings.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_SSH)
                {
                    // sftp file copy
                    var sshConfig = SshClient.GetConnectionConfig(settings, execParams.Credentials);

                    var sftp = new SftpClient(sshConfig);
                    var remotePath = destPath;

                    if (execParams.IsPreviewOnly)
                    {
                        var step = $"{definition.Title}: (Preview) would copy file via sftp to {remotePath} on host {sshConfig.Host}:{sshConfig.Port}";
                        msg += step + "\r\n";
                        log.Information(msg);
                    }
                    else
                    {
                        // copy via sftp
                        copiedOk = sftp.CopyLocalToRemote(files, log);

                        if (copiedOk)
                        {
                            log.Information($"{definition.Title}: copied file via sftp to {remotePath} on host {sshConfig.Host}:{sshConfig.Port}");
                        }
                        else
                        {
                            // file copy failed, abort
                            return new List<ActionResult>{
                            new ActionResult { IsSuccess = false, Message = "Export failed due to connection or file copy failure. Check log for more information."}
                        };
                        }
                    }
                }
                else if (settings.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_WINDOWS || settings.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_LOCAL_AS_USER || settings.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_LOCAL)
                {
                    // windows remote file copy

                    UserCredentials windowsCredentials = null;
                    if (execParams.Credentials != null && execParams.Credentials.Count > 0)
                    {
                        try
                        {
                            windowsCredentials = Helpers.GetWindowsCredentials(execParams.Credentials);
                        }
                        catch
                        {
                            var err = "Task using Windows Credentials requires a valid username and password.";
                            log.Error(err);

                            return new List<ActionResult>{
                                new ActionResult { IsSuccess = false, Message = err }
                            };
                        }
                    }

                    var _client = new WindowsNetworkFileClient(windowsCredentials);
                    if (execParams.IsPreviewOnly)
                    {
                        var step = $"{definition.Title}: (Preview) file copy to {destPath}";
                        msg += step + " \r\n";
                    }
                    else
                    {
                        var step = $"{definition.Title}: Copying file to {destPath}";
                        msg += step + " \r\n";
                        log.Information(step);

                        var copyResults = _client.CopyLocalToRemote(log, files);

                        results.AddRange(copyResults);
                    }
                }
                else
                {
                    // nothing was copied, which must not pass as a completed export
                    var err = $"{definition.Title}: the task's target type [{settings.ChallengeProvider}] is not one this task can export to, so nothing was exported. Edit the task and select where it runs.";
                    log?.Error(err);
                    results.Add(new ActionResult(err, false));
                }
            }
            catch (Exception exp)
            {
                results.Add(new ActionResult($"Export failed with error: {exp}", false));
            }

            return await Task.FromResult(results);
        }
    }
}
