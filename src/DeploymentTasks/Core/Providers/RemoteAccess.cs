using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Certify.Management;
using Certify.Models;
using Certify.Models.Config;
using Plugin.DeploymentTasks.Shared;

namespace Certify.Providers.DeploymentTasks
{
    public class RemoteAccess : IDeploymentTaskProvider
    {
        public static DeploymentProviderDefinition Definition { get; }
        public DeploymentProviderDefinition GetDefinition(DeploymentProviderDefinition currentDefinition = null) => (currentDefinition ?? Definition);

        private const string SCRIPT_NAME = "RemoteAccess.ps1";

        static RemoteAccess()
        {
            Definition = new DeploymentProviderDefinition
            {
                Id = "Certify.Providers.DeploymentTasks.RemoteAccess",
                Title = "Deploy to RAS (DirectAccess, VPN, SSTP VPN etc)",
                DefaultTitle = "Deploy to Remote Access Services",
                ProviderCategoryId = DeploymentTaskProviderCategories.Windows,
                Icon = "windows",
                IsExperimental = false,
                UsageType = DeploymentProviderUsage.PostRequest,
                SupportedContexts = DeploymentContextType.LocalAsService | DeploymentContextType.LocalAsUser | DeploymentContextType.WindowsNetwork,
                Description = "Deploy latest certificate to RAS using Powershell (Set-RemoteAccess)",
                ProviderParameters =
                [
                    new() { Key = "restartServices", Name = "Include Service Restart?", Type= OptionType.Boolean, IsCredential = false, Value="false" },
                    new() { Key = "logontype", Name = "Impersonation LogonType", IsRequired= false, IsCredential= false, Type= OptionType.Select, Value="interactive", OptionsList=Helpers.LogonTypeOptions }
                ]
            };
        }

        public async Task<List<ActionResult>> Execute(DeploymentTaskExecutionParams execParams)
        {

            var validation = await Validate(execParams);

            if (validation.Any())
            {
                return validation;
            }

            var script = Helpers.ReadStringResource(SCRIPT_NAME);

            var certRequest = execParams.Subject as CertificateRequestResult;

            execParams.Log?.Information("Executing command via PowerShell");

            var restartServices = execParams.Settings.Parameters.FirstOrDefault(p => p.Key == "restartServices")?.Value ?? "false";

            var parameters = new Dictionary<string, object>
            {
                { "restartServices", restartServices }
            };
            var logonType = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "logontype")?.Value ?? null;

            var scriptResult = await PowerShellManager.RunScript(new PowerShellScriptSettings
            {
                PowerShellExecutionPolicy = execParams.Context.PowershellExecutionPolicy,
                Result = certRequest,
                Parameters = parameters,
                ScriptContent = script,
                Credentials = execParams.Credentials,
                LogonType = logonType,
                ExecutionMode = PowerShellExecutionMode.Automatic
            });

            return new List<ActionResult> { scriptResult };

        }

        public async Task<List<ActionResult>> Validate(DeploymentTaskExecutionParams execParams)
        {
            var results = new List<ActionResult>();

            return await Task.FromResult(results);
        }
    }
}
