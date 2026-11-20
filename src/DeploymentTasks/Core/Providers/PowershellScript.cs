using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Certify.Management;
using Certify.Models;
using Certify.Models.Config;
using Plugin.DeploymentTasks.Shared;

namespace Certify.Providers.DeploymentTasks
{
    public class PowershellScript : IDeploymentTaskProvider
    {
        public static DeploymentProviderDefinition Definition { get; }
        public DeploymentProviderDefinition GetDefinition(DeploymentProviderDefinition currentDefinition) => (currentDefinition ?? Definition);

        static PowershellScript()
        {
            Definition = new DeploymentProviderDefinition
            {
                Id = "Certify.Providers.DeploymentTasks.Powershell",
                Title = "Run Powershell Script",
                ProviderCategoryId = DeploymentTaskProviderCategories.Automation,
                Icon = "powershell",
                IsExperimental = false,
                UsageType = DeploymentProviderUsage.Any,
                SupportedContexts = DeploymentContextType.LocalAsService | DeploymentContextType.LocalAsUser | DeploymentContextType.WindowsNetwork,
                SupportsRemoteTarget = false,
                Description = "Run a Powershell script",
                ProviderParameters = new System.Collections.Generic.List<ProviderParameter>
                {
                    new() { Key="scriptpath", Name="Program/Script", IsRequired=true, IsCredential=false, Description="Command to run, may require a full path"  },
                    new() { Key="inputresult", Name="Pass Result as First Arg", IsRequired=false, IsCredential=false, Type= OptionType.Boolean, Value="true"  },
                    new() { Key="logontype", Name="Impersonation LogonType", IsRequired=false, IsCredential=false, Type= OptionType.Select, Value="network", OptionsList=Helpers.LogonTypeOptions  },
                    new() { Key="impersonationmode", Name="Impersonation Mode", IsRequired=false, IsCredential=false, Type= OptionType.Select, Value=PowerShellImpersonationMode.Default.ToString(), OptionsList=Helpers.PowerShellImpersonationModeOptions, Description="Full Impersonation starts PowerShell as the selected Windows user and requires Windows credentials. Full Impersonation With Profile also loads the target user's profile and environment." },
                    new() { Key="executionmode", Name="Execution Mode", IsRequired=false, IsCredential=false, Type= OptionType.Select, Value=PowerShellManager.GetDefaultExecutionMode().ToString(), OptionsList=Helpers.PowerShellExecutionModeOptions, Description="Automatic uses in-process PowerShell on Linux/macOS and a system PowerShell process on Windows by default." },
                    new() { Key="args", Name="Arguments (optional)", IsRequired=false, IsCredential=false, Description="optional arguments in the form arg1=value;arg2=value"  },
                    new() { Key="timeout", Name="Script Timeout Mins.", IsRequired=false, IsCredential=false, Description="optional number of minutes to wait for the script before timeout."  },
                    new() { Key="reportwarnings", Name="Report Script Warnings", IsRequired=false, IsCredential=false, Type= OptionType.Boolean, Value="false", Description="If enabled, the task completes with a warning when the script writes a PowerShell warning (e.g. Write-Warning)."  }
                }
            };
        }

        /// <summary>
        /// Execute a local powershell script
        /// </summary>
        /// <param name="log"></param>
        /// <param name="managedCert"></param>
        /// <param name="settings"></param>
        /// <param name="credentials"></param>
        /// <param name="isPreviewOnly"></param>
        /// <returns></returns>
        public async Task<List<ActionResult>> Execute(DeploymentTaskExecutionParams execParams)
        {
            var results = new List<ActionResult>();

            var certRequest = execParams.Subject as CertificateRequestResult;

            var command = NormalizeScriptPath(execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "scriptpath")?.Value);
            var args = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "args")?.Value;

            var inputResultAsArgument = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "inputresult")?.Value;

            var timeoutMinutes = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "timeout")?.Value;

            int.TryParse(timeoutMinutes, out var timeout);

            if (timeout < 1 || timeout > 120)
            {
                timeout = 5;
            }

            var parameters = new Dictionary<string, object>();
            if (inputResultAsArgument?.Trim()?.ToLower() == "true")
            {
                parameters.Add("result", certRequest);
            }

            foreach (var arg in ParseArguments(args))
            {
                parameters.Add(arg.Key, arg.Value);
            }

            execParams.Log?.Information("Executing command via PowerShell");

            var logonType = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "logontype")?.Value ?? null;
            var executionMode = PowerShellManager.GetDefaultExecutionMode();

            var executionModeValue = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "executionmode")?.Value;
            if (!string.IsNullOrWhiteSpace(executionModeValue) && !PowerShellManager.TryParseExecutionMode(executionModeValue, out executionMode))
            {
                executionMode = PowerShellManager.GetDefaultExecutionMode();
            }

            var launchNewProcess = false;
            var launchNewProcessValue = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "newprocess")?.Value;
            if (!string.IsNullOrWhiteSpace(launchNewProcessValue))
            {
                bool.TryParse(launchNewProcessValue, out launchNewProcess);
            }

            var impersonationMode = PowerShellImpersonationMode.Default;
            var impersonationModeValue = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "impersonationmode")?.Value;
            if (!string.IsNullOrWhiteSpace(impersonationModeValue) && !System.Enum.TryParse(impersonationModeValue, ignoreCase: true, out impersonationMode))
            {
                impersonationMode = PowerShellImpersonationMode.Default;
            }

            var loadUserProfile = impersonationMode == PowerShellImpersonationMode.FullWithProfile;

            bool.TryParse(execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "reportwarnings")?.Value, out var reportWarnings);

            // if running as local/default service user no credentials are provided for user impersonation
            var credentials = execParams.Settings.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_LOCAL ? null : execParams.Credentials;

            var result = await PowerShellManager.RunScript(new PowerShellScriptSettings
            {
                PowerShellExecutionPolicy = execParams.Context.PowershellExecutionPolicy,
                ScriptFile = command,
                Parameters = parameters,
                Credentials = credentials,
                LogonType = logonType,
                TimeoutMinutes = timeout,
                LaunchNewProcess = launchNewProcess,
                ExecutionMode = executionMode,
                ImpersonationMode = impersonationMode,
                LoadUserProfile = loadUserProfile,
                ReportWarnings = reportWarnings
            });

            results.Add(result);

            return results;
        }

        private string NormalizeScriptPath(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return value;
            }

            value = value.Trim();

            if ((value.StartsWith("\"") && value.EndsWith("\"")) || (value.StartsWith("'") && value.EndsWith("'")))
            {
                value = value.Substring(1, value.Length - 2).Trim();
            }

            return value;
        }

        /// <summary>
        /// Parse arguments in the form arg1=value;arg2=value, where \; \= and \ escape a literal ; = or \
        /// </summary>
        public static List<KeyValuePair<string, string>> ParseArguments(string args)
        {
            var parsed = new List<KeyValuePair<string, string>>();

            if (string.IsNullOrEmpty(args))
            {
                return parsed;
            }

            args = SubstituteEscapedCharacters(args);

            foreach (var o in args.Split(';'))
            {
                if (!string.IsNullOrEmpty(o))
                {
                    var keyValuePair = o.Split(new[] { '=' }, 2);

                    var key = RestoreEscapedCharacters(keyValuePair[0]).Trim();
                    var val = keyValuePair.Length == 1 ? "" : RestoreEscapedCharacters(keyValuePair[1]).Trim();

                    parsed.Add(new KeyValuePair<string, string>(key, val));
                }
            }

            return parsed;
        }

        /// <summary>
        /// Before parsing arguments, allow for escaped characters
        /// </summary>
        /// <param name="args"></param>
        /// <returns></returns>
        private static string SubstituteEscapedCharacters(string args)
        {
            // substitute escaped \ first, so that \; is a literal \ followed by a separator
            args = args.Replace(@"\\", "⏫");

            // substitute escaped semicolons
            args = args.Replace(@"\;", "🏠");

            // substitute escaped =
            args = args.Replace(@"\=", "▶️");

            return args;
        }

        /// <summary>
        /// After parsing arguments, restore escaped characters
        /// </summary>
        /// <param name="args"></param>
        /// <returns></returns>
        private static string RestoreEscapedCharacters(string value)
        {
            if (value == null)
            {
                return value;
            }

            // restore escaped semicolons
            value = value.Replace("🏠", ";");

            // restore escaped =
            value = value.Replace("▶️", "=");

            // restore escaped \
            value = value.Replace("⏫", @"\");

            return value;
        }

        public async Task<List<ActionResult>> Validate(DeploymentTaskExecutionParams execParams)
        {
            var results = new List<ActionResult>();

            var path = NormalizeScriptPath(execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "scriptpath")?.Value);

            if (string.IsNullOrWhiteSpace(path))
            {
                results.Add(new ActionResult("A path to a script file is required.", false));
            }

            var args = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "args")?.Value;
            if (args != null)
            {
                if (args.Trim().StartsWith("-"))
                {
                    results.Add(new ActionResult("Arguments must be provided in the format arg1=value;arg2=value;arg3=value", false));
                }
            }

            var timeoutMinutes = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "timeout")?.Value;

            if (!string.IsNullOrEmpty(timeoutMinutes))
            {
                if (!int.TryParse(timeoutMinutes, out var timeout))
                {
                    results.Add(new ActionResult("Timeout (Minutes) value is invalid", false));
                }

                if (timeout < 1 || timeout > 120)
                {
                    results.Add(new ActionResult("Timeout (Minutes) value is out of range (1-120).", false));
                }
            }

            var executionModeValue = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "executionmode")?.Value;
            var impersonationMode = PowerShellImpersonationMode.Default;
            var impersonationModeValue = execParams.Settings.Parameters.FirstOrDefault(c => c.Key == "impersonationmode")?.Value;
            if (!string.IsNullOrWhiteSpace(impersonationModeValue) && !System.Enum.TryParse<PowerShellImpersonationMode>(impersonationModeValue, ignoreCase: true, out impersonationMode))
            {
                results.Add(new ActionResult("PowerShell impersonation mode value is invalid.", false));
            }

            if (impersonationMode == PowerShellImpersonationMode.Full || impersonationMode == PowerShellImpersonationMode.FullWithProfile)
            {
                if (!System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(System.Runtime.InteropServices.OSPlatform.Windows))
                {
                    results.Add(new ActionResult("PowerShell Full Impersonation is only supported on Windows.", false));
                }

                if (execParams.Settings.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_LOCAL || execParams.Credentials == null || !execParams.Credentials.ContainsKey("username") || !execParams.Credentials.ContainsKey("password"))
                {
                    results.Add(new ActionResult("PowerShell Full Impersonation requires stored Windows credentials.", false));
                }
            }

            return await Task.FromResult(results);
        }
    }
}
