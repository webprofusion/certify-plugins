using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using Certify.Models.Config;
using Certify.Providers.Deployment.Core.Shared;

namespace Certify.Providers.DeploymentTasks
{
    /// <summary>
    /// Deploys a certificate to a Progress Kemp LoadMaster using the LoadMaster RESTful API (/access).
    /// The certificate is added (or replaced in place, keeping Virtual Service assignments) under a fixed name,
    /// and any intermediate certificates missing from the LoadMaster's intermediate store are added first.
    /// Optionally the certificate is then unassigned and reassigned on the Virtual Services using it.
    /// </summary>
    public class KempLoadMaster : IDeploymentTaskProvider
    {
        public static DeploymentProviderDefinition Definition { get; }
        public DeploymentProviderDefinition GetDefinition(DeploymentProviderDefinition currentDefinition = null) => (currentDefinition ?? Definition);

        private const string LogPrefix = "Kemp LoadMaster";
        private const int MaxResponseDetailLength = 400;

        // certificate names on the LoadMaster may only use these characters, and must not contain API parameter names
        private static readonly Regex ValidCertName = new Regex("^[A-Za-z0-9._-]{1,128}$", RegexOptions.Compiled);
        private static readonly string[] ReservedCertNameWords = { "ident", "cfile", "kfile", "ffile", "replace", "password" };

        // names this task gives intermediates end with the certificate's SHA-1 thumbprint
        private static readonly Regex NamedByThumbprint = new Regex("-[0-9a-f]{40}$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

        static KempLoadMaster()
        {
            Definition = new DeploymentProviderDefinition
            {
                Id = "Certify.Providers.DeploymentTasks.KempLoadMaster",
                Title = "Deploy to Kemp LoadMaster",
                ProviderCategoryId = DeploymentTaskProviderCategories.LoadBalancers,
                Icon = "progress",
                IsExperimental = false,
                UsageType = DeploymentProviderUsage.PostRequest,
                SupportedContexts = DeploymentContextType.ExternalCredential,
                ExternalCredentialType = CredentialTypes.KempLoadMaster,
                RequiresManagementHub = true,
                Description = "Add or replace a named SSL certificate on a Progress Kemp LoadMaster using its API. Virtual Services using the certificate keep using it.",
                ProviderParameters = new List<ProviderParameter>
                {
                    new ProviderParameter{ Key="lm_address", Name="LoadMaster Address", IsRequired=true, IsCredential=false, Type= OptionType.String, Description="Management address, e.g. https://192.168.1.10 or https://lm.example.com:8443" },
                    new ProviderParameter{ Key="cert_name", Name="Certificate Name", IsRequired=true, IsCredential=false, Type= OptionType.String, Description="Name of the certificate on the LoadMaster, e.g. www.example.com. An existing certificate with this name is replaced." },
                    new ProviderParameter{ Key="reassign_virtual_services", Name="Reassign After Replacing", IsRequired=false, IsCredential=false, Type= OptionType.Boolean, Value="false", Description="After replacing the certificate, unassign and reassign it on each Virtual Service using it. Enable this if Virtual Services keep serving the previous certificate after a renewal." },
                    new ProviderParameter{ Key="allow_invalid_tls", Name="Allow Untrusted LoadMaster Certificate", IsRequired=false, IsCredential=false, Type= OptionType.Boolean, Value="false", Description="Connect even if the LoadMaster management certificate is not trusted (e.g. the default self-signed certificate)." },
                }
            };
        }

        public async Task<List<ActionResult>> Execute(DeploymentTaskExecutionParams execParams)
        {
            var results = await Validate(execParams);
            if (execParams.IsPreviewOnly || results.Any(r => !r.IsSuccess))
            {
                return results;
            }

            return await Deploy(execParams, apply: true);
        }

        /// <summary>
        /// Check the task settings. In preview, also sign in to the LoadMaster and report what deploying would change.
        /// </summary>
        public async Task<List<ActionResult>> Validate(DeploymentTaskExecutionParams execParams)
        {
            var results = new List<ActionResult>();
            var settings = GetSettings(execParams);

            NetworkDevice.ValidateAddress(settings.AddressText, "LoadMaster Address", results);

            if (string.IsNullOrWhiteSpace(settings.CertName))
            {
                results.Add(new ActionResult("Certificate Name is required.", false));
            }
            else if (!ValidCertName.IsMatch(settings.CertName))
            {
                results.Add(new ActionResult("Certificate Name may only contain letters, numbers, '.', '-' and '_'.", false));
            }
            else if (ReservedCertNameWords.Any(w => settings.CertName.Contains(w, StringComparison.OrdinalIgnoreCase)))
            {
                results.Add(new ActionResult($"Certificate Name cannot contain any of the words the LoadMaster reserves: {string.Join(", ", ReservedCertNameWords)}.", false));
            }

            if (SignIn.FromCredentials(execParams.Credentials) == null)
            {
                results.Add(new ActionResult("A Kemp LoadMaster API credential with an API key, or a username and password, is required.", false));
            }

            if (execParams.IsPreviewOnly && !results.Any(r => !r.IsSuccess))
            {
                results.AddRange(await Deploy(execParams, apply: false));
            }

            return results;
        }

        /// <summary>
        /// Sign in, compare the certificate and its intermediates with what the LoadMaster has, then (if applying) add or replace them
        /// and reassign the certificate on its Virtual Services if the settings ask for that
        /// </summary>
        private static async Task<List<ActionResult>> Deploy(DeploymentTaskExecutionParams execParams, bool apply)
        {
            var results = new List<ActionResult>();
            var settings = GetSettings(execParams);
            var log = execParams.Log;
            var cancellationToken = execParams.CancellationToken;

            var certificate = await NetworkDevice.LoadCertificate(execParams);
            if (!certificate.IsSuccess)
            {
                results.Add(new ActionResult(certificate.Message, false));
                return results;
            }

            var hasCertificate = certificate.Result != null;
            log?.Debug("{Prefix}: {Mode:l} to {Address:l}, certificate name '{CertName:l}', allow untrusted LoadMaster certificate: {AllowInvalidTls}",
                LogPrefix, apply ? "deploying" : "previewing", settings.Address, settings.CertName, settings.AllowInvalidTls);
            NetworkDevice.LogCertificate(log, LogPrefix, certificate.Result);

            if (!hasCertificate && apply)
            {
                results.Add(new ActionResult("No certificate to deploy.", false));
                return results;
            }

            var certAndKeyPem = hasCertificate ? certificate.Result.KeyPem + certificate.Result.CertPem : null;
            var intermediates = (certificate.Result?.Intermediates ?? new List<DeviceCaCertificate>())
                .Select(i => (Name: IntermediateName(i), i.Thumbprint, i.Subject, i.Pem))
                .ToList();

            var signIn = SignIn.FromCredentials(execParams.Credentials);
            using var client = new LoadMasterClient(settings.Address, signIn, settings.AllowInvalidTls, log);

            try
            {
                log?.Debug("{Prefix}: signing in using {SignIn:l}", LogPrefix, signIn.Description);
                var existingCerts = await client.ListNames("listcert", cancellationToken);

                // the list only avoids adding intermediates again, so the certificate is still deployed if the LoadMaster cannot provide it.
                // Some LoadMaster versions cannot list the store while it holds an intermediate with an ECDSA key, so each intermediate is then
                // looked for under the name this task gives it. That is only a warning if one is not found, as it could be stored under another name.
                var existingIntermediates = new List<string>();
                try
                {
                    existingIntermediates = await client.ListNames("listintermediate", cancellationToken);
                }
                catch (LoadMasterApiException exp)
                {
                    foreach (var intermediate in intermediates)
                    {
                        if (string.Equals(await client.ReadIntermediateThumbprint(intermediate.Name, cancellationToken), intermediate.Thumbprint, StringComparison.OrdinalIgnoreCase))
                        {
                            existingIntermediates.Add(intermediate.Name);
                        }
                    }

                    if (existingIntermediates.Count == intermediates.Count)
                    {
                        var msg = $"Kemp LoadMaster: could not list the intermediate certificates on the LoadMaster, but found those in the certificate chain by name: {exp.Message}";
                        log?.Information(msg);
                        results.Add(new ActionResult(msg, true));
                    }
                    else
                    {
                        var msg = $"Kemp LoadMaster: could not list the intermediate certificates on the LoadMaster, so those in the certificate chain are only checked for under the names this task gives them: {exp.Message}";
                        log?.Warning(msg);
                        results.Add(new ActionResult(msg, true) { IsWarning = true });
                    }
                }

                var replace = existingCerts.Contains(settings.CertName, StringComparer.OrdinalIgnoreCase);

                // an intermediate is present if a name ends with its thumbprint, as this task names them. Otherwise the certificates stored under
                // other names are compared with it, so one the LoadMaster or an administrator added is not added again.
                var missingIntermediates = intermediates.Where(i => !existingIntermediates.Any(n => n.EndsWith("-" + i.Thumbprint, StringComparison.OrdinalIgnoreCase))).ToList();

                foreach (var name in existingIntermediates.Where(n => !NamedByThumbprint.IsMatch(n)))
                {
                    if (!missingIntermediates.Any())
                    {
                        break;
                    }

                    var thumbprint = await client.ReadIntermediateThumbprint(name, cancellationToken);
                    if (missingIntermediates.RemoveAll(i => string.Equals(i.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase)) > 0)
                    {
                        log?.Debug("{Prefix}: intermediate certificate {Thumbprint:l} is already stored as '{Name:l}'", LogPrefix, thumbprint, name);
                    }
                }

                // Virtual Services are only read to reassign a replaced certificate. A failure is reported after the certificate is deployed.
                var toReassign = new List<VirtualService>();
                string virtualServicesError = null;

                if (settings.Reassign && replace)
                {
                    try
                    {
                        var virtualServices = await client.ListVirtualServices(cancellationToken);
                        toReassign = virtualServices.Where(vs => vs.Certificates.Contains(settings.CertName, StringComparer.OrdinalIgnoreCase)).ToList();

                        log?.Debug("{Prefix}: found {Count} Virtual Services, to reassign the certificate on: {Reassign:l}", LogPrefix, virtualServices.Count,
                            toReassign.Any() ? string.Join(", ", toReassign.Select(vs => vs.Label)) : "none");
                    }
                    catch (LoadMasterApiException exp)
                    {
                        virtualServicesError = $"Kemp LoadMaster: could not list the Virtual Services on the LoadMaster to reassign the certificate: {exp.Message}";
                    }
                }

                log?.Debug("{Prefix}: found {Count} certificates, '{CertName:l}' {Decision:l}", LogPrefix, existingCerts.Count, settings.CertName, replace ? "exists and will be replaced" : "not found and will be added");
                log?.Debug("{Prefix}: found {Count} intermediate certificates, to add: {Missing:l}", LogPrefix, existingIntermediates.Count,
                    missingIntermediates.Any() ? string.Join(", ", missingIntermediates.Select(i => $"'{i.Subject}' ({i.Name})")) : "none");

                if (!apply)
                {
                    var preview = new StringBuilder($"Signed in to LoadMaster {settings.Address} using {signIn.Description}. ");

                    if (!hasCertificate)
                    {
                        preview.Append($"No certificate has been issued yet; certificate '{settings.CertName}' {(replace ? "exists and would be replaced" : "would be added")}.");
                    }
                    else
                    {
                        preview.Append(replace ? $"Would replace certificate '{settings.CertName}'" : $"Would add new certificate '{settings.CertName}'");

                        if (missingIntermediates.Any())
                        {
                            preview.Append($" and add {missingIntermediates.Count} intermediate certificate(s): {string.Join(", ", missingIntermediates.Select(i => i.Subject))}");
                        }

                        preview.Append('.');
                    }

                    if (toReassign.Any())
                    {
                        preview.Append($" Would unassign and reassign it on Virtual Service{(toReassign.Count == 1 ? "" : "s")} {string.Join(", ", toReassign.Select(vs => vs.Label))}.");
                    }

                    results.Add(new ActionResult(preview.ToString(), true));

                    if (virtualServicesError != null)
                    {
                        results.Add(new ActionResult(virtualServicesError, false));
                    }

                    return results;
                }

                // add intermediates first so the chain is complete as soon as the certificate changes
                foreach (var intermediate in missingIntermediates)
                {
                    log?.Information($"Kemp LoadMaster: adding intermediate certificate {intermediate.Subject} as '{intermediate.Name}'");

                    var addIntermediate = await client.Post("addintermediate", new Dictionary<string, string> { { "cert", intermediate.Name } }, intermediate.Pem, cancellationToken);

                    log?.Debug("{Prefix}: adding intermediate certificate '{Name:l}' {Outcome:l}", LogPrefix, intermediate.Name, addIntermediate.IsSuccess ? "succeeded" : "failed: " + addIntermediate.Message);
                    if (!addIntermediate.IsSuccess)
                    {
                        // the LoadMaster may still have the intermediate, so this does not stop the certificate update
                        var msg = $"Kemp LoadMaster: could not add intermediate certificate {intermediate.Subject}: {addIntermediate.Message}";
                        log?.Warning(msg);
                        results.Add(new ActionResult(msg, true) { IsWarning = true });
                    }
                }

                log?.Information($"Kemp LoadMaster: {(replace ? "replacing" : "adding")} certificate '{settings.CertName}' on {settings.Address}");

                var addCert = await client.Post("addcert", new Dictionary<string, string> { { "cert", settings.CertName }, { "replace", replace ? "1" : "0" } }, certAndKeyPem, cancellationToken);

                log?.Debug("{Prefix}: {Action:l} certificate '{CertName:l}' {Outcome:l}", LogPrefix, replace ? "replacing" : "adding", settings.CertName, addCert.IsSuccess ? "succeeded" : "failed: " + addCert.Message);
                if (!addCert.IsSuccess)
                {
                    results.Add(new ActionResult($"Kemp LoadMaster: failed to {(replace ? "replace" : "add")} certificate '{settings.CertName}': {addCert.Message}", false));
                    return results;
                }

                results.Add(new ActionResult($"Kemp LoadMaster: certificate '{settings.CertName}' {(replace ? "replaced" : "added")}. {(replace ? "" : "Assign it to the required Virtual Services on the LoadMaster.")}".Trim(), true));

                if (virtualServicesError != null)
                {
                    log?.Debug("{Prefix}: {Error:l}", LogPrefix, virtualServicesError);
                    results.Add(new ActionResult(virtualServicesError, false));
                }

                foreach (var vs in toReassign)
                {
                    // cancelling stops before the next Virtual Service. One which is started is finished, so it is not left without the certificate.
                    cancellationToken.ThrowIfCancellationRequested();

                    log?.Information($"Kemp LoadMaster: reassigning certificate '{settings.CertName}' on Virtual Service {vs.Label}");

                    var unassign = await client.SetVirtualServiceCertificates(vs, vs.Certificates.Where(c => !string.Equals(c, settings.CertName, StringComparison.OrdinalIgnoreCase)), null);
                    if (!unassign.IsSuccess)
                    {
                        results.Add(new ActionResult($"Kemp LoadMaster: could not unassign certificate '{settings.CertName}' from Virtual Service {vs.Label} to reassign it: {unassign.Message}", false));
                        continue;
                    }

                    // the Virtual Service is without the certificate until this succeeds, so it is tried twice
                    var reassign = await client.SetVirtualServiceCertificates(vs, vs.Certificates, settings.CertName);
                    if (!reassign.IsSuccess)
                    {
                        reassign = await client.SetVirtualServiceCertificates(vs, vs.Certificates, settings.CertName);
                    }

                    results.Add(reassign.IsSuccess
                        ? new ActionResult($"Kemp LoadMaster: certificate '{settings.CertName}' reassigned on Virtual Service {vs.Label}.", true)
                        : new ActionResult($"Kemp LoadMaster: certificate '{settings.CertName}' was unassigned from Virtual Service {vs.Label} and could not be reassigned: {reassign.Message}. Assign it to the Virtual Service on the LoadMaster.", false));
                }

                return results;
            }
            catch (LoadMasterApiException exp)
            {
                log?.Debug("{Prefix}: {Error:l}", LogPrefix, exp.Message);
                results.Add(new ActionResult($"Kemp LoadMaster: {exp.Message}", false));
                return results;
            }
            catch (HttpRequestException exp)
            {
                log?.Debug("{Prefix}: could not connect to {Address:l}: {Error:l}", LogPrefix, settings.Address, DebugLog.Describe(exp));
                results.Add(new ActionResult($"Kemp LoadMaster: could not connect to {settings.Address}: {exp.Message}" + NetworkDevice.ConnectionFailureHint(settings.AllowInvalidTls, "Allow Untrusted LoadMaster Certificate"), false));
                return results;
            }
            catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                log?.Debug("{Prefix}: request to {Address:l} timed out", LogPrefix, settings.Address);
                results.Add(new ActionResult($"Kemp LoadMaster: request to {settings.Address} timed out.", false));
                return results;
            }
        }

        /// <summary>
        /// The name an intermediate is added under, e.g. certify-R11-{thumbprint}: its common name so it can be recognised in the LoadMaster's list,
        /// and its thumbprint so each certificate has one name. Without a usable common name this is certify-ca-{thumbprint}.
        /// </summary>
        private static string IntermediateName(DeviceCaCertificate intermediate)
        {
            var label = Regex.Replace(intermediate.Subject ?? "", "[^A-Za-z0-9._]+", "-").Trim('-');
            if (label.Length > 64)
            {
                label = label[..64].TrimEnd('-');
            }

            if (label.Length == 0 || ReservedCertNameWords.Any(w => label.Contains(w, StringComparison.OrdinalIgnoreCase)))
            {
                label = "ca";
            }

            return $"certify-{label}-{intermediate.Thumbprint}";
        }

        private static (string AddressText, Uri Address, string CertName, bool AllowInvalidTls, bool Reassign) GetSettings(DeploymentTaskExecutionParams execParams)
        {
            var parameters = execParams.Settings.Parameters;
            var addressText = parameters.FirstOrDefault(c => c.Key == "lm_address")?.Value?.Trim();
            var certName = parameters.FirstOrDefault(c => c.Key == "cert_name")?.Value?.Trim();
            _ = bool.TryParse(parameters.FirstOrDefault(c => c.Key == "allow_invalid_tls")?.Value, out var allowInvalidTls);
            _ = bool.TryParse(parameters.FirstOrDefault(c => c.Key == "reassign_virtual_services")?.Value, out var reassign);

            return (addressText, NetworkDevice.ParseAddress(addressText), certName, allowInvalidTls, reassign);
        }

        /// <summary>
        /// A Virtual Service as listvs reports it: Name is its Service Name (NickName), which may be empty or shared with others, and Certificates
        /// the names of those assigned to it
        /// </summary>
        private sealed record VirtualService(string Index, string Name, string Address, string Port, List<string> Certificates)
        {
            public string Label => string.IsNullOrEmpty(Name) ? $"{Address}:{Port}" : $"'{Name}' ({Address}:{Port})";
        }

        /// <summary>
        /// How to sign in to the LoadMaster API: an API key if the credential has one, otherwise basic authentication with username and password
        /// </summary>
        private sealed class SignIn
        {
            public string ApiKey { get; private init; }
            public string Username { get; private init; }
            public string Password { get; private init; }

            public bool UsesApiKey => ApiKey != null;
            public string Description => UsesApiKey ? "an API key" : $"user '{Username}'";

            public static SignIn FromCredentials(Dictionary<string, string> credentials)
            {
                string value(string key) => credentials != null && credentials.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v.Trim() : null;

                if (value("api_key") is string apiKey)
                {
                    return new SignIn { ApiKey = apiKey };
                }

                if (value("username") is string username && credentials.TryGetValue("password", out var password) && !string.IsNullOrEmpty(password))
                {
                    return new SignIn { Username = username, Password = password };
                }

                return null;
            }
        }

        private sealed class LoadMasterApiException : Exception
        {
            public LoadMasterApiException(string message) : base(message) { }
        }

        /// <summary>
        /// Minimal client for the LoadMaster RESTful API (/access/{command}), which returns XML: &lt;Response stat="200" code="ok"&gt;...
        /// </summary>
        private sealed class LoadMasterClient : IDisposable
        {
            private readonly HttpClient _http;
            private readonly SignIn _signIn;
            private readonly Certify.Models.Providers.ILog _log;
            private bool _hasValidResponse;

            public LoadMasterClient(Uri address, SignIn signIn, bool allowInvalidTls, Certify.Models.Providers.ILog log)
            {
                _signIn = signIn;
                _log = log;

                // the API key goes in the apikey query parameter, which the request log masks
                _http = NetworkDevice.CreateHttpClient(new Uri(address.GetLeftPart(UriPartial.Authority) + "/access/"), allowInvalidTls, log: log, logPrefix: LogPrefix);

                if (!signIn.UsesApiKey)
                {
                    _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{signIn.Username}:{signIn.Password}")));
                }
            }

            public async Task<List<string>> ListNames(string command, CancellationToken cancellationToken)
            {
                using var response = await _http.GetAsync(GetRequestUri(command, null), cancellationToken);
                var result = await ReadResult(command, response);

                if (!result.IsSuccess)
                {
                    throw new LoadMasterApiException(result.Message);
                }

                // <Success><Data><cert><name>example</name>...</cert>...</Data></Success>
                return result.Xml?.Descendants("cert").Select(c => c.Element("name")?.Value).Where(n => !string.IsNullOrEmpty(n)).ToList() ?? new List<string>();
            }

            /// <summary>
            /// The SHA-1 thumbprint (lower case hex) of a stored intermediate certificate, or null if the LoadMaster does not return a certificate for it
            /// </summary>
            public async Task<string> ReadIntermediateThumbprint(string name, CancellationToken cancellationToken)
            {
                try
                {
                    using var response = await _http.GetAsync(GetRequestUri("readintermediate", new Dictionary<string, string> { { "cert", name } }), cancellationToken);
                    var result = await ReadResult("readintermediate", response);

                    // <Success><Data><certificate>-----BEGIN CERTIFICATE-----...</certificate></Data></Success>
                    var pem = result.Xml?.Descendants("certificate").FirstOrDefault()?.Value;
                    if (!result.IsSuccess || string.IsNullOrWhiteSpace(pem))
                    {
                        return null;
                    }

                    using var certificate = X509Certificate2.CreateFromPem(pem);
                    return certificate.Thumbprint.ToLowerInvariant();
                }
                catch (Exception exp) when (exp is LoadMasterApiException || exp is CryptographicException)
                {
                    _log?.Debug("{Prefix}: could not read intermediate certificate '{Name:l}': {Error:l}", LogPrefix, name, exp.Message);
                    return null;
                }
            }

            public async Task<List<VirtualService>> ListVirtualServices(CancellationToken cancellationToken)
            {
                using var response = await _http.GetAsync(GetRequestUri("listvs", null), cancellationToken);
                var result = await ReadResult("listvs", response);

                if (!result.IsSuccess)
                {
                    throw new LoadMasterApiException(result.Message);
                }

                // <Success><Data><VS><Index>1</Index><VSAddress>10.0.0.1</VSAddress><VSPort>443</VSPort><NickName>Web</NickName><CertFile>one two</CertFile>...</VS>...</Data></Success>
                return result.Xml?.Descendants("VS")
                    .Where(vs => !string.IsNullOrEmpty(vs.Element("Index")?.Value))
                    .Select(vs => new VirtualService(vs.Element("Index").Value, vs.Element("NickName")?.Value?.Trim(), vs.Element("VSAddress")?.Value, vs.Element("VSPort")?.Value, CertificateNames(vs.Element("CertFile")?.Value)))
                    .ToList() ?? new List<VirtualService>();
            }

            /// <summary>
            /// Set the full list of certificates assigned to a Virtual Service. Failures to reach the LoadMaster are returned rather than thrown, so the
            /// other Virtual Services are still updated. If mustInclude is set, the Virtual Service the LoadMaster returns has to list that certificate.
            /// The request cannot be cancelled and ends at the client's timeout, as stopping part way through reassigning leaves a Virtual Service
            /// without its certificate.
            /// </summary>
            public async Task<(bool IsSuccess, string Message)> SetVirtualServiceCertificates(VirtualService virtualService, IEnumerable<string> certificates, string mustInclude)
            {
                try
                {
                    var query = new Dictionary<string, string> { { "vs", virtualService.Index }, { "CertFile", string.Join(" ", certificates) } };
                    using var response = await _http.GetAsync(GetRequestUri("modvs", query), CancellationToken.None);
                    var result = await ReadResult("modvs", response);

                    _log?.Debug("{Prefix}: setting the certificates of Virtual Service {Label:l} (index {Index:l}) to '{Certificates:l}' {Outcome:l}", LogPrefix, virtualService.Label, virtualService.Index,
                        query["CertFile"], result.IsSuccess ? "succeeded" : "failed: " + result.Message);

                    if (!result.IsSuccess)
                    {
                        return (false, result.Message);
                    }

                    // modvs can succeed without applying a setting, so the Virtual Service it returns is checked:
                    // <Success><Data><Index>1</Index>...<CertFile>one two</CertFile>...</Data></Success>
                    var updated = result.Xml?.Root?.Element("Success")?.Element("Data");
                    if (mustInclude != null && updated?.Element("Index") != null && !CertificateNames(updated.Element("CertFile")?.Value).Contains(mustInclude, StringComparer.OrdinalIgnoreCase))
                    {
                        return (false, "the LoadMaster did not apply the change");
                    }

                    return (true, result.Message);
                }
                catch (Exception exp) when (exp is LoadMasterApiException || exp is HttpRequestException || exp is TaskCanceledException)
                {
                    _log?.Debug("{Prefix}: could not set the certificates of Virtual Service {Label:l}: {Error:l}", LogPrefix, virtualService.Label, exp.Message);
                    return (false, exp is TaskCanceledException ? "the request timed out" : exp.Message);
                }
            }

            private static List<string> CertificateNames(string certFile) => (certFile ?? "").Split((char[])null, StringSplitOptions.RemoveEmptyEntries).ToList();

            public async Task<(bool IsSuccess, string Message, XDocument Xml)> Post(string command, Dictionary<string, string> query, string body, CancellationToken cancellationToken)
            {
                using var content = new ByteArrayContent(Encoding.ASCII.GetBytes(body));
                using var response = await _http.PostAsync(GetRequestUri(command, query), content, cancellationToken);

                return await ReadResult(command, response);
            }

            /// <summary>
            /// The classic API takes the API key as the apikey query parameter
            /// </summary>
            private string GetRequestUri(string command, Dictionary<string, string> query)
            {
                var parameters = new List<KeyValuePair<string, string>>();
                if (_signIn.UsesApiKey)
                {
                    parameters.Add(new KeyValuePair<string, string>("apikey", _signIn.ApiKey));
                }

                parameters.AddRange(query ?? new Dictionary<string, string>());

                return parameters.Any() ? command + "?" + string.Join("&", parameters.Select(q => $"{Uri.EscapeDataString(q.Key)}={Uri.EscapeDataString(q.Value)}")) : command;
            }

            private async Task<(bool IsSuccess, string Message, XDocument Xml)> ReadResult(string command, HttpResponseMessage response)
            {
                var body = await response.Content.ReadAsStringAsync();

                // a command which fails on the LoadMaster can write its error output and headers ahead of the XML (e.g. openssl errors for a stored
                // certificate it cannot read), so the response is read from where the XML starts and the text before it is reported as detail
                var xmlStart = body.IndexOf("<?xml", StringComparison.Ordinal);
                if (xmlStart < 0)
                {
                    xmlStart = body.IndexOf("<Response", StringComparison.Ordinal);
                }

                var detail = Summarize(xmlStart > 0 ? body[..xmlStart] : "");

                XDocument xml = null;
                try
                {
                    xml = XDocument.Parse(xmlStart > 0 ? body[xmlStart..] : body);
                }
                catch (System.Xml.XmlException exp)
                {
                    // not an API response, e.g. the address is not a LoadMaster or the API interface is disabled
                    _log?.Debug("{Prefix}: response to '{Command:l}' is not XML ({ContentType:l}, {Length} characters, {Error:l}): {Body:l}", LogPrefix, command,
                        response.Content.Headers.ContentType?.ToString() ?? "no content type", body.Length, exp.Message, Summarize(body));
                }

                var root = xml?.Root;
                var error = root?.Element("Error")?.Value?.Trim();

                if (detail.Length > 0)
                {
                    _log?.Debug("{Prefix}: response to '{Command:l}' has output before the XML: {Detail:l}", LogPrefix, command, detail);
                    error = string.IsNullOrEmpty(error) ? detail : $"{error} ({detail})";
                }

                if (response.StatusCode == HttpStatusCode.Unauthorized || response.StatusCode == HttpStatusCode.Forbidden)
                {
                    var check = _signIn.UsesApiKey ? "the API key" : "the username and password";
                    throw new LoadMasterApiException($"access denied ({(int)response.StatusCode}{(string.IsNullOrEmpty(error) ? "" : ": " + error)}). Check {check}, that the user can manage certificates, and that the API interface is enabled (Certificates & Security > Remote Access).");
                }

                if (root == null || root.Name.LocalName != "Response")
                {
                    var received = Summarize(body);
                    var hint = _hasValidResponse ? "" : " Check the LoadMaster Address and that the API interface is enabled (Certificates & Security > Remote Access).";
                    throw new LoadMasterApiException($"unexpected response to '{command}' (HTTP {(int)response.StatusCode}).{hint}"
                        + (received.Length > 0 ? $" Response: {received}" : ""));
                }

                _hasValidResponse = true;

                if (string.Equals((string)root.Attribute("code"), "ok", StringComparison.OrdinalIgnoreCase))
                {
                    return (true, root.Element("Success")?.Value, xml);
                }

                _log?.Debug("{Prefix}: '{Command:l}' returned stat {Stat:l}, code {Code:l}: {Error:l}", LogPrefix, command,
                    (string)root.Attribute("stat") ?? "(none)", (string)root.Attribute("code") ?? "(none)", string.IsNullOrWhiteSpace(error) ? "(no error message)" : error);
                return (false, string.IsNullOrWhiteSpace(error) ? $"'{command}' failed (HTTP {(int)response.StatusCode})" : error, xml);
            }

            /// <summary>
            /// Response text on one line for a message or the log, without the headers a failed command writes into the body, shortened if long
            /// </summary>
            private string Summarize(string text)
            {
                var lines = text.Split('\n').Select(l => l.Trim())
                    .Where(l => l.Length > 0 && !l.StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase) && !l.StartsWith("Status:", StringComparison.OrdinalIgnoreCase));

                var summary = string.Join(" ", lines);
                if (_signIn.UsesApiKey)
                {
                    summary = summary
                        .Replace(Uri.EscapeDataString(_signIn.ApiKey), "***", StringComparison.Ordinal)
                        .Replace(_signIn.ApiKey, "***", StringComparison.Ordinal);
                }

                return summary.Length > MaxResponseDetailLength ? summary[..MaxResponseDetailLength] + "..." : summary;
            }

            public void Dispose() => _http.Dispose();
        }
    }
}
