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
                Description = "Add or replace a named SSL certificate on a Progress Kemp LoadMaster using its API. Virtual Services using the certificate pick up the new one automatically.",
                ProviderParameters = new List<ProviderParameter>
                {
                    new ProviderParameter{ Key="lm_address", Name="LoadMaster Address", IsRequired=true, IsCredential=false, Type= OptionType.String, Description="Management address, e.g. https://192.168.1.10 or https://lm.example.com:8443" },
                    new ProviderParameter{ Key="cert_name", Name="Certificate Name", IsRequired=true, IsCredential=false, Type= OptionType.String, Description="Name of the certificate on the LoadMaster, e.g. www.example.com. An existing certificate with this name is replaced." },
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

                // the list only avoids adding intermediates again, so the certificate is still deployed if the LoadMaster cannot provide it
                var existingIntermediates = new List<string>();
                try
                {
                    existingIntermediates = await client.ListNames("listintermediate", cancellationToken);
                }
                catch (LoadMasterApiException exp)
                {
                    var msg = $"Kemp LoadMaster: could not list the intermediate certificates on the LoadMaster, so those in the certificate chain will be added without checking if they exist: {exp.Message}";
                    log?.Warning(msg);
                    results.Add(new ActionResult(msg, true) { IsWarning = true });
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
                    if (missingIntermediates.RemoveAll(i => i.Thumbprint == thumbprint) > 0)
                    {
                        log?.Debug("{Prefix}: intermediate certificate {Thumbprint:l} is already stored as '{Name:l}'", LogPrefix, thumbprint, name);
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

                    results.Add(new ActionResult(preview.ToString(), true));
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

        private static (string AddressText, Uri Address, string CertName, bool AllowInvalidTls) GetSettings(DeploymentTaskExecutionParams execParams)
        {
            var parameters = execParams.Settings.Parameters;
            var addressText = parameters.FirstOrDefault(c => c.Key == "lm_address")?.Value?.Trim();
            var certName = parameters.FirstOrDefault(c => c.Key == "cert_name")?.Value?.Trim();
            _ = bool.TryParse(parameters.FirstOrDefault(c => c.Key == "allow_invalid_tls")?.Value, out var allowInvalidTls);

            return (addressText, NetworkDevice.ParseAddress(addressText), certName, allowInvalidTls);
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
