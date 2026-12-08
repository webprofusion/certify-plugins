using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Certify.Models;
using Certify.Models.Config;
using Certify.Providers.Deployment.Core.Shared;

namespace Certify.Providers.DeploymentTasks
{
    /// <summary>
    /// Deploys a certificate to a FortiGate using the FortiOS REST API with an API token.
    /// FortiOS cannot replace a local certificate in place, so each deployment imports the certificate under a new name ({name}_{yyMMddHHmmss}),
    /// moves every reference to the previous certificate (admin interface, SSL VPN, virtual IPs, SSL inspection profiles etc) to it, then deletes
    /// older certificates.
    /// </summary>
    public class FortiGate : IDeploymentTaskProvider
    {
        public static DeploymentProviderDefinition Definition { get; }
        public DeploymentProviderDefinition GetDefinition(DeploymentProviderDefinition currentDefinition = null) => (currentDefinition ?? Definition);

        // local certificate names are limited to 35 characters, leaving room for the _yyMMddHHmmss suffix
        private const int MaxNameLength = 22;
        private const string LogPrefix = "FortiGate";
        private static readonly Regex ValidName = new Regex($"^[A-Za-z0-9_][A-Za-z0-9_.-]{{0,{MaxNameLength - 1}}}$", RegexOptions.Compiled);
        private static readonly Regex ValidVdom = new Regex("^[A-Za-z0-9_.-]{1,31}$", RegexOptions.Compiled);

        static FortiGate()
        {
            Definition = new DeploymentProviderDefinition
            {
                Id = "Certify.Providers.DeploymentTasks.FortiGate",
                Title = "Deploy to FortiGate",
                ProviderCategoryId = DeploymentTaskProviderCategories.Firewalls,
                Icon = "fortinet",
                IsExperimental = false,
                UsageType = DeploymentProviderUsage.PostRequest,
                SupportedContexts = DeploymentContextType.ExternalCredential,
                ExternalCredentialType = StandardAuthTypes.STANDARD_AUTH_API_TOKEN,
                RequiresManagementHub = true,
                Description = "Import the certificate to a FortiGate using the FortiOS REST API, and move everything that used the previous certificate (admin interface, SSL VPN, virtual IPs, SSL inspection profiles etc) to it.",
                ProviderParameters = new List<ProviderParameter>
                {
                    new ProviderParameter{ Key="fgt_address", Name="FortiGate Address", IsRequired=true, IsCredential=false, Type= OptionType.String, Description="Management address, e.g. https://192.168.1.99 or https://fw.example.com:10443" },
                    new ProviderParameter{ Key="cert_name", Name="Certificate Name", IsRequired=true, IsCredential=false, Type= OptionType.String, Description="Base name of the local certificate, e.g. www_example_com (up to 22 characters). Each deployment is imported as <name>_<date and time>, replacing the previous one." },
                    new ProviderParameter{ Key="vdom", Name="VDOM", IsRequired=false, IsCredential=false, Type= OptionType.String, Value="root", Description="The VDOM to import the certificate into (default: root). Use global on multi-VDOM FortiGates when updating the admin interface certificate or sharing a certificate across VDOMs." },
                    new ProviderParameter{ Key="keep_previous_cert", Name="Keep Previous Certificate", IsRequired=false, IsCredential=false, Type= OptionType.Boolean, Value="false", Description="Keep the previous deployment's certificate on the FortiGate for quick manual rollback, deleting only older ones." },
                    new ProviderParameter{ Key="allow_invalid_tls", Name="Allow Untrusted FortiGate Certificate", IsRequired=false, IsCredential=false, Type= OptionType.Boolean, Value="false", Description="Connect even if the FortiGate management certificate is not trusted (e.g. the default self-signed certificate)." },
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
        /// Check the task settings. In preview, also connect to the FortiGate and report what deploying would change.
        /// </summary>
        public async Task<List<ActionResult>> Validate(DeploymentTaskExecutionParams execParams)
        {
            var results = new List<ActionResult>();
            var settings = GetSettings(execParams);

            NetworkDevice.ValidateAddress(settings.AddressText, "FortiGate Address", results);

            if (string.IsNullOrWhiteSpace(settings.CertName))
            {
                results.Add(new ActionResult("Certificate Name is required.", false));
            }
            else if (!ValidName.IsMatch(settings.CertName))
            {
                results.Add(new ActionResult($"Certificate Name may only contain letters, numbers, '.', '-' and '_', up to {MaxNameLength} characters.", false));
            }

            if (!ValidVdom.IsMatch(settings.Vdom))
            {
                results.Add(new ActionResult("VDOM must be a VDOM name, e.g. root or global.", false));
            }

            if (string.IsNullOrWhiteSpace(GetApiToken(execParams)))
            {
                results.Add(new ActionResult("A FortiGate REST API token credential is required.", false));
            }

            if (execParams.IsPreviewOnly && !results.Any(r => !r.IsSuccess))
            {
                results.AddRange(await Deploy(execParams, apply: false));
            }

            return results;
        }

        /// <summary>
        /// Find the previous certificates and what uses them, then (if applying) import the new certificate, move the references and delete older certificates
        /// </summary>
        private async Task<List<ActionResult>> Deploy(DeploymentTaskExecutionParams execParams, bool apply)
        {
            var results = new List<ActionResult>();
            var settings = GetSettings(execParams);
            var log = execParams.Log;
            var cancellationToken = execParams.CancellationToken;
            var isGlobal = string.Equals(settings.Vdom, "global", StringComparison.OrdinalIgnoreCase);
            var scope = isGlobal ? "global" : "vdom";

            var certificate = await NetworkDevice.LoadCertificate(execParams);
            if (!certificate.IsSuccess)
            {
                results.Add(new ActionResult(certificate.Message, false));
                return results;
            }

            var cert = certificate.Result;
            log?.Debug("{Prefix}: {Mode:l} to {Address:l}, VDOM {Vdom:l} (scope {Scope:l}), certificate name '{CertName:l}', keep previous: {KeepPrevious}, allow untrusted device certificate: {AllowInvalidTls}",
                LogPrefix, apply ? "deploying" : "previewing", settings.Address, settings.Vdom, scope, settings.CertName, settings.KeepPreviousCert, settings.AllowInvalidTls);
            NetworkDevice.LogCertificate(log, LogPrefix, cert);

            if (cert == null && apply)
            {
                results.Add(new ActionResult("No certificate to deploy.", false));
                return results;
            }

            using var client = new FortiOsClient(settings.Address, GetApiToken(execParams).Trim(), settings.Vdom, settings.AllowInvalidTls, log);
            log?.Debug("{Prefix}: authenticating with the API token credential", LogPrefix);

            try
            {
                // List certificates first so invalid tokens or non-FortiOS endpoints fail on the first request.
                var available = await client.ListCertificates(cancellationToken);

                // Check HA role: refuse to deploy to a secondary unit of an HA cluster.
                if (await client.IsHaSecondaryUnit(cancellationToken))
                {
                    results.Add(new ActionResult($"FortiGate: {settings.Address} is a secondary unit in an HA cluster. Point the task at the HA cluster's primary management address instead; nothing was changed.", false));
                    return results;
                }

                // Read system/global once for both cfg-save mode and admin-server-cert checks.
                var globalSettings = await client.GetSystemGlobal(cancellationToken);
                var cfgSave = globalSettings?.CfgSave;
                if (string.Equals(cfgSave, "revert", StringComparison.OrdinalIgnoreCase))
                {
                    results.Add(new ActionResult("FortiGate: configuration save mode (cfg-save) is set to 'revert', so nothing was changed. Unsaved changes are automatically reverted by FortiOS; set cfg-save to 'automatic' (or 'manual') before automating certificate deployment.", false));
                    return results;
                }

                if (string.Equals(cfgSave, "manual", StringComparison.OrdinalIgnoreCase))
                {
                    var msg = "FortiGate: configuration save mode (cfg-save) is set to 'manual'. Changes made via the REST API may not persist across a reboot until the configuration is saved (execute cfg save).";
                    log?.Warning(msg);
                    results.Add(new ActionResult(msg, true) { IsWarning = true });
                }

                // previous deployments are named {name}_{yyMMddHHmmss}; a certificate named exactly {name} (e.g. imported by hand) is replaced too
                var previousName = new Regex($"^{Regex.Escape(settings.CertName)}(_\\d{{12}})?$");
                var (leafSha256, leafSha1) = GetCertFingerprints(cert);

                // FortiOS refuses importing the same certificate under a second name; reuse an existing local certificate if it already holds this leaf.
                var existingMatch = FindExistingCertificate(available, previousName, leafSha256, leafSha1, isGlobal);
                var previous = available
                    .Where(c => previousName.IsMatch(c.Name) && c.Source != "factory" && (existingMatch == null || !string.Equals(c.Name, existingMatch.Name, StringComparison.Ordinal)))
                    .ToList();

                log?.Debug("{Prefix}: found {Count} certificates, existing match: {Existing:l}, previous certificates to replace: {Previous:l}", LogPrefix, available.Count,
                    existingMatch?.Name ?? "none",
                    previous.Count == 0 ? "none" : string.Join(", ", previous.Select(p => $"'{p.Name}' (source {p.Source ?? "unknown"}, q_type {p.QType})")));

                var references = new List<CertificateReference>();
                foreach (var old in previous)
                {
                    var found = await client.FindReferences(old, globalSettings, cancellationToken);
                    log?.Debug("{Prefix}: '{Name:l}' is used by: {References:l}", LogPrefix, old.Name, found.Count == 0 ? "nothing" : string.Join(", ", found.Select(r => r.Description)));
                    references.AddRange(found);
                }

                var targetName = existingMatch?.Name ?? $"{settings.CertName}_{DateTime.UtcNow:yyMMddHHmmss}";
                log?.Debug("{Prefix}: target certificate name '{TargetName:l}' ({Action:l})", LogPrefix, targetName, existingMatch != null ? "reusing existing" : "importing new");

                var previewToDelete = SelectCertificatesToDelete(previous, new HashSet<string>(), settings.KeepPreviousCert);
                var previewKept = settings.KeepPreviousCert ? previous.Except(previewToDelete).ToList() : new List<LocalCertificate>();

                if (!apply)
                {
                    var preview = new StringBuilder($"Connected to FortiGate {settings.Address} (VDOM {settings.Vdom}). ");
                    if (existingMatch != null)
                    {
                        preview.Append($"Certificate is already imported as '{existingMatch.Name}'");
                        var existingRefs = await client.FindReferences(existingMatch, globalSettings, cancellationToken);
                        log?.Debug("{Prefix}: '{Name:l}' is currently used by: {References:l}", LogPrefix, existingMatch.Name,
                            existingRefs.Count == 0 ? "nothing" : string.Join(", ", existingRefs.Select(r => r.Description)));

                        if (references.Any())
                        {
                            preview.Append($", move {references.Count} reference(s) to it ({string.Join(", ", references.Select(r => r.Description))})");
                        }

                        if (existingRefs.Any())
                        {
                            preview.Append($", currently used by {existingRefs.Count} target(s) which will be updated on the next renewal ({string.Join(", ", existingRefs.Select(r => r.Description))})");
                        }
                        else if (!references.Any())
                        {
                            preview.Append(", not currently used by any settings (select it on the FortiGate where it should be used so future renewals update them automatically)");
                        }
                    }
                    else
                    {
                        preview.Append(cert == null ? "No certificate has been issued yet. Deploying would import" : "Would import");
                        preview.Append($" it as local certificate '{targetName}'");

                        if (references.Any())
                        {
                            preview.Append($", move {references.Count} reference(s) to it ({string.Join(", ", references.Select(r => r.Description))})");
                        }
                    }

                    if (previewToDelete.Any())
                    {
                        preview.Append($", then delete {string.Join(", ", previewToDelete.Select(p => $"'{p.Name}'"))}");
                    }

                    if (previewKept.Any())
                    {
                        preview.Append($", keeping {string.Join(", ", previewKept.Select(p => $"'{p.Name}'"))}");
                    }

                    preview.Append('.');
                    results.Add(new ActionResult(preview.ToString(), true));
                    return results;
                }

                if (existingMatch == null)
                {
                    // intermediates are imported as CA certificates, so the FortiGate sends the full chain even after a reboot
                    foreach (var intermediate in cert.Intermediates)
                    {
                        log?.Debug("{Prefix}: importing intermediate CA certificate '{Subject:l}' ({Thumbprint:l})", LogPrefix, intermediate.Subject, intermediate.Thumbprint);
                        var ca = await client.Monitor("vpn-certificate/ca/import", new JsonObject
                        {
                            ["import_method"] = "file",
                            ["scope"] = scope,
                            ["file_content"] = Base64(intermediate.Pem)
                        }, cancellationToken);

                        // -328: the CA certificate already exists
                        log?.Debug("{Prefix}: intermediate CA certificate '{Subject:l}' {Outcome:l}", LogPrefix, intermediate.Subject,
                            ca.IsSuccess ? "imported" : ca.ErrorCode == -328 ? "already exists" : "import failed: " + ca.Message);
                        if (!ca.IsSuccess && ca.ErrorCode != -328)
                        {
                            var msg = $"FortiGate: could not import intermediate certificate {intermediate.Subject}: {ca.Message}";
                            log?.Warning(msg);
                            results.Add(new ActionResult(msg, true) { IsWarning = true });
                        }
                    }

                    log?.Information($"FortiGate: importing certificate as '{targetName}' on {settings.Address} (scope {scope})");

                    var import = await client.Monitor("vpn-certificate/local/import", new JsonObject
                    {
                        ["type"] = "regular",
                        ["certname"] = targetName,
                        ["scope"] = scope,
                        ["file_content"] = Base64(cert.CertPem + string.Concat(cert.Intermediates.Select(i => i.Pem))),
                        ["key_file_content"] = Base64(cert.KeyPem)
                    }, cancellationToken);

                    log?.Debug("{Prefix}: import of '{TargetName:l}' {Outcome:l}", LogPrefix, targetName, import.IsSuccess ? "succeeded" : "failed: " + import.Message);
                    if (!import.IsSuccess)
                    {
                        results.Add(new ActionResult($"FortiGate: failed to import certificate '{targetName}', nothing was changed: {import.Message}", false));
                        return results;
                    }
                }
                else
                {
                    log?.Information($"FortiGate: certificate is already imported as '{targetName}' on {settings.Address}");
                }

                // the admin interface last, as changing it restarts the HTTPS service this task is connected to
                var stillUsed = new HashSet<string>();
                var movedAdminCert = false;
                foreach (var reference in references.OrderBy(r => r.IsAdminServerCert))
                {
                    log?.Information($"FortiGate: moving {reference.Description} from '{reference.Certificate}' to '{targetName}'");

                    var moved = await client.MoveReference(reference, targetName, cancellationToken);
                    log?.Debug("{Prefix}: moving {Reference:l} {Outcome:l}", LogPrefix, reference.Description, moved.IsSuccess ? "succeeded" : "failed: " + moved.Message);
                    if (moved.IsSuccess)
                    {
                        if (reference.IsAdminServerCert)
                        {
                            movedAdminCert = true;
                        }
                    }
                    else
                    {
                        stillUsed.Add(reference.Certificate);
                        var hint = reference.IsAdminServerCert && !isGlobal && moved.ErrorCode == -651
                            ? " (on multi-VDOM FortiGates, updating the admin interface certificate requires setting VDOM to 'global')"
                            : "";
                        results.Add(new ActionResult($"FortiGate: certificate '{targetName}' was {(existingMatch != null ? "reused" : "imported")}, but {reference.Description} could not be changed to use it, so it still uses '{reference.Certificate}': {moved.Message}{hint}", false));
                    }
                }

                if (stillUsed.Any())
                {
                    log?.Debug("{Prefix}: keeping previous certificates still in use: {Names:l}", LogPrefix, string.Join(", ", stillUsed.Select(n => $"'{n}'")));
                }

                var toDelete = SelectCertificatesToDelete(previous, stillUsed, settings.KeepPreviousCert);
                foreach (var old in toDelete)
                {
                    log?.Debug("{Prefix}: deleting previous certificate '{Name:l}'", LogPrefix, old.Name);
                    var deleted = await client.DeleteCertificate(old, isGlobal, retryOnConnectionReset: movedAdminCert, cancellationToken);
                    if (!deleted.IsSuccess)
                    {
                        var msg = $"FortiGate: could not delete previous certificate '{old.Name}': {deleted.Message}";
                        log?.Warning(msg);
                        results.Add(new ActionResult(msg, true) { IsWarning = true });
                    }
                }

                if (!results.Any(r => !r.IsSuccess))
                {
                    var done = new StringBuilder();
                    if (existingMatch != null && !references.Any() && !toDelete.Any())
                    {
                        done.Append($"FortiGate: certificate '{targetName}' is already imported and up to date.");
                    }
                    else
                    {
                        done.Append(existingMatch != null
                            ? $"FortiGate: reused already-imported certificate '{targetName}'"
                            : $"FortiGate: imported certificate '{targetName}'");
                        done.Append(references.Any() ? $" and moved {references.Count} reference(s) to it ({string.Join(", ", references.Select(r => r.Description))})." : ".");

                        if (existingMatch == null && !references.Any())
                        {
                            done.Append(" Nothing used the previous certificate, so select it where it should be used on the FortiGate. Later renewals move those settings automatically.");
                        }
                    }

                    results.Add(new ActionResult(done.ToString(), true));
                }

                return results;
            }
            catch (FortiOsApiException exp)
            {
                log?.Debug("{Prefix}: {Error:l}", LogPrefix, exp.Message);
                results.Add(new ActionResult($"FortiGate: {exp.Message}", false));
                return results;
            }
            catch (HttpRequestException exp)
            {
                log?.Debug("{Prefix}: could not connect to {Address:l}: {Error:l}", LogPrefix, settings.Address, DebugLog.Describe(exp));
                results.Add(new ActionResult($"FortiGate: could not connect to {settings.Address}: {exp.Message}" + NetworkDevice.ConnectionFailureHint(settings.AllowInvalidTls, "Allow Untrusted FortiGate Certificate"), false));
                return results;
            }
            catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                log?.Debug("{Prefix}: request to {Address:l} timed out", LogPrefix, settings.Address);
                results.Add(new ActionResult($"FortiGate: request to {settings.Address} timed out.", false));
                return results;
            }
        }

        private static string Base64(string pem) => Convert.ToBase64String(Encoding.ASCII.GetBytes(pem));

        private static string NormalizeHex(string value)
            => string.IsNullOrWhiteSpace(value) ? null : value.Replace(":", "").Replace(" ", "").Trim().ToLowerInvariant();

        private static (string Sha256, string Sha1) GetCertFingerprints(DeviceCertificate cert)
        {
            if (cert == null || string.IsNullOrWhiteSpace(cert.CertPem))
            {
                return (null, null);
            }

            using var x509 = X509Certificate2.CreateFromPem(cert.CertPem);
            return (x509.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant(), x509.Thumbprint.ToLowerInvariant());
        }

        private static LocalCertificate FindExistingCertificate(List<LocalCertificate> available, Regex previousName, string leafSha256, string leafSha1, bool isGlobal)
        {
            if (leafSha256 == null && leafSha1 == null)
            {
                return null;
            }

            var matching = available
                .Where(c => c.Source != "factory" && c.Fingerprint != null && (c.Fingerprint == leafSha256 || c.Fingerprint == leafSha1))
                .Where(c => !isGlobal || string.IsNullOrEmpty(c.Range) || string.Equals(c.Range, "global", StringComparison.OrdinalIgnoreCase))
                .ToList();

            return matching.FirstOrDefault(c => previousName.IsMatch(c.Name)) ?? matching.FirstOrDefault();
        }

        private static List<LocalCertificate> SelectCertificatesToDelete(List<LocalCertificate> previous, HashSet<string> stillUsed, bool keepPreviousCert)
        {
            var unused = previous
                .Where(p => !stillUsed.Contains(p.Name))
                .OrderByDescending(p => p.Name, StringComparer.Ordinal)
                .ToList();

            return keepPreviousCert ? unused.Skip(1).ToList() : unused;
        }

        public static bool IsHaSecondary(JsonNode statusBody, JsonNode haPeerBody)
        {
            var results = statusBody?["results"];
            var haMode = results?["ha_mode"]?.ToString();
            if (string.Equals(haMode, "standalone", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            var localSerial = statusBody?["serial"]?.ToString()
                ?? results?["serial"]?.ToString()
                ?? results?["serial_number"]?.ToString();

            if (string.IsNullOrWhiteSpace(localSerial) || haPeerBody?["results"] is not JsonArray peers)
            {
                return false;
            }

            foreach (var peer in peers.OfType<JsonObject>())
            {
                var peerSerial = peer["serial"]?.ToString() ?? peer["serial_no"]?.ToString();
                if (!string.Equals(peerSerial, localSerial, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (peer["master"] is JsonValue masterVal && masterVal.TryGetValue<bool>(out var isMaster))
                {
                    return !isMaster;
                }

                var role = peer["role"]?.ToString() ?? peer["state"]?.ToString();
                if (!string.IsNullOrEmpty(role) && Regex.IsMatch(role, @"\b(secondary|slave|backup)\b", RegexOptions.IgnoreCase))
                {
                    return true;
                }

                return false;
            }

            return false;
        }

        private static string GetApiToken(DeploymentTaskExecutionParams execParams) => execParams.Credentials?.GetValueOrDefault("api_token");

        private static (string AddressText, Uri Address, string CertName, string Vdom, bool KeepPreviousCert, bool AllowInvalidTls) GetSettings(DeploymentTaskExecutionParams execParams)
        {
            var parameters = execParams.Settings.Parameters;
            var addressText = parameters.FirstOrDefault(c => c.Key == "fgt_address")?.Value?.Trim();
            var certName = parameters.FirstOrDefault(c => c.Key == "cert_name")?.Value?.Trim();
            var vdom = parameters.FirstOrDefault(c => c.Key == "vdom")?.Value?.Trim();
            _ = bool.TryParse(parameters.FirstOrDefault(c => c.Key == "keep_previous_cert")?.Value, out var keepPreviousCert);
            _ = bool.TryParse(parameters.FirstOrDefault(c => c.Key == "allow_invalid_tls")?.Value, out var allowInvalidTls);

            return (addressText, NetworkDevice.ParseAddress(addressText), certName, string.IsNullOrEmpty(vdom) ? "root" : vdom, keepPreviousCert, allowInvalidTls);
        }

        private sealed record LocalCertificate(string Name, string Source, int QType, string Fingerprint, string Range);

        private sealed record SystemGlobalInfo(string CfgSave, List<string> AdminServerCerts);

        /// <summary>
        /// A setting which uses a certificate: the attribute of a configuration object (path/name, plus mkey for a table entry)
        /// </summary>
        private sealed record CertificateReference(string Certificate, string Path, string Name, string MKey, string Attribute)
        {
            public bool IsAdminServerCert => Path == "system" && Name == "global" && Attribute == "admin-server-cert";

            public string Description => IsAdminServerCert ? "the admin interface" : $"{Path}.{Name}{(MKey != null ? $" '{MKey}'" : "")} {Attribute}";
        }

        private sealed class FortiOsApiException : Exception
        {
            public FortiOsApiException(string message) : base(message) { }
        }

        private sealed record FortiOsResult(bool IsSuccess, int? ErrorCode, string Message, JsonNode Body);

        /// <summary>
        /// Minimal client for the FortiOS REST API (/api/v2), authenticating with an API token as a bearer token.
        /// Responses are JSON: { "status": "success" | "error", "http_status": 200, "error": -23, "results": ... }
        /// </summary>
        private sealed class FortiOsClient : IDisposable
        {
            private readonly HttpClient _http;
            private readonly string _vdom;
            private readonly Certify.Models.Providers.ILog _log;

            public FortiOsClient(Uri address, string apiToken, string vdom, bool allowInvalidTls, Certify.Models.Providers.ILog log)
            {
                _vdom = vdom;
                _log = log;
                _http = NetworkDevice.CreateHttpClient(new Uri(address.GetLeftPart(UriPartial.Authority) + "/api/v2/"), allowInvalidTls, log: log, logPrefix: LogPrefix);
                _http.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", "Bearer " + apiToken);
            }

            public async Task<List<LocalCertificate>> ListCertificates(CancellationToken cancellationToken)
            {
                var result = await Send(HttpMethod.Get, "monitor/system/available-certificates", null, null, cancellationToken);
                if (!result.IsSuccess)
                {
                    throw new FortiOsApiException($"could not list certificates: {result.Message}");
                }

                return (result.Body?["results"] as JsonArray ?? new JsonArray())
                    .OfType<JsonObject>()
                    .Where(c => c["name"] != null)
                    .Select(c => new LocalCertificate(
                        c["name"].ToString(),
                        c["source"]?.ToString(),
                        int.TryParse(c["q_type"]?.ToString(), out var qType) ? qType : 0,
                        NormalizeHex(c["fingerprint"]?.ToString()),
                        c["range"]?.ToString()))
                    .ToList();
            }

            public async Task<bool> IsHaSecondaryUnit(CancellationToken cancellationToken)
            {
                var status = await Send(HttpMethod.Get, "monitor/system/status", null, null, cancellationToken, allowForbidden: true);
                if (!status.IsSuccess)
                {
                    _log?.Debug("{Prefix}: could not read system status, skipping HA role check: {Error:l}", LogPrefix, status.Message);
                    return false;
                }

                var haMode = status.Body?["results"]?["ha_mode"]?.ToString();
                if (string.Equals(haMode, "standalone", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                var peers = await Send(HttpMethod.Get, "monitor/system/ha-peer", null, null, cancellationToken, allowForbidden: true);
                if (!peers.IsSuccess)
                {
                    _log?.Debug("{Prefix}: could not read HA peers, skipping HA role check: {Error:l}", LogPrefix, peers.Message);
                    return false;
                }

                return IsHaSecondary(status.Body, peers.Body);
            }

            public async Task<SystemGlobalInfo> GetSystemGlobal(CancellationToken cancellationToken)
            {
                var global = await Send(HttpMethod.Get, "cmdb/system/global", null, null, cancellationToken, allowForbidden: true);
                if (!global.IsSuccess)
                {
                    _log?.Debug("{Prefix}: could not read system/global, so admin-server-cert and cfg-save are not checked: {Error:l}", LogPrefix, global.Message);
                    return null;
                }

                var cfgSave = ReadAttribute(global.Body, "cfg-save")?.ToString();
                var adminCerts = ReadAttribute(global.Body, "admin-server-cert") is JsonNode admin ? Names(admin) : new List<string>();
                return new SystemGlobalInfo(cfgSave, adminCerts);
            }

            /// <summary>
            /// Settings using a certificate: those reported by the object usage API, plus the admin interface certificate (which that API does not report)
            /// </summary>
            public async Task<List<CertificateReference>> FindReferences(LocalCertificate certificate, SystemGlobalInfo globalSettings, CancellationToken cancellationToken)
            {
                var references = new List<CertificateReference>();

                var usage = await Send(HttpMethod.Get, "monitor/system/object/usage", $"mkey={Uri.EscapeDataString(certificate.Name)}&qtypes={Uri.EscapeDataString($"[{certificate.QType}]")}", null, cancellationToken);
                if (!usage.IsSuccess)
                {
                    throw new FortiOsApiException($"could not check where certificate '{certificate.Name}' is used: {usage.Message}");
                }

                foreach (var item in (usage.Body?["results"]?["currently_using"] as JsonArray ?? new JsonArray()).OfType<JsonObject>())
                {
                    var path = item["path"]?.ToString();
                    var name = item["name"]?.ToString();
                    var attribute = item["attribute"]?.ToString();
                    if (!string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(name) && !string.IsNullOrEmpty(attribute))
                    {
                        var mkey = item["mkey"]?.ToString();
                        references.Add(new CertificateReference(certificate.Name, path, name, string.IsNullOrEmpty(mkey) ? null : mkey, attribute));
                    }
                }

                if (!references.Any(r => r.IsAdminServerCert) && globalSettings?.AdminServerCerts.Contains(certificate.Name) == true)
                {
                    references.Add(new CertificateReference(certificate.Name, "system", "global", null, "admin-server-cert"));
                }

                return references;
            }

            /// <summary>
            /// Change a setting from the previous certificate to the new one. For a list of certificates, only the previous certificate is replaced.
            /// </summary>
            public async Task<FortiOsResult> MoveReference(CertificateReference reference, string newName, CancellationToken cancellationToken)
            {
                var objectPath = $"cmdb/{reference.Path}/{reference.Name}{(reference.MKey != null ? "/" + Uri.EscapeDataString(reference.MKey) : "")}";

                var current = await Send(HttpMethod.Get, objectPath, null, null, cancellationToken);
                if (!current.IsSuccess)
                {
                    return current;
                }

                JsonNode value = ReadAttribute(current.Body, reference.Attribute) switch
                {
                    JsonArray list => new JsonArray(list.Select(i => (JsonNode)new JsonObject { ["name"] = Names(i).Contains(reference.Certificate) ? newName : Names(i).FirstOrDefault() }).ToArray()),
                    _ => JsonValue.Create(newName)
                };
                _log?.Debug("{Prefix}: setting {Path:l} {Attribute:l} to {Value:l}", LogPrefix, objectPath, reference.Attribute, value.ToJsonString());

                return await Send(HttpMethod.Put, objectPath, null, new JsonObject { [reference.Attribute] = value }, cancellationToken);
            }

            public async Task<FortiOsResult> DeleteCertificate(LocalCertificate cert, bool isGlobal, bool retryOnConnectionReset, CancellationToken cancellationToken)
            {
                var useGlobalPath = isGlobal || string.Equals(cert.Range, "global", StringComparison.OrdinalIgnoreCase);
                var path = useGlobalPath
                    ? $"cmdb/certificate/local/{Uri.EscapeDataString(cert.Name)}"
                    : $"cmdb/vpn.certificate/local/{Uri.EscapeDataString(cert.Name)}";

                var retryDelays = retryOnConnectionReset
                    ? new[] { TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(2) }
                    : Array.Empty<TimeSpan>();

                for (var attempt = 0; attempt <= retryDelays.Length; attempt++)
                {
                    try
                    {
                        return await Send(HttpMethod.Delete, path, null, null, cancellationToken);
                    }
                    catch (HttpRequestException exp)
                    {
                        // e.g. the connection was reset as the admin interface certificate changed and restarted HTTPS
                        _log?.Debug("{Prefix}: deleting '{Name:l}' failed (attempt {Attempt}/{MaxAttempts}): {Error:l}", LogPrefix, cert.Name, attempt + 1, retryDelays.Length + 1, DebugLog.Describe(exp));
                        if (attempt == retryDelays.Length)
                        {
                            return new FortiOsResult(false, null, exp.Message, null);
                        }

                        await Task.Delay(retryDelays[attempt], cancellationToken);
                    }
                }

                return new FortiOsResult(false, null, "Delete failed.", null);
            }

            public Task<FortiOsResult> Monitor(string path, JsonObject body, CancellationToken cancellationToken) => Send(HttpMethod.Post, "monitor/" + path, null, body, cancellationToken);

            /// <summary>
            /// The attribute of the first result of a CMDB read: results is an object for a single item, or an array
            /// </summary>
            private static JsonNode ReadAttribute(JsonNode body, string attribute)
            {
                var results = body?["results"];
                var item = results is JsonArray array ? array.FirstOrDefault() : results;
                return item is JsonObject o ? o[attribute] : null;
            }

            /// <summary>
            /// Certificate names in an attribute value: a string, or an object or list of objects with name / q_origin_key
            /// </summary>
            private static List<string> Names(JsonNode value) => value switch
            {
                JsonValue v => new List<string> { v.ToString() },
                JsonObject o => new[] { o["name"]?.ToString(), o["q_origin_key"]?.ToString() }.Where(n => n != null).ToList(),
                JsonArray a => a.SelectMany(Names).ToList(),
                _ => new List<string>()
            };

            private async Task<FortiOsResult> Send(HttpMethod method, string path, string query, JsonObject body, CancellationToken cancellationToken, bool allowForbidden = false)
            {
                using var request = new HttpRequestMessage(method, $"{path}?vdom={Uri.EscapeDataString(_vdom)}{(query != null ? "&" + query : "")}");
                if (body != null)
                {
                    request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
                }

                using var response = await _http.SendAsync(request, cancellationToken);
                var text = await response.Content.ReadAsStringAsync();

                JsonNode json = null;
                try
                {
                    json = string.IsNullOrWhiteSpace(text) ? null : JsonNode.Parse(text);
                }
                catch (System.Text.Json.JsonException)
                {
                    // not a FortiOS API response, e.g. the address is not the FortiGate management interface
                }

                if (response.StatusCode == HttpStatusCode.Unauthorized || (response.StatusCode == HttpStatusCode.Forbidden && !allowForbidden))
                {
                    throw new FortiOsApiException($"access denied ({(int)response.StatusCode}). Check the API token, that the REST API administrator's trusted hosts include this computer, and that its admin profile allows reading and changing the configuration.");
                }

                if (response.StatusCode == HttpStatusCode.Forbidden && allowForbidden)
                {
                    return new FortiOsResult(false, null, $"HTTP {(int)response.StatusCode}", json);
                }

                if (json is not JsonObject)
                {
                    throw new FortiOsApiException($"unexpected response to '{path}' (HTTP {(int)response.StatusCode}). Check the FortiGate Address is the management address, including the admin HTTPS port.");
                }

                var errorCode = int.TryParse(json["error"]?.ToString(), out var code) ? code : (int?)null;
                if (response.IsSuccessStatusCode && json["status"]?.ToString() != "error")
                {
                    return new FortiOsResult(true, null, null, json);
                }

                var detail = json["cli_error"]?.ToString()?.Trim();
                if (string.IsNullOrEmpty(detail))
                {
                    detail = json["message"]?.ToString()?.Trim();
                }

                var message = (string.IsNullOrEmpty(detail) ? $"HTTP {(int)response.StatusCode}" : detail) + (errorCode != null ? $" (error {errorCode})" : "");
                if (response.IsSuccessStatusCode)
                {
                    // not logged by the HTTP handler, as the HTTP status was success
                    _log?.Debug("{Prefix}: {Path:l} returned an error: {Error:l}", LogPrefix, path, message);
                }

                return new FortiOsResult(false, errorCode, message, json);
            }

            public void Dispose() => _http.Dispose();
        }
    }
}
