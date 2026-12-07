using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Certify.Models;
using Certify.Models.Config;
using Certify.Models.Hub;
using Certify.Models.Providers;
using Certify.Providers.Deployment.Core.Shared;

namespace Certify.Providers.DeploymentTasks
{
    /// <summary>
    /// Deploys a certificate to Aruba ClearPass Policy Manager (CPPM) nodes using the ClearPass REST API.
    /// ClearPass imports server certificates by pulling a password-protected PKCS#12 file from a URL; this task prepares
    /// a short-lived, encrypted temporary download on Certify Management Hub, instructs each target ClearPass node to
    /// install it via PUT /api/server-cert/name/{server_uuid}/{service_name}, and revokes the temporary URL immediately.
    /// </summary>
    public class ArubaClearPass : IDeploymentTaskProvider
    {
        public static DeploymentProviderDefinition Definition { get; }
        public DeploymentProviderDefinition GetDefinition(DeploymentProviderDefinition currentDefinition = null) => (currentDefinition ?? Definition);

        private const string LogPrefix = "Aruba ClearPass";

        // ClearPass 6.10 and later has separate HTTPS(RSA) and HTTPS(ECC) slots. Earlier versions have one, named HTTPS.
        private const string LegacyHttpsServiceName = "HTTPS";

        private static readonly string[] ValidServiceNames =
        {
            "HTTPS(RSA)",
            "HTTPS(ECC)",
            LegacyHttpsServiceName,
            "RADIUS",
            "RadSec"
        };

        private const string ServiceOptionsList =
            "HTTPS(RSA)=HTTPS (RSA);HTTPS(ECC)=HTTPS (ECC);HTTPS=HTTPS (ClearPass 6.9 and earlier);RADIUS=RADIUS / EAP;RadSec=RadSec";

        static ArubaClearPass()
        {
            Definition = new DeploymentProviderDefinition
            {
                Id = "Certify.Providers.DeploymentTasks.ArubaClearPass",
                Title = "Deploy to Aruba ClearPass",
                ProviderCategoryId = DeploymentTaskProviderCategories.Firewalls,
                Icon = "aruba",
                IsExperimental = false,
                UsageType = DeploymentProviderUsage.PostRequest,
                SupportedContexts = DeploymentContextType.ExternalCredential,
                ExternalCredentialType = CredentialTypes.ArubaClearPass,
                RequiresManagementHub = true,
                Description = "Deploy the certificate to Aruba ClearPass Policy Manager (HTTPS, RADIUS or RadSec) using the ClearPass REST API and a short-lived Management Hub download URL.",
                ProviderParameters = new List<ProviderParameter>
                {
                    new ProviderParameter { Key = "cppm_address", Name = "ClearPass Address", IsRequired = true, IsCredential = false, Type = OptionType.String, Description = "Base URL of the ClearPass node (typically the Publisher), e.g. https://cppm.example.com" },
                    new ProviderParameter { Key = "service_name", Name = "Certificate Usage", IsRequired = true, IsCredential = false, Type = OptionType.Select, Value = "HTTPS(RSA)", OptionsList = ServiceOptionsList, Description = "ClearPass server certificate slot to replace." },
                    new ProviderParameter { Key = "servers", Name = "Cluster Nodes", IsRequired = false, IsCredential = false, Type = OptionType.String, Description = "Optional comma-separated ClearPass node names, FQDNs, IPs or server UUIDs, or * for all cluster nodes. Leave blank to update only the connected node." },
                    new ProviderParameter { Key = "allow_invalid_tls", Name = "Allow Untrusted ClearPass Certificate", IsRequired = false, IsCredential = false, Type = OptionType.Boolean, Value = "false", Description = "Connect even if ClearPass's own HTTPS certificate is not trusted (e.g. a self-signed certificate)." }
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
        /// Check the task settings. In preview, also sign in to ClearPass and report what deploying would change.
        /// </summary>
        public async Task<List<ActionResult>> Validate(DeploymentTaskExecutionParams execParams)
        {
            var results = new List<ActionResult>();
            var settings = GetSettings(execParams);

            NetworkDevice.ValidateAddress(settings.AddressText, "ClearPass Address", results);

            if (string.IsNullOrWhiteSpace(settings.ServiceName) || !ValidServiceNames.Contains(settings.ServiceName, StringComparer.Ordinal))
            {
                results.Add(new ActionResult($"Certificate Usage must be one of: {string.Join(", ", ValidServiceNames)}.", false));
            }

            if (GetCredentials(execParams) == null)
            {
                results.Add(new ActionResult("An Aruba ClearPass API Client credential (Client ID and Client Secret) is required.", false));
            }

            if (execParams.IsPreviewOnly && !results.Any(r => !r.IsSuccess))
            {
                results.AddRange(await Deploy(execParams, apply: false));
            }

            return results;
        }

        private static async Task<List<ActionResult>> Deploy(DeploymentTaskExecutionParams execParams, bool apply)
        {
            var results = new List<ActionResult>();
            var settings = GetSettings(execParams);
            var log = execParams.Log;
            var cancellationToken = execParams.CancellationToken;

            var managedCert = ManagedCertificate.GetManagedCertificate(execParams.Subject);
            var certificate = await NetworkDevice.LoadCertificate(execParams);
            if (!certificate.IsSuccess)
            {
                results.Add(new ActionResult(certificate.Message, false));
                return results;
            }

            var cert = certificate.Result;
            log?.Debug("{Prefix}: {Mode:l} to {Address:l}, service '{Service:l}', servers: {Servers:l}, allow untrusted cert: {AllowInvalidTls}",
                LogPrefix, apply ? "deploying" : "previewing", settings.Address, settings.ServiceName,
                settings.AllServers ? "*" : settings.Servers.Count == 0 ? "(local)" : Quoted(settings.Servers),
                settings.AllowInvalidTls);
            NetworkDevice.LogCertificate(log, LogPrefix, cert);

            if (cert == null && apply)
            {
                results.Add(new ActionResult("No certificate to deploy.", false));
                return results;
            }

            if (cert != null)
            {
                var keyMismatch = CheckKeyTypeCompatibility(cert, settings.ServiceName);
                if (keyMismatch != null)
                {
                    results.Add(new ActionResult($"{LogPrefix}: {keyMismatch}", false));
                    return results;
                }
            }

            var (clientId, clientSecret) = GetCredentials(execParams).Value;

            using var client = new ClearPassClient(settings.Address, settings.AllowInvalidTls, log);

            try
            {
                log?.Debug("{Prefix}: requesting OAuth2 token for client '{ClientId:l}'", LogPrefix, clientId);
                await client.Authenticate(clientId, clientSecret, cancellationToken);

                var clusterNodes = await client.ListClusterServers(cancellationToken);
                log?.Debug("{Prefix}: found {Count} cluster node(s): {Nodes:l}", LogPrefix, clusterNodes.Count,
                    clusterNodes.Count == 0 ? "none" : string.Join(", ", clusterNodes.Select(n => $"'{n.DisplayName}' ({n.ServerUuid})")));

                if (clusterNodes.Count == 0)
                {
                    results.Add(new ActionResult($"{LogPrefix}: no cluster servers were returned by /api/cluster/server.", false));
                    return results;
                }

                var (targetNodes, resolveError) = ResolveTargetNodes(clusterNodes, settings);
                if (resolveError != null)
                {
                    results.Add(new ActionResult($"{LogPrefix}: {resolveError}", false));
                    return results;
                }

                // Update remote nodes first and the connected (local_server) node last so an HTTPS web-server restart
                // on the connected node does not interrupt updates to the remaining cluster nodes.
                targetNodes = targetNodes
                    .OrderBy(n => n.IsLocalServer ? 1 : 0)
                    .ToList();

                var certThumbprint = cert != null ? Thumbprint(cert.CertPem) : null;
                var upToDateNodes = new List<ClearPassNode>();
                var nodesToUpdate = new List<ClearPassNode>();

                foreach (var node in targetNodes)
                {
                    var current = await client.GetServerCert(node.ServerUuid, settings.ServiceName, cancellationToken);
                    var currentThumbprint = current?.Thumbprint;
                    var isSame = certThumbprint != null && string.Equals(currentThumbprint, certThumbprint, StringComparison.OrdinalIgnoreCase);

                    log?.Debug("{Prefix}: node '{Node:l}' ({Uuid:l}) slot '{Service:l}' current thumbprint={CurrentThumbprint:l}, match={IsSame}",
                        LogPrefix, node.DisplayName, node.ServerUuid, settings.ServiceName, currentThumbprint ?? "(none)", isSame);

                    if (isSame)
                    {
                        upToDateNodes.Add(node);
                    }
                    else
                    {
                        nodesToUpdate.Add(node);
                    }
                }

                if (!apply)
                {
                    var preview = new StringBuilder($"Connected to ClearPass {settings.Address}. ");
                    if (cert == null)
                    {
                        preview.Append($"No certificate has been issued yet. Deploying would update {settings.ServiceName} on {Quoted(targetNodes.Select(n => n.DisplayName))}.");
                    }
                    else if (nodesToUpdate.Count == 0)
                    {
                        preview.Append($"{settings.ServiceName} on {Quoted(upToDateNodes.Select(n => n.DisplayName))} already has this certificate. Deploying would make no changes.");
                    }
                    else
                    {
                        preview.Append($"Would update {settings.ServiceName} on {Quoted(nodesToUpdate.Select(n => n.DisplayName))}");
                        if (upToDateNodes.Count > 0)
                        {
                            preview.Append($" (already up to date on {Quoted(upToDateNodes.Select(n => n.DisplayName))})");
                        }

                        preview.Append('.');
                    }

                    results.Add(new ActionResult(preview.ToString(), true));
                    return results;
                }

                if (nodesToUpdate.Count == 0)
                {
                    results.Add(new ActionResult($"{LogPrefix}: {settings.ServiceName} on {Quoted(upToDateNodes.Select(n => n.DisplayName))} already has this certificate. Nothing was changed.", true));
                    return results;
                }

                var updated = new List<ClearPassNode>();
                var failed = new List<string>();
                var hubAvailable = true;

                foreach (var node in nodesToUpdate)
                {
                    if (!hubAvailable)
                    {
                        failed.Add($"'{node.DisplayName}': not attempted");
                        continue;
                    }

                    // Each node gets its own single-use download, revoked as soon as that node has answered, so the time
                    // one node takes cannot use up or outlast the download another node needs.
                    var tempRequest = new TempCertificateDownloadRequest
                    {
                        Format = "pfx",
                        GeneratePassphrase = true,
                        TtlSeconds = 180,
                        MaxDownloads = 1
                    };

                    var prepared = await ManagementHubClientHelper.PrepareTempDownloadAsync(execParams, managedCert?.Id, tempRequest, cancellationToken);
                    if (!prepared.IsSuccess || prepared.Result == null)
                    {
                        hubAvailable = false;
                        failed.Add($"'{node.DisplayName}': could not prepare temporary certificate download on Management Hub: {prepared.Message}");
                        continue;
                    }

                    var tempDownload = prepared.Result;

                    log?.Debug("{Prefix}: prepared temporary Hub download for '{Node:l}' (expiresAt={ExpiresAt:O})",
                        LogPrefix, node.DisplayName, tempDownload.ExpiresAt);
                    log?.Information($"{LogPrefix}: updating {settings.ServiceName} certificate on '{node.DisplayName}' ({node.ServerUuid})");

                    try
                    {
                        if (await client.PutServerCert(node.ServerUuid, settings.ServiceName, tempDownload.DownloadUrl, tempDownload.Passphrase ?? string.Empty, cancellationToken))
                        {
                            updated.Add(node);
                        }
                        else
                        {
                            log?.Information($"{LogPrefix}: ClearPass reported {settings.ServiceName} on '{node.DisplayName}' as not modified.");
                            upToDateNodes.Add(node);
                        }
                    }
                    catch (ClearPassApiException ex)
                    {
                        log?.Error($"{LogPrefix}: failed to update {settings.ServiceName} on '{node.DisplayName}': {ex.Message}");
                        failed.Add($"'{node.DisplayName}': {ex.Message}");
                    }
                    catch (Exception ex) when (IsConnectionFailure(ex, cancellationToken))
                    {
                        var reason = ex is OperationCanceledException ? "timed out waiting for ClearPass" : $"connection failed ({ex.Message})";

                        // ClearPass restarts its web server while applying a new HTTPS certificate on the node serving the
                        // API, which can drop the connection before it answers. The slot is read back to find out whether
                        // the certificate was installed, rather than assuming it was.
                        if (node.IsLocalServer
                            && IsHttpsService(settings.ServiceName)
                            && await IsInstalledAfterRestart(client, node, settings.ServiceName, certThumbprint, log, cancellationToken))
                        {
                            log?.Warning($"{LogPrefix}: {reason} while updating {settings.ServiceName} on '{node.DisplayName}', as ClearPass restarted its web service. The slot now holds the certificate.");
                            updated.Add(node);
                        }
                        else
                        {
                            log?.Error($"{LogPrefix}: failed to update {settings.ServiceName} on '{node.DisplayName}': {reason}");
                            failed.Add($"'{node.DisplayName}': {reason}");
                        }
                    }
                    finally
                    {
                        await ManagementHubClientHelper.RevokeTempDownloadAsync(execParams, tempDownload.Token);
                    }
                }

                if (failed.Count > 0)
                {
                    var partial = updated.Count > 0
                        ? $"Updated {settings.ServiceName} on {Quoted(updated.Select(n => n.DisplayName))}, but failed on "
                        : $"Failed to update {settings.ServiceName} on ";

                    results.Add(new ActionResult($"{LogPrefix}: {partial}{string.Join("; ", failed)}.", false));
                    return results;
                }

                if (updated.Count == 0)
                {
                    results.Add(new ActionResult($"{LogPrefix}: {settings.ServiceName} on {Quoted(upToDateNodes.Select(n => n.DisplayName))} already has this certificate. Nothing was changed.", true));
                    return results;
                }

                var summary = new StringBuilder($"{LogPrefix}: updated {settings.ServiceName} on {Quoted(updated.Select(n => n.DisplayName))}");
                if (upToDateNodes.Count > 0)
                {
                    summary.Append($" (already up to date on {Quoted(upToDateNodes.Select(n => n.DisplayName))})");
                }

                summary.Append('.');
                results.Add(new ActionResult(summary.ToString(), true));
                return results;
            }
            catch (ClearPassApiException ex)
            {
                results.Add(new ActionResult($"{LogPrefix}: {ex.Message}", false));
                return results;
            }
            catch (HttpRequestException ex)
            {
                results.Add(new ActionResult($"{LogPrefix}: could not connect to {settings.Address} ({ex.Message}).{NetworkDevice.ConnectionFailureHint(settings.AllowInvalidTls, "Allow Untrusted ClearPass Certificate")}", false));
                return results;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                results.Add(new ActionResult($"{LogPrefix}: timed out waiting for ClearPass at {settings.Address}.", false));
                return results;
            }
        }

        /// <summary>
        /// True if a request did not get an answer: the connection failed, or the request timed out (as opposed to the task
        /// being cancelled).
        /// </summary>
        private static bool IsConnectionFailure(Exception ex, CancellationToken cancellationToken)
            => ex is HttpRequestException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested);

        private static readonly TimeSpan RestartWait = TimeSpan.FromMinutes(2);
        private static readonly TimeSpan RestartPollInterval = TimeSpan.FromSeconds(5);

        /// <summary>
        /// After an update of the node serving the API got no answer, wait for ClearPass to answer again and report whether
        /// the slot now holds the certificate. The first answer decides: a slot still holding another certificate is
        /// reported as not installed.
        /// </summary>
        private static async Task<bool> IsInstalledAfterRestart(ClearPassClient client, ClearPassNode node, string serviceName, string certThumbprint, ILog log, CancellationToken cancellationToken)
        {
            var deadline = DateTimeOffset.UtcNow + RestartWait;

            while (true)
            {
                try
                {
                    var current = await client.GetServerCert(node.ServerUuid, serviceName, cancellationToken);
                    return string.Equals(current?.Thumbprint, certThumbprint, StringComparison.OrdinalIgnoreCase);
                }
                catch (Exception ex) when (ex is ClearPassApiException || IsConnectionFailure(ex, cancellationToken))
                {
                    if (DateTimeOffset.UtcNow >= deadline)
                    {
                        log?.Warning($"{LogPrefix}: '{node.DisplayName}' did not answer again within {RestartWait.TotalSeconds:0}s, so the {serviceName} certificate could not be checked ({ex.Message}).");
                        return false;
                    }

                    log?.Debug("{Prefix}: waiting for '{Node:l}' to answer again: {Error:l}", LogPrefix, node.DisplayName, ex.Message);
                }

                await Task.Delay(RestartPollInterval, cancellationToken);
            }
        }

        internal static string CheckKeyTypeCompatibility(DeviceCertificate cert, string serviceName)
        {
            using var endEntity = X509Certificate2.CreateFromPem(cert.CertPem);
            var isRsa = endEntity.GetRSAPublicKey() != null;
            var isEc = endEntity.GetECDsaPublicKey() != null;

            if (serviceName == "HTTPS(RSA)" && !isRsa)
            {
                return "Certificate Usage is HTTPS(RSA), but the managed certificate does not have an RSA key. Select HTTPS(ECC) or issue an RSA certificate.";
            }

            if (serviceName == "HTTPS(ECC)" && !isEc)
            {
                return "Certificate Usage is HTTPS(ECC), but the managed certificate does not have an ECDSA key. Select HTTPS(RSA) or issue an ECDSA certificate.";
            }

            return null;
        }

        internal static (List<ClearPassNode> Nodes, string Error) ResolveTargetNodes(List<ClearPassNode> clusterNodes, TaskSettings settings)
        {
            if (settings.AllServers)
            {
                return (clusterNodes.ToList(), null);
            }

            if (settings.Servers.Count == 0)
            {
                var local = clusterNodes.FirstOrDefault(n => n.IsLocalServer) ?? clusterNodes.First();
                return (new List<ClearPassNode> { local }, null);
            }

            var resolved = new List<ClearPassNode>();
            var missing = new List<string>();

            foreach (var requested in settings.Servers)
            {
                var match = clusterNodes.FirstOrDefault(n => n.Matches(requested));
                if (match == null)
                {
                    missing.Add(requested);
                }
                else if (!resolved.Contains(match))
                {
                    resolved.Add(match);
                }
            }

            if (missing.Count > 0)
            {
                var available = string.Join(", ", clusterNodes.Select(n => $"'{n.DisplayName}'"));
                return (null, $"no ClearPass cluster node matched {Quoted(missing)}. Available nodes: {available}.");
            }

            return (resolved, null);
        }

        private static bool IsHttpsService(string serviceName)
            => serviceName.StartsWith("HTTPS", StringComparison.OrdinalIgnoreCase);

        private static string Thumbprint(string certPem)
        {
            using var cert = X509Certificate2.CreateFromPem(certPem);
            return NormalizeThumbprint(cert.Thumbprint);
        }

        /// <summary>
        /// Thumbprint of the certificate ClearPass returns as cert_file (PEM, or base64 without the PEM armour), or null if
        /// it cannot be read. ClearPass does not return a thumbprint of its own.
        /// </summary>
        internal static string ThumbprintOfCertFile(string certFile)
        {
            if (string.IsNullOrWhiteSpace(certFile))
            {
                return null;
            }

            var pem = certFile.Contains("-----BEGIN", StringComparison.Ordinal)
                ? certFile
                : $"-----BEGIN CERTIFICATE-----\n{certFile.Trim()}\n-----END CERTIFICATE-----";

            try
            {
                return Thumbprint(pem);
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        internal static string NormalizeThumbprint(string thumbprint)
        {
            if (string.IsNullOrWhiteSpace(thumbprint))
            {
                return null;
            }

            return thumbprint.Replace(":", "").Replace(" ", "").Trim().ToLowerInvariant();
        }

        private static string Quoted(IEnumerable<string> items) => string.Join(", ", items.Select(i => $"'{i}'"));

        private static (string ClientId, string ClientSecret)? GetCredentials(DeploymentTaskExecutionParams execParams)
        {
            if (execParams.Credentials == null)
            {
                return null;
            }

            execParams.Credentials.TryGetValue("client_id", out var clientId);
            execParams.Credentials.TryGetValue("client_secret", out var clientSecret);

            if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
            {
                return null;
            }

            return (clientId.Trim(), clientSecret);
        }

        internal sealed class TaskSettings
        {
            public string AddressText { get; init; }
            public Uri Address { get; init; }
            public string ServiceName { get; init; }
            public bool AllServers { get; init; }
            public List<string> Servers { get; init; } = new();
            public bool AllowInvalidTls { get; init; }
        }

        private static TaskSettings GetSettings(DeploymentTaskExecutionParams execParams)
        {
            string get(string key) => execParams.Settings?.Parameters?.FirstOrDefault(p => p.Key == key)?.Value?.Trim();

            var addressText = get("cppm_address");
            var serviceName = get("service_name");
            if (string.IsNullOrWhiteSpace(serviceName))
            {
                serviceName = "HTTPS(RSA)";
            }

            var serversText = get("servers");
            var allServers = string.Equals(serversText, "*", StringComparison.Ordinal);
            var servers = allServers || string.IsNullOrWhiteSpace(serversText)
                ? new List<string>()
                : serversText.Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(s => s.Trim())
                    .Where(s => !string.IsNullOrEmpty(s))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

            var allowInvalidTls = string.Equals(get("allow_invalid_tls"), "true", StringComparison.OrdinalIgnoreCase);

            return new TaskSettings
            {
                AddressText = addressText,
                Address = NetworkDevice.ParseAddress(addressText),
                ServiceName = serviceName,
                AllServers = allServers,
                Servers = servers,
                AllowInvalidTls = allowInvalidTls
            };
        }

        internal sealed class ClearPassNode
        {
            public string ServerUuid { get; init; }
            public string Name { get; init; }
            public string Fqdn { get; init; }
            public string ServerDnsName { get; init; }
            public string ManagementIp { get; init; }
            public string ServerIp { get; init; }
            public bool IsLocalServer { get; init; }

            public string DisplayName => !string.IsNullOrWhiteSpace(Name) ? Name : !string.IsNullOrWhiteSpace(Fqdn) ? Fqdn : ServerUuid;

            public bool Matches(string query)
            {
                return EqualsIgnoreCase(ServerUuid, query)
                    || EqualsIgnoreCase(Name, query)
                    || EqualsIgnoreCase(Fqdn, query)
                    || EqualsIgnoreCase(ServerDnsName, query)
                    || EqualsIgnoreCase(ManagementIp, query)
                    || EqualsIgnoreCase(ServerIp, query);
            }

            private static bool EqualsIgnoreCase(string a, string b)
                => !string.IsNullOrWhiteSpace(a) && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        internal sealed class ClearPassServerCertInfo
        {
            public string ServiceName { get; init; }
            public string Subject { get; init; }
            public string ExpiryDate { get; init; }
            public string Thumbprint { get; init; }
        }

        private sealed class ClearPassApiException : Exception
        {
            public ClearPassApiException(string message) : base(message) { }
        }

        private sealed class ClearPassClient : IDisposable
        {
            private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(60);

            // ClearPass answers the PUT once it has fetched and installed the certificate, so it is given longer
            private static readonly TimeSpan InstallTimeout = TimeSpan.FromMinutes(3);

            private readonly HttpClient _http;

            public ClearPassClient(Uri baseAddress, bool allowInvalidTls, ILog log)
            {
                _http = NetworkDevice.CreateHttpClient(baseAddress, allowInvalidTls, credentials: null, log, LogPrefix);

                // each request has its own timeout, see Send
                _http.Timeout = Timeout.InfiniteTimeSpan;
                _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            }

            /// <summary>
            /// Send a request, with a JSON body if given, and read the answer. A request which takes longer than the timeout
            /// ends in an OperationCanceledException while the caller's token is not cancelled.
            /// </summary>
            private async Task<(HttpStatusCode Status, string Body)> Send(HttpMethod method, string url, JsonObject payload, TimeSpan timeout, CancellationToken cancellationToken)
            {
                using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutSource.CancelAfter(timeout);

                using var request = new HttpRequestMessage(method, url);
                if (payload != null)
                {
                    request.Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json");
                }

                using var response = await _http.SendAsync(request, timeoutSource.Token);
                return (response.StatusCode, await response.Content.ReadAsStringAsync(timeoutSource.Token));
            }

            private static bool IsSuccess(HttpStatusCode status) => (int)status is >= 200 and <= 299;

            public async Task Authenticate(string clientId, string clientSecret, CancellationToken cancellationToken)
            {
                var payload = new JsonObject
                {
                    ["grant_type"] = "client_credentials",
                    ["client_id"] = clientId,
                    ["client_secret"] = clientSecret
                };

                var (status, body) = await Send(HttpMethod.Post, "/api/oauth", payload, RequestTimeout, cancellationToken);

                if (!IsSuccess(status))
                {
                    throw new ClearPassApiException($"could not sign in to ClearPass ({FormatApiError(status, body)}). Check the Client ID, Client Secret, and that the API client uses the client_credentials grant.");
                }

                var accessToken = Text(ParseJsonObject(body)?["access_token"]);
                if (string.IsNullOrWhiteSpace(accessToken))
                {
                    throw new ClearPassApiException("ClearPass /api/oauth did not return an access_token.");
                }

                _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
            }

            public async Task<List<ClearPassNode>> ListClusterServers(CancellationToken cancellationToken)
            {
                var (status, body) = await Send(HttpMethod.Get, "/api/cluster/server", null, RequestTimeout, cancellationToken);

                if (!IsSuccess(status))
                {
                    throw new ClearPassApiException($"could not list ClearPass cluster servers ({FormatApiError(status, body)}). Ensure the API client's operator profile can read Cluster / Policy Manager configuration.");
                }

                var root = ParseJsonObject(body);
                var items = root?["_embedded"]?["items"] as JsonArray;
                var nodes = new List<ClearPassNode>();

                if (items == null)
                {
                    return nodes;
                }

                foreach (var item in items.OfType<JsonObject>())
                {
                    var uuid = item["server_uuid"]?.GetValue<string>();
                    if (string.IsNullOrWhiteSpace(uuid))
                    {
                        continue;
                    }

                    nodes.Add(new ClearPassNode
                    {
                        ServerUuid = uuid,
                        Name = item["name"]?.GetValue<string>(),
                        Fqdn = item["fqdn"]?.GetValue<string>(),
                        ServerDnsName = item["server_dns_name"]?.GetValue<string>(),
                        ManagementIp = item["management_ip"]?.GetValue<string>(),
                        ServerIp = item["server_ip"]?.GetValue<string>(),
                        IsLocalServer = item["local_server"]?.GetValue<bool>() == true
                    });
                }

                return nodes;
            }

            public async Task<ClearPassServerCertInfo> GetServerCert(string serverUuid, string serviceName, CancellationToken cancellationToken)
            {
                var (status, body) = await Send(HttpMethod.Get, ServerCertPath(serverUuid, serviceName), null, RequestTimeout, cancellationToken);

                if (status == HttpStatusCode.NotFound)
                {
                    return null;
                }

                if (!IsSuccess(status))
                {
                    throw new ClearPassApiException($"could not read {serviceName} certificate for server {serverUuid} ({FormatApiError(status, body)}).");
                }

                var root = ParseJsonObject(body);
                if (root == null)
                {
                    return null;
                }

                return new ClearPassServerCertInfo
                {
                    ServiceName = root["service_name"]?.GetValue<string>(),
                    Subject = root["subject"]?.GetValue<string>(),
                    ExpiryDate = root["expiry_date"]?.GetValue<string>(),
                    Thumbprint = ThumbprintOfCertFile(root["cert_file"]?.GetValue<string>())
                };
            }

            /// <summary>
            /// Replace the certificate in a slot. Returns false if ClearPass reports the slot as not modified (HTTP 304).
            /// </summary>
            public async Task<bool> PutServerCert(string serverUuid, string serviceName, string pkcs12FileUrl, string pkcs12Passphrase, CancellationToken cancellationToken)
            {
                var payload = new JsonObject
                {
                    ["pkcs12_file_url"] = pkcs12FileUrl,
                    ["pkcs12_passphrase"] = pkcs12Passphrase
                };

                var (status, body) = await Send(HttpMethod.Put, ServerCertPath(serverUuid, serviceName), payload, InstallTimeout, cancellationToken);

                if (status == HttpStatusCode.NotModified)
                {
                    return false;
                }

                if (!IsSuccess(status))
                {
                    var hint = status switch
                    {
                        HttpStatusCode.UnprocessableEntity => " Ensure ClearPass can reach the Hub download URL and trusts the Hub's HTTPS certificate (add the Hub's root CA to ClearPass Trust List with usage 'Other' if using a private CA).",
                        HttpStatusCode.NotFound when serviceName != LegacyHttpsServiceName && IsHttpsService(serviceName) => " ClearPass 6.9 and earlier has a single HTTPS slot: if this is such a version, set Certificate Usage to HTTPS (ClearPass 6.9 and earlier).",
                        _ => string.Empty
                    };

                    throw new ClearPassApiException($"{FormatApiError(status, body)}.{hint}");
                }

                return true;
            }

            /// <summary>
            /// Path of a server certificate slot. The slot name is one of ValidServiceNames and is sent as it is: ClearPass's
            /// own API client does not percent-encode the parentheses in HTTPS(RSA) and HTTPS(ECC).
            /// </summary>
            private static string ServerCertPath(string serverUuid, string serviceName)
                => $"/api/server-cert/name/{Uri.EscapeDataString(serverUuid)}/{serviceName}";

            private static JsonObject ParseJsonObject(string json)
            {
                if (string.IsNullOrWhiteSpace(json))
                {
                    return null;
                }

                try
                {
                    return JsonNode.Parse(json) as JsonObject;
                }
                catch (JsonException)
                {
                    return null;
                }
            }

            private static string FormatApiError(HttpStatusCode statusCode, string body)
            {
                var root = ParseJsonObject(body);
                var detail = Text(root?["detail"])
                    ?? Text(root?["title"])
                    ?? Text(root?["error_description"])
                    ?? Text(root?["message"]);

                // messages for individual fields, as a list or keyed by field
                var validation = string.Join("; ", Texts(root?["validation_messages"]));
                if (validation.Length > 0)
                {
                    detail = string.IsNullOrWhiteSpace(detail) ? validation : $"{detail} ({validation})";
                }

                if (!string.IsNullOrWhiteSpace(detail))
                {
                    return $"HTTP {(int)statusCode}: {detail}";
                }

                return $"HTTP {(int)statusCode} {statusCode}";
            }

            private static string Text(JsonNode node)
                => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

            private static IEnumerable<string> Texts(JsonNode node) => node switch
            {
                JsonArray array => array.SelectMany(Texts),
                JsonObject fields => fields.SelectMany(field => Texts(field.Value).Select(text => $"{field.Key}: {text}")),
                _ => Text(node) is { Length: > 0 } text ? new[] { text } : Array.Empty<string>()
            };

            public void Dispose() => _http.Dispose();
        }
    }
}
