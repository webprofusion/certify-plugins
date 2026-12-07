using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Certify.Config;
using Certify.Models;
using Certify.Models.Config;
using Certify.Models.Hub;
using Certify.Providers.DeploymentTasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Certify.Tests.DeploymentTaskTests
{
    [TestClass]
    public class DeploymentTasksArubaClearPass : IntegrationTestBase
    {
        private FakeClearPass _cppm;
        private FakeHub _hub;
        private string _pfxPath;
        private X509Certificate2 _cert;

        [TestInitialize]
        public override void Setup()
        {
            base.Setup();

            _cppm = new FakeClearPass("certify-client", "super-secret");
            _cppm.AddNode("uuid-pub", "cppm-pub.example.com", "10.0.0.10", isLocal: true);
            _cppm.AddNode("uuid-sub1", "cppm-sub1.example.com", "10.0.0.11", isLocal: false);

            _hub = new FakeHub();
            (_pfxPath, _) = TestCertificates.CreatePfxWithChain(1);

            _cert = X509CertificateLoader.LoadPkcs12FromFile(_pfxPath, "");
        }

        [TestCleanup]
        public void Cleanup()
        {
            _cppm?.Dispose();
            _hub?.Dispose();
            _cert?.Dispose();
            if (_pfxPath != null && File.Exists(_pfxPath))
            {
                File.Delete(_pfxPath);
            }
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task DeploysToLocalNodeByDefaultAndRevokesTempDownload()
        {
            var results = await Execute();

            Assert.IsTrue(results.All(r => r.IsSuccess && !r.IsWarning), Messages(results));
            StringAssert.Contains(results.Last().Message, "updated HTTPS(RSA) on 'cppm-pub.example.com'");

            var puts = _cppm.Requests.Where(r => r.Method == "PUT").ToList();
            Assert.AreEqual(1, puts.Count);

            // the slot name is sent as it is, not as HTTPS%28RSA%29
            Assert.AreEqual("/api/server-cert/name/uuid-pub/HTTPS(RSA)", puts[0].Path);
            Assert.AreEqual("/api/server-cert/name/uuid-pub/HTTPS(RSA)", _cppm.Requests.Single(r => r.Method == "GET" && r.Path.Contains("/server-cert/")).Path);

            var body = JsonNode.Parse(puts[0].Body).AsObject();
            Assert.AreEqual(_hub.LastDownloadUrl, body["pkcs12_file_url"].GetValue<string>());
            Assert.AreEqual(_hub.LastPassphrase, body["pkcs12_passphrase"].GetValue<string>());

            Assert.AreEqual(1, _hub.PreparedRequests.Count);
            Assert.AreEqual(1, _hub.PreparedRequests[0]["MaxDownloads"].GetValue<int>());
            Assert.IsTrue(_hub.PreparedRequests[0]["GeneratePassphrase"].GetValue<bool>());
            Assert.AreEqual(1, _hub.RevokedTokens.Count);
            Assert.AreEqual(_hub.LastToken, _hub.RevokedTokens[0]);
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task DeploysToAllClusterNodesRemoteBeforeLocal()
        {
            var results = await Execute(servers: "*");

            Assert.IsTrue(results.All(r => r.IsSuccess && !r.IsWarning), Messages(results));

            var puts = _cppm.Requests.Where(r => r.Method == "PUT").ToList();
            Assert.AreEqual(2, puts.Count);
            // Subscriber (remote) must be updated before Publisher (local_server)
            Assert.AreEqual("/api/server-cert/name/uuid-sub1/HTTPS(RSA)", puts[0].Path);
            Assert.AreEqual("/api/server-cert/name/uuid-pub/HTTPS(RSA)", puts[1].Path);

            // each node is given its own single-use download, revoked once that node has answered
            Assert.AreEqual(2, _hub.PreparedRequests.Count);
            Assert.IsTrue(_hub.PreparedRequests.All(r => r["MaxDownloads"].GetValue<int>() == 1));
            Assert.AreEqual(2, _hub.RevokedTokens.Distinct().Count());
            Assert.AreNotEqual(
                JsonNode.Parse(puts[0].Body)["pkcs12_file_url"].GetValue<string>(),
                JsonNode.Parse(puts[1].Body)["pkcs12_file_url"].GetValue<string>());
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task ReportsNodeThatFailedAndUpdatesTheRest()
        {
            _cppm.PutStatusByNode["uuid-sub1"] = 422;

            var results = await Execute(servers: "*");

            Assert.IsTrue(results.Any(r => !r.IsSuccess), Messages(results));
            StringAssert.Contains(Messages(results), "Updated HTTPS(RSA) on 'cppm-pub.example.com', but failed on 'cppm-sub1.example.com'");
            Assert.AreEqual(2, _cppm.Requests.Count(r => r.Method == "PUT"));
            Assert.AreEqual(2, _hub.RevokedTokens.Distinct().Count());
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task StopsWhenHubCannotPrepareDownload()
        {
            _hub.RejectPrepare = true;

            var results = await Execute(servers: "*");

            Assert.IsTrue(results.Any(r => !r.IsSuccess), Messages(results));
            StringAssert.Contains(Messages(results), "'cppm-sub1.example.com': could not prepare temporary certificate download on Management Hub");
            StringAssert.Contains(Messages(results), "'cppm-pub.example.com': not attempted");
            Assert.AreEqual(1, _hub.PreparedRequests.Count);
            Assert.AreEqual(0, _cppm.Requests.Count(r => r.Method == "PUT"));
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task ConfirmsLocalNodeWhenConnectionDropsDuringHttpsUpdate()
        {
            // ClearPass restarts its web server while applying the certificate, so the PUT gets no answer
            _cppm.DropConnectionOnPut = true;
            _cppm.CertInstalledByPut = _cert.ExportCertificatePem();

            var results = await Execute();

            Assert.IsTrue(results.All(r => r.IsSuccess), Messages(results));
            StringAssert.Contains(results.Last().Message, "updated HTTPS(RSA) on 'cppm-pub.example.com'");
            Assert.AreEqual(1, _hub.RevokedTokens.Count);
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task FailsWhenConnectionDropsAndCertificateWasNotInstalled()
        {
            _cppm.DropConnectionOnPut = true;

            var results = await Execute();

            Assert.IsTrue(results.Any(r => !r.IsSuccess), Messages(results));
            StringAssert.Contains(Messages(results), "'cppm-pub.example.com': connection failed");
            Assert.AreEqual(1, _hub.RevokedTokens.Count);
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task FailsWhenConnectionDropsUpdatingAnotherNode()
        {
            // only the node serving the API restarts under the request, so for another node no answer is a failure
            _cppm.DropConnectionOnPut = true;
            _cppm.CertInstalledByPut = _cert.ExportCertificatePem();

            var results = await Execute(servers: "cppm-sub1.example.com");

            Assert.IsTrue(results.Any(r => !r.IsSuccess), Messages(results));
            StringAssert.Contains(Messages(results), "'cppm-sub1.example.com': connection failed");
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task DeploysToSingleHttpsSlotOfOlderClearPass()
        {
            var results = await Execute(serviceName: "HTTPS");

            Assert.IsTrue(results.All(r => r.IsSuccess), Messages(results));
            Assert.AreEqual("/api/server-cert/name/uuid-pub/HTTPS", _cppm.Requests.Single(r => r.Method == "PUT").Path);
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task SuggestsOlderSlotNameWhenHttpsSlotIsNotFound()
        {
            _cppm.PutStatus = 404;

            var results = await Execute();

            Assert.IsTrue(results.Any(r => !r.IsSuccess), Messages(results));
            StringAssert.Contains(Messages(results), "HTTP 404");
            StringAssert.Contains(Messages(results), "ClearPass 6.9 and earlier");
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        [DataRow(true, DisplayName = "cert_file as PEM")]
        [DataRow(false, DisplayName = "cert_file as base64")]
        public async Task SkipsWhenCertificateAlreadyInstalled(bool asPem)
        {
            _cppm.SetInstalledCert("uuid-pub", "HTTPS(RSA)", asPem ? _cert.ExportCertificatePem() : Convert.ToBase64String(_cert.RawData));

            var results = await Execute();

            Assert.IsTrue(results.All(r => r.IsSuccess), Messages(results));
            StringAssert.Contains(results.Last().Message, "already has this certificate");
            Assert.AreEqual(0, _cppm.Requests.Count(r => r.Method == "PUT"));
            Assert.AreEqual(0, _hub.PreparedRequests.Count);
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task DeploysWhenInstalledCertificateCannotBeRead()
        {
            _cppm.SetInstalledCert("uuid-pub", "HTTPS(RSA)", "not a certificate");

            var results = await Execute();

            Assert.IsTrue(results.All(r => r.IsSuccess), Messages(results));
            Assert.AreEqual(1, _cppm.Requests.Count(r => r.Method == "PUT"));
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task TreatsNotModifiedAsAlreadyUpToDate()
        {
            _cppm.PutStatus = 304;

            var results = await Execute();

            Assert.IsTrue(results.All(r => r.IsSuccess && !r.IsWarning), Messages(results));
            StringAssert.Contains(results.Last().Message, "already has this certificate");
            Assert.AreEqual(1, _cppm.Requests.Count(r => r.Method == "PUT"));
            Assert.AreEqual(1, _hub.RevokedTokens.Count);
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task ReportsRejectedDownloadUrlAndRevokesTempDownload()
        {
            _cppm.PutStatus = 422;

            var results = await Execute();

            Assert.IsTrue(results.Any(r => !r.IsSuccess), Messages(results));
            StringAssert.Contains(Messages(results), "HTTP 422: Could not fetch certificate");
            StringAssert.Contains(Messages(results), "pkcs12_file_url: URL is not trusted");
            StringAssert.Contains(Messages(results), "Trust List");
            Assert.AreEqual(1, _hub.RevokedTokens.Count);
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task PreviewReportsChangesWithoutModifyingClearPassOrStagingDownload()
        {
            var results = await Execute(servers: "*", isPreviewOnly: true);

            Assert.IsTrue(results.All(r => r.IsSuccess), Messages(results));
            StringAssert.Contains(results.Last().Message, "Would update HTTPS(RSA)");
            Assert.AreEqual(0, _cppm.Requests.Count(r => r.Method == "PUT"));
            Assert.AreEqual(0, _hub.PreparedRequests.Count);
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task RejectsKeyTypeMismatchForHttpsEccWithRsaCert()
        {
            var results = await Execute(serviceName: "HTTPS(ECC)");

            Assert.IsTrue(results.Any(r => !r.IsSuccess), Messages(results));
            StringAssert.Contains(Messages(results), "does not have an ECDSA key");
            Assert.AreEqual(0, _cppm.Requests.Count);
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task FailsFastWhenRequestedClusterNodeIsMissing()
        {
            var results = await Execute(servers: "cppm-missing.example.com");

            Assert.IsTrue(results.Any(r => !r.IsSuccess), Messages(results));
            StringAssert.Contains(Messages(results), "no ClearPass cluster node matched");
            Assert.AreEqual(0, _cppm.Requests.Count(r => r.Method == "PUT"));
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task ReportsAuthFailureClearly()
        {
            var results = await Execute(clientSecret: "wrong-secret");

            Assert.IsTrue(results.Any(r => !r.IsSuccess), Messages(results));
            StringAssert.Contains(Messages(results), "could not sign in to ClearPass");
        }

        [TestMethod, TestCategory("ArubaClearPass")]
        public async Task ValidatesRequiredSettings()
        {
            var provider = new ArubaClearPass();
            var config = new DeploymentTaskConfig
            {
                Parameters = new List<ProviderParameterSetting>
                {
                    new("cppm_address", "not-a-url"),
                    new("service_name", "InvalidSlot")
                }
            };

            var execParams = new DeploymentTaskExecutionParams(
                null, null, new ManagedCertificate { Id = "cert-1" }, config,
                credentials: new Dictionary<string, string>(),
                isPreviewOnly: false,
                provider.GetDefinition(null),
                new DeploymentContext { IsManagementHubAvailable = true },
                CancellationToken.None);

            var results = await provider.Validate(execParams);
            Assert.AreEqual(3, results.Count(r => !r.IsSuccess), Messages(results));
        }

        private async Task<List<ActionResult>> Execute(
            string serviceName = "HTTPS(RSA)",
            string servers = null,
            string clientId = "certify-client",
            string clientSecret = "super-secret",
            bool isPreviewOnly = false)
        {
            var provider = new ArubaClearPass();
            var parameters = new List<ProviderParameterSetting>
            {
                new("cppm_address", _cppm.BaseAddress),
                new("service_name", serviceName),
                new("allow_invalid_tls", "false")
            };

            if (servers != null)
            {
                parameters.Add(new("servers", servers));
            }

            var config = new DeploymentTaskConfig
            {
                ChallengeProvider = CredentialTypes.ArubaClearPass,
                Parameters = parameters
            };

            var credentials = new Dictionary<string, string>
            {
                ["client_id"] = clientId,
                ["client_secret"] = clientSecret
            };

            var managedCert = new ManagedCertificate
            {
                Id = "mc-clearpass-1",
                Name = "cppm.example.com",
                CertificatePath = _pfxPath
            };

            var context = new DeploymentContext
            {
                IsManagementHubAvailable = true,
                HubAssignedInstanceId = "inst-test-1",
                ManagementHubApiClient = _hub.CreateClient()
            };

            var execParams = new DeploymentTaskExecutionParams(
                null, null, managedCert, config, credentials, isPreviewOnly,
                provider.GetDefinition(null), context, CancellationToken.None);

            return await provider.Execute(execParams);
        }

        private static string Messages(IEnumerable<ActionResult> results)
            => string.Join(" | ", results.Select(r => $"{(r.IsSuccess ? "OK" : "ERR")}: {r.Message}"));

        private sealed class FakeHub : IDisposable
        {
            private readonly FakeHttpServer _server;
            private readonly HttpClient _http = new();

            public List<JsonObject> PreparedRequests { get; } = new();
            public List<string> RevokedTokens { get; } = new();
            public string LastToken { get; private set; }
            public string LastDownloadUrl { get; private set; }
            public string LastPassphrase { get; private set; }

            /// <summary>
            /// If true, the hub refuses to prepare a download
            /// </summary>
            public bool RejectPrepare { get; set; }

            public FakeHub()
            {
                _server = new FakeHttpServer(Handle);
            }

            public Certify.Server.Hub.Api.Client CreateClient()
                => new(_http) { BaseUrl = _server.Address + "/" };

            private FakeHttpResponse Handle(FakeHttpRequest req)
            {
                if (req.Method == "POST" && req.Path.StartsWith("/api/v1/certificate/", StringComparison.Ordinal) && req.Path.EndsWith("/temp", StringComparison.Ordinal))
                {
                    var body = JsonNode.Parse(req.Body).AsObject();
                    PreparedRequests.Add(body);

                    if (RejectPrepare)
                    {
                        return new FakeHttpResponse(503, "application/json", "{\"detail\":\"The instance is not connected.\"}");
                    }

                    LastToken = "testtoken-" + Guid.NewGuid().ToString("N");
                    var relativeUrl = $"/api/v1/certificate/temp/{LastToken}.pfx";
                    LastDownloadUrl = _server.Address + relativeUrl;
                    LastPassphrase = "ephemeral-passphrase-123";

                    var maxDownloads = body["MaxDownloads"]?.GetValue<int>() ?? body["maxDownloads"]?.GetValue<int>() ?? 1;
                    var ttlSeconds = body["TtlSeconds"]?.GetValue<int>() ?? body["ttlSeconds"]?.GetValue<int>() ?? 120;

                    var response = new JsonObject
                    {
                        ["token"] = LastToken,
                        ["relativeUrl"] = relativeUrl,
                        ["downloadUrl"] = LastDownloadUrl,
                        ["passphrase"] = LastPassphrase,
                        ["expiresAt"] = DateTimeOffset.UtcNow.AddSeconds(ttlSeconds).ToString("O"),
                        ["maxDownloads"] = maxDownloads
                    };

                    return new FakeHttpResponse(200, "application/json", response.ToJsonString());
                }

                if (req.Method == "DELETE" && req.Path.StartsWith("/api/v1/certificate/temp/", StringComparison.Ordinal))
                {
                    var token = Uri.UnescapeDataString(req.Path.Substring("/api/v1/certificate/temp/".Length));
                    RevokedTokens.Add(token);
                    return new FakeHttpResponse(204, "text/plain", "");
                }

                return new FakeHttpResponse(404, "application/json", "{\"detail\":\"Not found\"}");
            }

            public void Dispose()
            {
                _http.Dispose();
                _server.Dispose();
            }
        }

        private sealed class FakeClearPass : IDisposable
        {
            private readonly FakeHttpServer _server;
            private readonly string _expectedClientId;
            private readonly string _expectedClientSecret;
            private readonly string _token = "cp-access-token-" + Guid.NewGuid().ToString("N");
            private readonly List<JsonObject> _nodes = new();
            private readonly Dictionary<string, string> _installedCertFile = new(StringComparer.OrdinalIgnoreCase);
            private readonly string _otherCertFile = CreateOtherCertPem();

            /// <summary>
            /// Requests received. Path is the request target as it was sent, with any percent-encoding kept.
            /// </summary>
            public List<(string Method, string Path, string Body)> Requests { get; } = new();
            public string BaseAddress => _server.Address;

            /// <summary>
            /// Status returned for a valid certificate PUT
            /// </summary>
            public int PutStatus { get; set; } = 200;

            /// <summary>
            /// Status returned for a certificate PUT to a given node (by server uuid), in place of PutStatus
            /// </summary>
            public Dictionary<string, int> PutStatusByNode { get; } = new();

            /// <summary>
            /// If true, a certificate PUT gets no answer: the connection is closed, as when ClearPass restarts its web server
            /// </summary>
            public bool DropConnectionOnPut { get; set; }

            /// <summary>
            /// The certificate a slot holds after a PUT which succeeds or gets no answer. If not set, the slot is left as it was.
            /// </summary>
            public string CertInstalledByPut { get; set; }

            public FakeClearPass(string clientId, string clientSecret)
            {
                _expectedClientId = clientId;
                _expectedClientSecret = clientSecret;
                _server = new FakeHttpServer(Handle);
            }

            public void AddNode(string uuid, string name, string ip, bool isLocal)
            {
                _nodes.Add(new JsonObject
                {
                    ["server_uuid"] = uuid,
                    ["name"] = name,
                    ["fqdn"] = name,
                    ["server_dns_name"] = name,
                    ["management_ip"] = ip,
                    ["server_ip"] = ip,
                    ["local_server"] = isLocal
                });
            }

            public void SetInstalledCert(string uuid, string serviceName, string certFile)
            {
                _installedCertFile[$"{uuid}|{serviceName}"] = certFile;
            }

            private static string CreateOtherCertPem()
            {
                using var key = RSA.Create(2048);
                var request = new CertificateRequest("CN=cppm-default.example.com", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
                return cert.ExportCertificatePem();
            }

            private FakeHttpResponse Handle(FakeHttpRequest req)
            {
                Requests.Add((req.Method, req.RawTarget, req.Body));

                if (req.Method == "POST" && req.Path == "/api/oauth")
                {
                    var body = JsonNode.Parse(req.Body).AsObject();
                    if (body["grant_type"]?.GetValue<string>() == "client_credentials"
                        && body["client_id"]?.GetValue<string>() == _expectedClientId
                        && body["client_secret"]?.GetValue<string>() == _expectedClientSecret)
                    {
                        return Json(200, new JsonObject { ["access_token"] = _token, ["token_type"] = "Bearer" });
                    }

                    return Json(401, new JsonObject { ["error"] = "invalid_client", ["error_description"] = "Invalid client credentials" });
                }

                if (!req.Headers.TryGetValue("Authorization", out var auth) || auth != $"Bearer {_token}")
                {
                    return Json(401, new JsonObject { ["detail"] = "Unauthorized" });
                }

                if (req.Method == "GET" && req.Path == "/api/cluster/server")
                {
                    var items = new JsonArray();
                    foreach (var n in _nodes)
                    {
                        items.Add(n.DeepClone());
                    }

                    return Json(200, new JsonObject
                    {
                        ["_embedded"] = new JsonObject { ["items"] = items }
                    });
                }

                if (req.Path.StartsWith("/api/server-cert/name/", StringComparison.Ordinal))
                {
                    var parts = req.Path.Substring("/api/server-cert/name/".Length).Split('/');
                    var uuid = Uri.UnescapeDataString(parts[0]);
                    var service = Uri.UnescapeDataString(parts[1]);
                    var key = $"{uuid}|{service}";

                    if (req.Method == "GET")
                    {
                        // the fields of the real response: there is no thumbprint, only the certificate itself
                        _installedCertFile.TryGetValue(key, out var certFile);
                        return Json(200, new JsonObject
                        {
                            ["service_id"] = 7,
                            ["service_name"] = service,
                            ["certificate_type"] = "HTTPS Server Certificate",
                            ["subject"] = "CN=cppm.example.com",
                            ["expiry_date"] = "Jan 01, 2027 00:00:00 UTC",
                            ["enabled"] = true,
                            ["cert_file"] = certFile ?? _otherCertFile
                        });
                    }

                    if (req.Method == "PUT")
                    {
                        var body = JsonNode.Parse(req.Body).AsObject();
                        if (string.IsNullOrWhiteSpace(body["pkcs12_file_url"]?.GetValue<string>())
                            || string.IsNullOrWhiteSpace(body["pkcs12_passphrase"]?.GetValue<string>()))
                        {
                            return Json(422, new JsonObject { ["detail"] = "pkcs12_file_url and pkcs12_passphrase are required" });
                        }

                        var status = PutStatusByNode.TryGetValue(uuid, out var nodeStatus) ? nodeStatus : PutStatus;

                        if (CertInstalledByPut != null && (DropConnectionOnPut || status == 200))
                        {
                            _installedCertFile[key] = CertInstalledByPut;
                        }

                        if (DropConnectionOnPut)
                        {
                            return null;
                        }

                        return status switch
                        {
                            304 => new FakeHttpResponse(304, "application/json", ""),
                            422 => Json(422, new JsonObject
                            {
                                ["detail"] = "Could not fetch certificate. URL not trusted or Cert File is empty.",
                                ["validation_messages"] = new JsonObject { ["pkcs12_file_url"] = new JsonArray("URL is not trusted") }
                            }),
                            _ => Json(status, new JsonObject { ["service_name"] = service })
                        };
                    }
                }

                return Json(404, new JsonObject { ["detail"] = "Not found" });
            }

            private static FakeHttpResponse Json(int status, JsonObject body)
                => new(status, "application/json", body.ToJsonString());

            public void Dispose() => _server.Dispose();
        }
    }
}
