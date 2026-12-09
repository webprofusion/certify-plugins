using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Certify.Config;
using Certify.Models;
using Certify.Models.Config;
using Certify.Providers.DeploymentTasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Certify.Tests.DeploymentTaskTests
{
    /// <summary>
    /// Runs the Kemp LoadMaster task against a local stand-in for the LoadMaster RESTful API (/access), which answers with the same XML response format
    /// </summary>
    [TestClass]
    public class DeploymentTasksKempLoadMaster : IntegrationTestBase
    {
        private FakeLoadMaster _lm;
        private string _pfxPath;
        private string _intermediateThumbprint;
        private string _intermediateName;

        [TestInitialize]
        public override void Setup()
        {
            base.Setup();

            _lm = new FakeLoadMaster("admin", "secret", "key+/=");
            var (pfxPath, intermediates) = TestCertificates.CreatePfxWithChain();
            _pfxPath = pfxPath;
            _intermediateThumbprint = intermediates[0];
            _intermediateName = $"certify-Test-Intermediate-1-{_intermediateThumbprint}";
        }

        [TestCleanup]
        public void Cleanup()
        {
            _lm?.Dispose();
            if (_pfxPath != null && File.Exists(_pfxPath))
            {
                File.Delete(_pfxPath);
            }
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ReplacesExistingCertificateAndAddsMissingIntermediate()
        {
            _lm.Certs.Add("www.example.com");

            var results = await Execute("www.example.com");

            Assert.IsTrue(results.All(r => r.IsSuccess), string.Join("; ", results.Select(r => r.Message)));

            var addCert = _lm.Requests.Single(r => r.Path == "/access/addcert");
            Assert.AreEqual("www.example.com", addCert.Query["cert"]);
            Assert.AreEqual("1", addCert.Query["replace"]);
            StringAssert.Contains(addCert.Body, "PRIVATE KEY-----");
            Assert.AreEqual(1, CountOf(addCert.Body, "-----BEGIN CERTIFICATE-----"), "only the leaf certificate is sent with the key");

            var addIntermediate = _lm.Requests.Single(r => r.Path == "/access/addintermediate");
            Assert.AreEqual(_intermediateName, addIntermediate.Query["cert"]);
            Assert.AreEqual(1, CountOf(addIntermediate.Body, "-----BEGIN CERTIFICATE-----"));
            Assert.IsFalse(addIntermediate.Body.Contains("PRIVATE KEY"));

            Assert.IsTrue(_lm.Requests.IndexOf(addIntermediate) < _lm.Requests.IndexOf(addCert), "intermediate is added before the certificate changes");
            Assert.IsFalse(_lm.Requests.Any(r => r.Path == "/access/listvs" || r.Path == "/access/modvs"), "Virtual Services are left alone unless a setting asks for them");
            Assert.IsTrue(_lm.Requests.All(r => r.Header("Authorization") == "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("admin:secret"))));

            // a second deployment does not add the intermediate again
            _lm.Requests.Clear();
            results = await Execute("www.example.com");

            Assert.IsTrue(results.All(r => r.IsSuccess));
            Assert.IsFalse(_lm.Requests.Any(r => r.Path == "/access/addintermediate"));
            Assert.AreEqual("1", _lm.Requests.Single(r => r.Path == "/access/addcert").Query["replace"]);
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task AddsNewCertificateWithoutReplace()
        {
            var results = await Execute("new.example.com");

            Assert.IsTrue(results.All(r => r.IsSuccess));
            Assert.AreEqual("0", _lm.Requests.Single(r => r.Path == "/access/addcert").Query["replace"]);
            StringAssert.Contains(results.Last().Message, "Virtual Services");
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task PreviewMakesNoChanges()
        {
            _lm.Certs.Add("www.example.com");

            var results = await Execute("www.example.com", isPreviewOnly: true);

            Assert.IsTrue(results.All(r => r.IsSuccess));
            StringAssert.Contains(results.Single().Message, "Would replace certificate 'www.example.com'");
            StringAssert.Contains(results.Single().Message, "1 intermediate certificate");
            Assert.IsFalse(_lm.Requests.Any(r => r.Method == "POST"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ReportsLoadMasterError()
        {
            _lm.AddCertError = "Invalid certificate";

            var results = await Execute("www.example.com");

            var failure = results.Single(r => !r.IsSuccess);
            StringAssert.Contains(failure.Message, "Invalid certificate");
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task IntermediateFailureIsWarningOnly()
        {
            _lm.AddIntermediateError = "Filename already exists";

            var results = await Execute("www.example.com");

            Assert.IsTrue(results.All(r => r.IsSuccess));
            Assert.IsTrue(results.Any(r => r.IsWarning && r.Message.Contains("Filename already exists")));
            Assert.IsTrue(_lm.Requests.Any(r => r.Path == "/access/addcert"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task SkipsIntermediateStoredUnderAnotherName()
        {
            // the intermediate as a first deployment stores it, renamed as if the LoadMaster or an administrator had added it
            await Execute("www.example.com");
            _lm.Intermediates["R11"] = _lm.Intermediates[_intermediateName];
            _lm.Intermediates.Remove(_intermediateName);
            _lm.Intermediates["broken"] = "not a certificate";
            _lm.Intermediates[$"certify-ca-{new string('0', 40)}"] = "another intermediate this task added";
            _lm.Requests.Clear();

            var results = await Execute("www.example.com");

            Assert.IsTrue(results.All(r => r.IsSuccess && !r.IsWarning), string.Join("; ", results.Select(r => r.Message)));
            Assert.IsFalse(_lm.Requests.Any(r => r.Path == "/access/addintermediate"));
            Assert.IsTrue(_lm.Requests.Any(r => r.Path == "/access/readintermediate" && r.Query["cert"] == "R11"));
            Assert.IsFalse(_lm.Requests.Any(r => r.Path == "/access/readintermediate" && r.Query["cert"].StartsWith("certify-")), "intermediates this task named are matched by name");
            Assert.IsTrue(_lm.Requests.Any(r => r.Path == "/access/addcert"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task RecognisesIntermediateNamedByEarlierVersion()
        {
            _lm.Intermediates[$"certify-ca-{_intermediateThumbprint}"] = "";
            _lm.Intermediates["R11"] = "";

            var results = await Execute("www.example.com");

            Assert.IsTrue(results.All(r => r.IsSuccess));
            Assert.IsFalse(_lm.Requests.Any(r => r.Path == "/access/addintermediate" || r.Path == "/access/readintermediate"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ReassignsCertificateOnVirtualServicesUsingIt()
        {
            _lm.Certs.Add("www.example.com");
            _lm.Certs.Add("other");
            _lm.AddVirtualService("Web", "other", "www.example.com");
            _lm.AddVirtualService(null, "www.example.com");
            _lm.AddVirtualService("Other", "other");

            var results = await Execute("www.example.com", reassign: true);

            Assert.IsTrue(results.All(r => r.IsSuccess), string.Join("; ", results.Select(r => r.Message)));
            Assert.IsTrue(results.Any(r => r.Message.Contains("reassigned on Virtual Service 'Web' (10.0.0.1:443)")));
            Assert.IsTrue(results.Any(r => r.Message.Contains("reassigned on Virtual Service 10.0.0.2:443")));

            var changes = _lm.Requests.Where(r => r.Path == "/access/modvs").Select(r => $"{r.Query["vs"]}={r.Query["CertFile"]}").ToList();
            CollectionAssert.AreEqual(new[] { "1=other", "1=other www.example.com", "2=", "2=www.example.com" }, changes);
            Assert.IsTrue(_lm.Requests.FindIndex(r => r.Path == "/access/modvs") > _lm.Requests.FindIndex(r => r.Path == "/access/addcert"), "the certificate is replaced before it is reassigned");
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task NewCertificateIsNotReassigned()
        {
            _lm.AddVirtualService("Other", "other");

            var results = await Execute("new.example.com", reassign: true);

            Assert.IsTrue(results.All(r => r.IsSuccess));
            Assert.IsFalse(_lm.Requests.Any(r => r.Path == "/access/listvs" || r.Path == "/access/modvs"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task PreviewReportsVirtualServicesToReassign()
        {
            _lm.Certs.Add("www.example.com");
            _lm.AddVirtualService("Web", "www.example.com");
            _lm.AddVirtualService("Web", "www.example.com");
            _lm.AddVirtualService("Mail", "other");

            var results = await Execute("www.example.com", isPreviewOnly: true, reassign: true);

            Assert.IsTrue(results.All(r => r.IsSuccess));
            StringAssert.Contains(results.Single().Message, "Would unassign and reassign it on Virtual Services 'Web' (10.0.0.1:443), 'Web' (10.0.0.2:443).");
            Assert.IsFalse(_lm.Requests.Any(r => r.Method == "POST" || r.Path == "/access/modvs"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ReportsVirtualServicesCannotBeListed()
        {
            _lm.Certs.Add("www.example.com");
            _lm.ListVsError = "Command not permitted";

            var results = await Execute("www.example.com", reassign: true);

            var failure = results.Single(r => !r.IsSuccess);
            StringAssert.Contains(failure.Message, "could not list the Virtual Services");
            StringAssert.Contains(failure.Message, "Command not permitted");
            Assert.IsTrue(_lm.Requests.Any(r => r.Path == "/access/addcert"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ReportsCertificateLeftUnassigned()
        {
            _lm.Certs.Add("www.example.com");
            _lm.AddVirtualService("Web", "www.example.com");
            _lm.AddVirtualService("Mail", "www.example.com");
            _lm.ModVsError = r => r.Query["vs"] == "1" && r.Query["CertFile"] != "" ? "Invalid certificate list" : null;

            var results = await Execute("www.example.com", reassign: true);

            var failure = results.Single(r => !r.IsSuccess);
            StringAssert.Contains(failure.Message, "was unassigned from Virtual Service 'Web' (10.0.0.1:443) and could not be reassigned: Invalid certificate list.");
            Assert.AreEqual(3, _lm.Requests.Count(r => r.Path == "/access/modvs" && r.Query["vs"] == "1"), "reassigning is tried twice");
            Assert.IsTrue(results.Any(r => r.IsSuccess && r.Message.Contains("reassigned on Virtual Service 'Mail' (10.0.0.2:443)")), "the other Virtual Services are still updated");
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task CancellingFinishesReassigningTheCurrentVirtualService()
        {
            _lm.Certs.Add("www.example.com");
            _lm.AddVirtualService("Web", "www.example.com");
            _lm.AddVirtualService("Mail", "www.example.com");

            // cancelled as the first Virtual Service has its certificate unassigned
            using var cancellation = new CancellationTokenSource();
            _lm.ModVsError = r =>
            {
                cancellation.Cancel();
                return null;
            };

            await Assert.ThrowsExactlyAsync<OperationCanceledException>(() => Execute("www.example.com", reassign: true, cancellationToken: cancellation.Token));

            var changes = _lm.Requests.Where(r => r.Path == "/access/modvs").Select(r => $"{r.Query["vs"]}={r.Query["CertFile"]}").ToList();
            CollectionAssert.AreEqual(new[] { "1=", "1=www.example.com" }, changes, "the certificate is reassigned, and the next Virtual Service is not started");
        }

        // a LoadMaster holding an intermediate certificate it cannot read answers listintermediate with the openssl error and its own headers in the body
        private const string UnreadableIntermediateOutput = "unable to load certificate\n140023973144384:error:0909006C:PEM routines:get_name:no start line:crypto/pem/pem_lib.c:745:Expecting: TRUSTED CERTIFICATE\n";

        [TestMethod, TestCategory("KempLoadMaster")]
        [DataRow("Content-Type: text/xml\nStatus: 500\n\n<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<Response stat=\"500\" code=\"fail\">\n<Error>cannot read cert</Error>\n</Response>")]
        [DataRow("Content-Type: text/json\nStatus: 500\n\n{\n\"code\": 500,\n\"message\": \"cannot read cert\",\n\"status\": \"fail\"\n}")]
        public async Task DeploysWhenIntermediatesCannotBeListed(string response)
        {
            _lm.Certs.Add("www.example.com");
            _lm.ListIntermediateResponse = UnreadableIntermediateOutput + response;

            var results = await Execute("www.example.com");

            Assert.IsTrue(results.All(r => r.IsSuccess), string.Join("; ", results.Select(r => r.Message)));

            var warning = results.Single(r => r.IsWarning);
            StringAssert.Contains(warning.Message, "could not list the intermediate certificates");
            StringAssert.Contains(warning.Message, "cannot read cert");
            StringAssert.Contains(warning.Message, "PEM routines:get_name:no start line");
            Assert.IsFalse(warning.Message.Contains("Content-Type"));
            Assert.IsFalse(warning.Message.Contains("Check the LoadMaster Address"));

            Assert.AreEqual(_intermediateName, _lm.Requests.Single(r => r.Path == "/access/addintermediate").Query["cert"]);
            Assert.AreEqual("1", _lm.Requests.Single(r => r.Path == "/access/addcert").Query["replace"]);

            // while the list is unavailable the intermediate is found by its name, so it is not added again and there is nothing to warn about
            _lm.Requests.Clear();
            results = await Execute("www.example.com");

            Assert.IsTrue(results.All(r => r.IsSuccess && !r.IsWarning), string.Join("; ", results.Select(r => r.Message)));
            Assert.IsTrue(results.Any(r => r.Message.Contains("could not list the intermediate certificates") && r.Message.Contains("found those in the certificate chain by name") && r.Message.Contains("cannot read cert")));
            Assert.AreEqual(_intermediateName, _lm.Requests.Single(r => r.Path == "/access/readintermediate").Query["cert"]);
            Assert.IsFalse(_lm.Requests.Any(r => r.Path == "/access/addintermediate"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task PreviewReportsIntermediatesCannotBeListed()
        {
            _lm.ListIntermediateResponse = UnreadableIntermediateOutput;

            var results = await Execute("www.example.com", isPreviewOnly: true);

            Assert.IsTrue(results.All(r => r.IsSuccess));
            StringAssert.Contains(results.Single(r => r.IsWarning).Message, "unable to load certificate");
            StringAssert.Contains(results.Last().Message, "Would add new certificate 'www.example.com' and add 1 intermediate certificate");
            Assert.IsFalse(_lm.Requests.Any(r => r.Method == "POST"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ReportsAccessDenied()
        {
            var results = await Execute("www.example.com", credentials: UserCredentials("wrong"));

            var failure = results.Single(r => !r.IsSuccess);
            StringAssert.Contains(failure.Message, "access denied");
            StringAssert.Contains(failure.Message, "username and password");
            Assert.IsFalse(_lm.Requests.Any(r => r.Method == "POST"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task SignsInWithApiKey()
        {
            _lm.Certs.Add("www.example.com");

            var results = await Execute("www.example.com", credentials: ApiKeyCredentials("key+/="));

            Assert.IsTrue(results.All(r => r.IsSuccess), string.Join("; ", results.Select(r => r.Message)));
            Assert.IsTrue(_lm.Requests.Count >= 3);
            Assert.IsTrue(_lm.Requests.All(r => r.Query.GetValueOrDefault("apikey") == "key+/=" && r.Header("Authorization") == null), "every request sends the API key, and no basic authentication");

            var addCert = _lm.Requests.Single(r => r.Path == "/access/addcert");
            Assert.AreEqual("www.example.com", addCert.Query["cert"]);
            Assert.AreEqual("1", addCert.Query["replace"]);
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ApiKeyIsUsedWhenUsernameAlsoSet()
        {
            var credentials = UserCredentials("secret");
            credentials["api_key"] = "key+/=";

            var results = await Execute("www.example.com", credentials: credentials);

            Assert.IsTrue(results.All(r => r.IsSuccess));
            Assert.IsTrue(_lm.Requests.All(r => r.Header("Authorization") == null));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ReportsWrongApiKey()
        {
            var results = await Execute("www.example.com", credentials: ApiKeyCredentials("wrong"));

            var failure = results.Single(r => !r.IsSuccess);
            StringAssert.Contains(failure.Message, "access denied");
            StringAssert.Contains(failure.Message, "API key");
            Assert.IsFalse(_lm.Requests.Any(r => r.Method == "POST"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task RequiresCredentials()
        {
            var results = await Execute("www.example.com", credentials: new Dictionary<string, string> { { "username", "admin" } });

            StringAssert.Contains(results.Single(r => !r.IsSuccess).Message, "API key, or a username and password");
            Assert.AreEqual(0, _lm.Requests.Count);
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task PreviewBeforeCertificateIssuedChecksSignIn()
        {
            var results = await Execute("www.example.com", isPreviewOnly: true, credentials: ApiKeyCredentials("key+/="), certificatePath: "");

            StringAssert.Contains(results.Single().Message, "Signed in to LoadMaster");
            StringAssert.Contains(results.Single().Message, "No certificate has been issued yet");
            Assert.IsFalse(_lm.Requests.Any(r => r.Method == "POST"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ReportsNonLoadMasterResponse()
        {
            _lm.ReturnHtml = true;

            var results = await Execute("www.example.com", credentials: ApiKeyCredentials("key+/="));

            var failure = results.Single(r => !r.IsSuccess);
            StringAssert.Contains(failure.Message, "unexpected response to 'listcert'");
            StringAssert.Contains(failure.Message, "Check the LoadMaster Address");
            StringAssert.Contains(failure.Message, "Response: <!DOCTYPE html>");
            Assert.IsFalse(failure.Message.Contains("key+/="));
            Assert.IsFalse(failure.Message.Contains("key%2B%2F%3D"));
        }

        [TestMethod, TestCategory("KempLoadMaster")]
        public async Task ValidatesSettings()
        {
            var provider = new KempLoadMaster();

            async Task<List<ActionResult>> validate(string address, string certName, Dictionary<string, string> credentials = null) => await provider.Validate(CreateParams(address, certName, credentials ?? UserCredentials("secret"), false));

            Assert.AreEqual(0, (await validate("https://192.168.1.10", "www.example.com")).Count);
            Assert.AreEqual(0, (await validate("https://192.168.1.10", "www.example.com", ApiKeyCredentials("abc"))).Count);
            Assert.IsTrue((await validate("https://192.168.1.10", "www.example.com", new Dictionary<string, string>())).Any(r => !r.IsSuccess));
            Assert.IsTrue((await validate("https://192.168.1.10", "www.example.com", new Dictionary<string, string> { { "api_key", " " }, { "username", "admin" } })).Any(r => !r.IsSuccess));
            Assert.AreEqual(0, (await validate("https://lm.example.com:8443/", "wildcard_example.com")).Count);
            Assert.IsTrue((await validate("", "www.example.com")).Any(r => !r.IsSuccess));
            Assert.IsTrue((await validate("192.168.1.10", "www.example.com")).Any(r => !r.IsSuccess));
            Assert.IsTrue((await validate("ftp://192.168.1.10", "www.example.com")).Any(r => !r.IsSuccess));
            Assert.IsTrue((await validate("https://192.168.1.10", "")).Any(r => !r.IsSuccess));
            Assert.IsTrue((await validate("https://192.168.1.10", "*.example.com")).Any(r => !r.IsSuccess));
            Assert.IsTrue((await validate("https://192.168.1.10", "my cert")).Any(r => !r.IsSuccess));
            Assert.IsTrue((await validate("https://192.168.1.10", "replacement.example.com")).Any(r => !r.IsSuccess));
        }

        private static Dictionary<string, string> UserCredentials(string password) => new Dictionary<string, string> { { "username", "admin" }, { "password", password } };

        private static Dictionary<string, string> ApiKeyCredentials(string apiKey) => new Dictionary<string, string> { { "api_key", apiKey }, { "username", "" }, { "password", "" } };

        private async Task<List<ActionResult>> Execute(string certName, bool isPreviewOnly = false, Dictionary<string, string> credentials = null, string certificatePath = null, bool reassign = false, CancellationToken cancellationToken = default)
        {
            var execParams = CreateParams(_lm.Address, certName, credentials ?? UserCredentials("secret"), isPreviewOnly, cancellationToken);
            if (reassign)
            {
                execParams.Settings.Parameters.Add(new ProviderParameterSetting("reassign_virtual_services", "true"));
            }

            if (certificatePath != null)
            {
                ((ManagedCertificate)execParams.Subject).CertificatePath = certificatePath;
            }

            return await new KempLoadMaster().Execute(execParams);
        }

        private DeploymentTaskExecutionParams CreateParams(string address, string certName, Dictionary<string, string> credentials, bool isPreviewOnly, CancellationToken cancellationToken = default)
        {
            var config = new DeploymentTaskConfig
            {
                TaskTypeId = KempLoadMaster.Definition.Id,
                TaskName = "Kemp LoadMaster test",
                ChallengeProvider = CredentialTypes.KempLoadMaster,
                Parameters = new List<ProviderParameterSetting>
                {
                    new ProviderParameterSetting("lm_address", address),
                    new ProviderParameterSetting("cert_name", certName)
                }
            };

            var managedCert = GetMockManagedCertificate("KempTest", "1", "www.example.com", PrimaryIISRoot);
            managedCert.CertificatePath = _pfxPath;

            return new DeploymentTaskExecutionParams(_log, null, managedCert, config, credentials, isPreviewOnly, KempLoadMaster.Definition, new DeploymentContext(), cancellationToken);
        }

        private static int CountOf(string text, string value) => (text.Length - text.Replace(value, "").Length) / value.Length;

        /// <summary>
        /// Stand-in for the LoadMaster RESTful API: listcert, listintermediate, addcert, addintermediate, listvs and modvs with basic authentication or an API key
        /// </summary>
        private sealed class FakeLoadMaster : IDisposable
        {
            private readonly FakeHttpServer _server;
            private readonly string _expectedAuth;
            private readonly string _expectedApiKey;

            public string Address => _server.Address;
            public List<FakeHttpRequest> Requests => _server.Requests;
            public HashSet<string> Certs { get; } = new HashSet<string>();
            public Dictionary<string, string> Intermediates { get; } = new Dictionary<string, string>();
            public string AddCertError { get; set; }
            public string AddIntermediateError { get; set; }
            public string ListIntermediateResponse { get; set; }
            public bool ReturnHtml { get; set; }
            public List<FakeVirtualService> VirtualServices { get; } = new List<FakeVirtualService>();
            public string ListVsError { get; set; }
            public Func<FakeHttpRequest, string> ModVsError { get; set; }

            public FakeVirtualService AddVirtualService(string nickName, params string[] certFiles)
            {
                var index = VirtualServices.Count + 1;
                var vs = new FakeVirtualService { Index = index.ToString(), Address = $"10.0.0.{index}", NickName = nickName, CertFiles = certFiles.ToList() };
                VirtualServices.Add(vs);
                return vs;
            }

            public FakeLoadMaster(string username, string password, string apiKey)
            {
                _expectedAuth = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{username}:{password}"));
                _expectedApiKey = apiKey;
                _server = new FakeHttpServer(Handle);
            }

            private FakeHttpResponse Handle(FakeHttpRequest r)
            {
                if (r.Header("Authorization") != _expectedAuth && r.Query.GetValueOrDefault("apikey") != _expectedApiKey)
                {
                    return new FakeHttpResponse(401, "text/html", "<html>Unauthorized</html>");
                }

                if (ReturnHtml)
                {
                    var echoed = r.Query.TryGetValue("apikey", out var key) ? $" /access/listcert?apikey={Uri.EscapeDataString(key)} ({key})" : "";
                    return new FakeHttpResponse(200, "text/html", $"<!DOCTYPE html><html><body>Login{echoed}</body></html>");
                }

                switch (r.Path)
                {
                    case "/access/listcert":
                        return Ok(List(Certs));
                    case "/access/listintermediate":
                        return ListIntermediateResponse != null ? new FakeHttpResponse(200, "text/xml", ListIntermediateResponse) : Ok(List(Intermediates.Keys));
                    case "/access/readintermediate":
                        return Intermediates.TryGetValue(r.Query["cert"], out var pem) ? Ok($"<Data><certificate>{pem}</certificate></Data>") : Fail("Unknown certificate");
                    case "/access/addcert":
                        if (AddCertError != null)
                        {
                            return Fail(AddCertError);
                        }

                        if (Certs.Contains(r.Query["cert"]) && r.Query.GetValueOrDefault("replace") != "1")
                        {
                            return Fail("Filename already exists");
                        }

                        Certs.Add(r.Query["cert"]);
                        return Ok("Certificate Successfully Installed");
                    case "/access/addintermediate":
                        if (AddIntermediateError != null)
                        {
                            return Fail(AddIntermediateError);
                        }

                        Intermediates[r.Query["cert"]] = r.Body;
                        return Ok("Intermediate Certificate Successfully Installed");
                    case "/access/listvs":
                        return ListVsError != null ? Fail(ListVsError) : Ok("<Data>" + string.Concat(VirtualServices.Select(vs => $"<VS>{vs.Xml}</VS>")) + "</Data>");
                    case "/access/modvs":
                        var target = VirtualServices.SingleOrDefault(vs => vs.Index == r.Query["vs"]);
                        if (target == null)
                        {
                            return Fail("Unknown VS");
                        }

                        if (ModVsError?.Invoke(r) is string modVsError)
                        {
                            return Fail(modVsError);
                        }

                        target.CertFiles = r.Query["CertFile"].Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
                        return Ok($"<Data>{target.Xml}</Data>");
                    default:
                        return Fail("Unknown command");
                }
            }

            private static string List(IEnumerable<string> names) => "<Data>" + string.Concat(names.Select(n => $"<cert><name>{n}</name><type>RSA</type></cert>")) + "</Data>";

            private static FakeHttpResponse Ok(string success) => new FakeHttpResponse(200, "text/xml", $"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<Response stat=\"200\" code=\"ok\">\n<Success>{success}</Success>\n</Response>");

            private static FakeHttpResponse Fail(string error) => new FakeHttpResponse(422, "text/xml", $"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<Response stat=\"422\" code=\"fail\">\n<Error>{error}</Error>\n</Response>");

            public void Dispose() => _server.Dispose();
        }

        private sealed class FakeVirtualService
        {
            public string Index { get; set; }
            public string Address { get; set; }
            public string NickName { get; set; }
            public List<string> CertFiles { get; set; }

            public string Xml => $"<Status>Up</Status><Index>{Index}</Index><VSAddress>{Address}</VSAddress><VSPort>443</VSPort><Layer>7</Layer>"
                + (NickName != null ? $"<NickName>{NickName}</NickName>" : "") + "<Enable>Y</Enable>"
                + $"<CertFile>{string.Join(" ", CertFiles)}</CertFile><Protocol>tcp</Protocol><MasterVSID>0</MasterVSID>";
        }
    }
}
