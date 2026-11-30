using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Certify.Models;
using Certify.Models.Config;
using Certify.Models.Config.Migration;
using Certify.Plugin.CertificateManagers.Providers.SimpleAcme;
using Certify.Plugin.CertificateManagers.Providers.WinAcme;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Tests.Plugin.CertificateManagers
{
    /// <summary>
    /// Migration of win-acme renewals: what the preview proposes, what secrets resolve to, and how the source is
    /// disabled, restored and removed
    /// </summary>
    [TestClass]
    public class MigrationTests
    {
        private const string CloudflareProvider = "DNS01.API.Cloudflare";

        private string _root = string.Empty;
        private string _server = string.Empty;

        [TestInitialize]
        public void Setup()
        {
            _root = Path.Combine(Path.GetTempPath(), $"certmanager-migration-test-{Guid.NewGuid():N}");
            _server = Path.Combine(_root, "acme-v02.api.letsencrypt.org");
            Directory.CreateDirectory(_server);
        }

        [TestCleanup]
        public void Cleanup()
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, true);
            }
        }

        private static string Protect(string value) => Convert.ToBase64String(Encoding.UTF8.GetBytes(value));

        private void WriteRenewal(string id, string validation, string stores = "[]", string installations = "[]")
        {
            File.WriteAllText(Path.Combine(_server, $"{id}.renewal.json"), $$"""
            {
              "Id": "{{id}}",
              "LastFriendlyName": "[Manual] {{id}}.example.com",
              "TargetPluginOptions": { "CommonName": "{{id}}.example.com", "AlternativeNames": [ "{{id}}.example.com", "www.{{id}}.example.com" ], "Plugin": "e239db3b-b42f-48aa-b64f-46d4f3e9941b" },
              "ValidationPluginOptions": {{validation}},
              "CsrPluginOptions": { "Plugin": "b9060d4b-c2d3-49ac-b37f-962e7c3cbe9d" },
              "StorePluginOptions": {{stores}},
              "InstallationPluginOptions": {{installations}},
              "History": [ { "Date": "2025-06-01T00:00:00Z", "Success": true, "OrderResults": [ { "Name": "main", "Success": true, "ExpireDate": "2025-08-30T00:00:00Z", "Thumbprint": "AAAA" } ] } ]
            }
            """);
        }

        private async Task<WinAcme> GetManager()
        {
            var manager = new WinAcme();
            manager.Init(NullLogger.Instance, new CertificateManagerPreference { ConfigPath = _root, LogPath = _root });
            await manager.GetManagedCertificates();
            return manager;
        }

        private static ExternalMigrationContext Context(params StoredCredential[] credentials) => new()
        {
            Accounts = [new AccountDetails { StorageKey = "acc", CertificateAuthorityId = "letsencrypt.org", IsStagingAccount = false }],
            ChallengeProviders =
            [
                new ChallengeProviderDefinition
                {
                    Id = CloudflareProvider,
                    Title = "Cloudflare DNS API",
                    ProviderParameters =
                    [
                        new ProviderParameter { Key = "apitoken", Name = "API Token", IsCredential = true },
                        new ProviderParameter { Key = "zoneid", Name = "Zone Id", IsCredential = false }
                    ]
                }
            ],
            Credentials = credentials.ToList()
        };

        private const string ItemId = "ext-win-acme-cf";

        // the suffix win-acme renewal files are given when disabled for migration
        private const string DisabledSuffix = ".certify-migrated";

        [TestMethod]
        [DataRow(false, DisplayName = "Token protected as base64")]
        [DataRow(true, DisplayName = "Token in clear text")]
        public async Task DnsValidationMapsToCredentialDraftWithoutSecretValues(bool clear)
        {
            var token = "cf-token-value-123";
            WriteRenewal("cf", $$"""{ "ApiToken": "{{(clear ? "clear-" + token : Protect(token))}}", "Plugin": "73af2c2e-4cf1-4198-a4c8-1129003cfb75" }""");

            var manager = await GetManager();
            var plan = await manager.PrepareMigrationPlan(ItemId, Context(), null);

            Assert.IsNotNull(plan);
            Assert.IsTrue(plan.CanImport, string.Join("; ", plan.Findings.Where(f => f.IsUnresolved).Select(f => f.Description)));

            var challenge = plan.ProposedItem!.RequestConfig.Challenges.Single();
            Assert.AreEqual(SupportedChallengeTypes.CHALLENGE_TYPE_DNS, challenge.ChallengeType);
            Assert.AreEqual(CloudflareProvider, challenge.ChallengeProvider);
            Assert.IsTrue(ExternalMigrationCredentialDraft.IsDraftKey(challenge.ChallengeCredentialKey), "The credential is created at import");

            CollectionAssert.AreEquivalent(new[] { "cf.example.com", "www.cf.example.com" }, plan.ProposedItem.GetCertificateIdentifiers().Select(i => i.Value).ToArray());
            Assert.AreEqual(DeploymentOption.NoDeployment, plan.ProposedItem.RequestConfig.DeploymentSiteOption, "Nothing is stored or installed by the renewal");
            Assert.IsFalse(plan.ProposedItem.IncludeInAutoRenew, "Auto renewal stays off until cut over");

            var draft = plan.Credentials.Single(c => c.Key == challenge.ChallengeCredentialKey);
            Assert.AreEqual(CloudflareProvider, draft.ProviderType);

            Assert.IsFalse(JsonSerializer.Serialize(plan).Contains(token), "The preview refers to the secret without carrying its value");

            var values = await manager.ResolveCredentialValues(ItemId, draft);
            Assert.AreEqual(token, values["apitoken"], "The value is read from the renewal at import");
        }

        [TestMethod]
        public async Task SharedVaultSecretIsResolvedFromSecretsJson()
        {
            File.WriteAllText(Path.Combine(_server, "secrets.json"), $$"""[ { "Key": "cf", "Secret": "{{Protect("vault-token")}}" } ]""");
            WriteRenewal("cf", """{ "ApiToken": "vault://json/cf", "Plugin": "73af2c2e-4cf1-4198-a4c8-1129003cfb75" }""");

            var manager = await GetManager();
            var plan = await manager.PrepareMigrationPlan(ItemId, Context(), null);

            Assert.IsTrue(plan!.CanImport);
            var draft = plan.Credentials.Single(c => !c.IsInlineValue);
            Assert.AreEqual("vault-token", (await manager.ResolveCredentialValues(ItemId, draft))["apitoken"]);
        }

        [TestMethod]
        public async Task UnreadableSecretNeedsAReplacementCredential()
        {
            WriteRenewal("cf", """{ "ApiToken": "vault://json/missing", "Plugin": "73af2c2e-4cf1-4198-a4c8-1129003cfb75" }""");

            var manager = await GetManager();
            var plan = await manager.PrepareMigrationPlan(ItemId, Context(), null);

            Assert.IsFalse(plan!.CanImport);
            var finding = plan.Findings.Single(f => f.Key == "validation-0-credential");
            Assert.IsTrue(finding.IsUnresolved);
            Assert.AreEqual(ExternalMigrationInputTypes.Credential, finding.InputType);
            Assert.AreEqual(CloudflareProvider, finding.CredentialType);

            // a stored credential of the right type resolves it, one of another type does not
            var stored = new StoredCredential { StorageKey = "cf-stored", ProviderType = CloudflareProvider, Title = "Cloudflare" };
            var other = new StoredCredential { StorageKey = "other", ProviderType = "DNS01.API.Route53", Title = "Route 53" };

            var wrong = await manager.PrepareMigrationPlan(ItemId, Context(stored, other), new Dictionary<string, string> { ["validation-0-credential"] = "other" });
            Assert.IsFalse(wrong!.CanImport);

            var resolved = await manager.PrepareMigrationPlan(ItemId, Context(stored, other), new Dictionary<string, string> { ["validation-0-credential"] = "cf-stored" });
            Assert.IsTrue(resolved!.CanImport);
            Assert.AreEqual("cf-stored", resolved.ProposedItem!.RequestConfig.Challenges.Single().ChallengeCredentialKey);
        }

        [TestMethod]
        public async Task MappedSettingsOfferTheSourceValueOrTheDefault()
        {
            File.WriteAllText(Path.Combine(_server, "settings.json"), """{ "ScheduledTask": { "RenewalDays": 60 }, "Security": { "RSAKeyBits": 4096 } }""");
            WriteRenewal("cf", $$"""{ "ApiToken": "{{Protect("t")}}", "Plugin": "73af2c2e-4cf1-4198-a4c8-1129003cfb75" }""");

            var manager = await GetManager();
            var plan = await manager.PrepareMigrationPlan(ItemId, Context(), null);

            var renewal = plan!.Findings.Single(f => f.Key == "renewal-days");
            Assert.AreEqual(ExternalMigrationFindingLevel.Mapped, renewal.Level);
            Assert.AreEqual(ExternalMigrationInputTypes.Choice, renewal.InputType);
            Assert.AreEqual(ExternalMigrationChoices.Default, renewal.AppliedInput, "The renewal interval is this instance's by default");
            Assert.IsNull(plan.ProposedItem!.CustomRenewalTarget);

            var key = plan.Findings.Single(f => f.Key == "key");
            Assert.AreEqual(ExternalMigrationChoices.Source, key.AppliedInput, "Other settings keep the source's value by default");
            Assert.AreEqual(StandardKeyTypes.RSA256_4096, plan.ProposedItem.RequestConfig.CSRKeyAlg);

            var chosen = await manager.PrepareMigrationPlan(ItemId, Context(), new Dictionary<string, string>
            {
                ["renewal-days"] = ExternalMigrationChoices.Source,
                ["key"] = ExternalMigrationChoices.Default
            });

            Assert.AreEqual(60f, chosen!.ProposedItem!.CustomRenewalTarget);
            Assert.AreEqual(ExternalMigrationChoices.Source, chosen.Findings.Single(f => f.Key == "renewal-days").AppliedInput);
            Assert.IsNull(chosen.ProposedItem.RequestConfig.CSRKeyAlg, "The default key type follows this instance's setting");
            Assert.IsTrue(chosen.CanImport);
        }

        [TestMethod]
        public async Task MissingDnsProviderBlocksImport()
        {
            WriteRenewal("cf", $$"""{ "ApiToken": "{{Protect("t")}}", "Plugin": "73af2c2e-4cf1-4198-a4c8-1129003cfb75" }""");

            var context = Context();
            context.ChallengeProviders.Clear();

            var plan = await (await GetManager()).PrepareMigrationPlan(ItemId, context, null);

            Assert.IsTrue(plan!.HasBlockers);
            Assert.IsFalse(plan.CanImport);
        }

        [TestMethod]
        [DataRow("ES256", DisplayName = "EC account key")]
        [DataRow("RS256", DisplayName = "RSA account key")]
        public async Task AccountKeyIsReadAsPkcs8(string keyType)
        {
            WriteRenewal("cf", """{ "Plugin": "e45d62b9-f9a8-441e-b95f-c5ee0dcd8040" }""");

            byte[] publicKey;
            string export;

            if (keyType == "ES256")
            {
                using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var p = ec.ExportParameters(true);
                publicKey = ec.ExportSubjectPublicKeyInfo();
                export = JsonSerializer.Serialize(new { HashSize = 256, D = p.D, X = p.Q.X, Y = p.Q.Y });
            }
            else
            {
                using var rsa = RSA.Create(2048);
                publicKey = rsa.ExportSubjectPublicKeyInfo();
                export = rsa.ToXmlString(true);
            }

            var signer = JsonSerializer.Serialize(new { KeyType = keyType, KeyExport = export });
            File.WriteAllText(Path.Combine(_server, "Signer_v2"), Protect(signer));
            File.WriteAllText(Path.Combine(_server, "Registration_v2"), """{ "Payload": { "Contact": [ "mailto:admin@example.com" ] }, "Kid": "https://acme-v02.api.letsencrypt.org/acme/acct/1" }""");

            var account = await (await GetManager()).GetAccount(ItemId);

            Assert.IsNotNull(account);
            Assert.AreEqual("https://acme-v02.api.letsencrypt.org/acme/acct/1", account.AccountUri);
            Assert.AreEqual("admin@example.com", account.EmailAddress);
            StringAssert.StartsWith(account.AccountKeyPem, "-----BEGIN PRIVATE KEY-----");

            using AsymmetricAlgorithm imported = keyType == "ES256" ? ECDsa.Create() : RSA.Create();
            imported.ImportFromPem(account.AccountKeyPem);
            CollectionAssert.AreEqual(publicKey, imported.ExportSubjectPublicKeyInfo(), "The converted key is the same key");
        }

        [TestMethod]
        public async Task ScriptWrappersRunTheScriptsAsTheSourceDid()
        {
            if (!OperatingSystem.IsWindows())
            {
                Assert.Inconclusive("Runs the wrappers written for Windows.");
            }

            var dnsScript = Path.Combine(_root, "dns script.ps1");
            File.WriteAllText(dnsScript, """
                param($action, $identifier, $record, $token, $flag)
                Write-Output "$action|$identifier|$record|$token|$($flag.GetType().Name)"
                exit 3
                """);

            // found from the tool's settings as it was written there, with an environment variable
            Environment.SetEnvironmentVariable("CERTIFY_TEST_SCRIPTS", _root);
            var installScript = Path.Combine(_root, "install.ps1");
            File.WriteAllText(installScript, """
                param($thumbprint, $services, $count)
                Write-Output "$thumbprint|$services|$($count.GetType().Name)"
                """);

            WriteRenewal("cf",
                $$"""{ "Script": {{JsonSerializer.Serialize(dnsScript)}}, "CreateScriptArguments": "create {Identifier} {RecordName} {Token} $true", "Plugin": "8f1da72e-f727-49f0-8546-ef69e5ecec32" }""",
                installations: """[ { "Script": "%CERTIFY_TEST_SCRIPTS%\\install.ps1", "ScriptParameters": "'{CertThumbprint}' 'IIS,SMTP' 1", "Plugin": "3bb22c70-358d-4251-86bd-11858363d913" } ]""");

            // wrappers are written under the app data folder at import, so the test gives it one of its own
            var appData = Path.Combine(_root, "appdata");
            Environment.SetEnvironmentVariable("CERTIFY_APPDATA_PATH", appData);

            try
            {
                var context = Context();
                context.ChallengeProviders.Add(new ChallengeProviderDefinition
                {
                    Id = "DNS01.Scripting",
                    Title = "Script",
                    ProviderParameters =
                    [
                        new ProviderParameter { Key = "createscriptpath", Name = "Create Script Path", IsCredential = false },
                        new ProviderParameter { Key = "deletescriptpath", Name = "Delete Script Path", IsCredential = false }
                    ]
                });
                context.DeploymentProviders.Add(new DeploymentProviderDefinition { Id = "Certify.Providers.DeploymentTasks.Powershell", Title = "Run PowerShell Script" });

                var manager = await GetManager();
                var plan = await manager.PrepareMigrationPlan(ItemId, context, null);

                Assert.IsNotNull(plan);
                Assert.IsTrue(plan.CanImport, string.Join("; ", plan.Findings.Where(f => f.IsUnresolved).Select(f => f.Description)));
                Assert.IsFalse(Directory.Exists(appData), "The preview writes nothing");

                var wrappers = new List<string>();
                foreach (var draft in plan.Credentials.Where(c => c.IsInlineValue))
                {
                    wrappers.Add((await manager.ResolveCredentialValues(ItemId, draft))[ExternalMigrationCredentialDraft.InlineValueKey]);
                }

                // the DNS script is given a wildcard's name without its prefix, its arguments are read as PowerShell (the
                // token stays one quoted value though it starts with -, and $true is a boolean) and its exit code is returned
                var dnsWrapper = wrappers.First(w => w.EndsWith("dns-create.cmd", StringComparison.OrdinalIgnoreCase));
                var dns = Run("cmd.exe", $"/c \"\"{dnsWrapper}\" *.example.com _acme-challenge.example.com -abc123 zone-1\"");

                StringAssert.Contains(dns.Output, "create|example.com|_acme-challenge.example.com|-abc123|Boolean", File.ReadAllText(dnsWrapper));
                Assert.AreEqual(3, dns.ExitCode, dns.Output);

                // the installation script gets its arguments as the source gave them: quotes group and are not part of the value
                var installWrapper = wrappers.First(w => w.EndsWith("install0.ps1", StringComparison.OrdinalIgnoreCase));
                var install = Run("powershell.exe",
                    $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"& '{installWrapper}' -result ([pscustomobject]@{{ ManagedItem = [pscustomobject]@{{ CertificateThumbprintHash = 'ABCD1234' }} }})\"");

                StringAssert.Contains(install.Output, "ABCD1234|IIS,SMTP|Int32", File.ReadAllText(installWrapper));
                Assert.AreEqual(0, install.ExitCode, install.Output);
            }
            finally
            {
                Environment.SetEnvironmentVariable("CERTIFY_APPDATA_PATH", null);
                Environment.SetEnvironmentVariable("CERTIFY_TEST_SCRIPTS", null);
            }
        }

        private static (int ExitCode, string Output) Run(string file, string arguments)
        {
            var startInfo = new System.Diagnostics.ProcessStartInfo(file, arguments) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            using var process = System.Diagnostics.Process.Start(startInfo)!;

            var errors = process.StandardError.ReadToEndAsync();
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();

            return (process.ExitCode, output + errors.Result);
        }

        [TestMethod]
        public async Task SourceRemovalLeavesCacheFilesOfARenewalWithALongerId()
        {
            WriteRenewal("cf", """{ "Plugin": "e45d62b9-f9a8-441e-b95f-c5ee0dcd8040" }""");
            WriteRenewal("cf-api", """{ "Plugin": "e45d62b9-f9a8-441e-b95f-c5ee0dcd8040" }""");

            var cache = Path.Combine(_server, "Certificates");
            Directory.CreateDirectory(cache);
            File.WriteAllText(Path.Combine(cache, "cf-main-abc.pfx"), "x");
            File.WriteAllText(Path.Combine(cache, "cf-api-main-abc.pfx"), "x");

            var manager = await GetManager();
            Assert.IsTrue((await manager.DisableSourceItem(ItemId)).IsSuccess);

            var manifest = await manager.PlanSourceRemoval(ItemId);

            Assert.IsNull(manifest.BlockedReason);
            CollectionAssert.AreEquivalent(new[] { Path.Combine(_server, "cf.renewal.json") + DisabledSuffix, Path.Combine(cache, "cf-main-abc.pfx") }, manifest.FilesToDelete,
                "A file named for the renewal cf-api is not one of cf's, though it starts with cf-");
            Assert.IsTrue(manifest.Kept.Any(k => k.Contains("another renewal")), string.Join("; ", manifest.Kept));

            Assert.IsTrue((await manager.RemoveSourceItem(ItemId, manifest)).IsSuccess);
            Assert.IsTrue(File.Exists(Path.Combine(cache, "cf-api-main-abc.pfx")));
        }

        [TestMethod]
        public async Task SourceIsDisabledRestoredAndRemoved()
        {
            WriteRenewal("cf", """{ "Plugin": "e45d62b9-f9a8-441e-b95f-c5ee0dcd8040" }""");
            WriteRenewal("other", """{ "Plugin": "e45d62b9-f9a8-441e-b95f-c5ee0dcd8040" }""");

            var cache = Path.Combine(_server, "Certificates");
            Directory.CreateDirectory(cache);
            File.WriteAllText(Path.Combine(cache, "cf-main-abc.pfx"), "x");
            File.WriteAllText(Path.Combine(cache, "other-main-abc.pfx"), "x");

            var manager = await GetManager();
            var renewalFile = Path.Combine(_server, "cf.renewal.json");

            var blocked = await manager.PlanSourceRemoval(ItemId);
            Assert.IsNotNull(blocked.BlockedReason, "An active renewal is not removed");

            Assert.IsTrue((await manager.DisableSourceItem(ItemId)).IsSuccess);
            Assert.IsFalse(File.Exists(renewalFile));
            Assert.IsTrue(File.Exists(renewalFile + DisabledSuffix));
            Assert.IsFalse((await manager.GetManagedCertificates()).Any(i => i.Id == ItemId), "A disabled renewal is no longer monitored");
            Assert.IsTrue((await manager.DisableSourceItem(ItemId)).IsSuccess, "Disabling again changes nothing");

            Assert.IsTrue((await manager.RestoreSourceItem(ItemId)).IsSuccess);
            Assert.IsTrue(File.Exists(renewalFile));
            Assert.IsTrue((await manager.DisableSourceItem(ItemId)).IsSuccess);

            var manifest = await manager.PlanSourceRemoval(ItemId);
            Assert.IsNull(manifest.BlockedReason);
            CollectionAssert.AreEquivalent(new[] { renewalFile + DisabledSuffix, Path.Combine(cache, "cf-main-abc.pfx") }, manifest.FilesToDelete,
                "Only this renewal's own files are deleted");

            var changed = new SourceRemovalManifest { SourceItemId = ItemId, FilesToDelete = manifest.FilesToDelete.Take(1).ToList() };
            Assert.IsFalse((await manager.RemoveSourceItem(ItemId, changed)).IsSuccess, "Only the previewed set of files is deleted");

            Assert.IsTrue((await manager.RemoveSourceItem(ItemId, manifest)).IsSuccess);
            Assert.IsFalse(manifest.FilesToDelete.Any(File.Exists));
            Assert.IsTrue(File.Exists(Path.Combine(_server, "other.renewal.json")) && File.Exists(Path.Combine(cache, "other-main-abc.pfx")), "Other renewals are untouched");
        }

        [TestMethod]
        public async Task SimpleAcmeHetznerCloudAndLifecycleMigrate()
        {
            var token = "hc-token-789";
            WriteRenewal("hc", $$"""{ "ApiToken": "{{Protect(token)}}", "UseHetznerCloud": true, "Plugin": "7176cc8f-ba08-4b07-aa39-2f5d012c1d5a" }""");

            var manager = new SimpleAcme();
            manager.Init(NullLogger.Instance, new CertificateManagerPreference { ConfigPath = _root, LogPath = _root });
            var itemId = (await manager.GetManagedCertificates()).Single().Id!;
            Assert.AreEqual("ext-simple-acme-hc", itemId);

            var context = Context();
            context.ChallengeProviders.Add(new ChallengeProviderDefinition
            {
                Id = "DNS01.API.PoshACME.HetznerCloud",
                Title = "Hetzner Cloud DNS",
                ProviderParameters = [new ProviderParameter { Key = "HCToken", Name = "API Token", IsCredential = true }]
            });

            var plan = await manager.PrepareMigrationPlan(itemId, context, null);
            Assert.IsNotNull(plan);
            Assert.IsTrue(plan.CanImport, string.Join("; ", plan.Findings.Where(f => f.IsUnresolved).Select(f => f.Description)));
            Assert.AreEqual("simple-acme", plan.SourceProviderId);
            Assert.IsFalse(JsonSerializer.Serialize(plan).Contains(token));

            var challenge = plan.ProposedItem!.RequestConfig.Challenges.Single();
            Assert.AreEqual("DNS01.API.PoshACME.HetznerCloud", challenge.ChallengeProvider);
            var draft = plan.Credentials.Single(c => c.Key == challenge.ChallengeCredentialKey);
            Assert.AreEqual(token, (await manager.ResolveCredentialValues(itemId, draft))["HCToken"]);

            Assert.IsTrue((await manager.DisableSourceItem(itemId)).IsSuccess);
            Assert.IsFalse((await manager.GetManagedCertificates()).Any());
            Assert.IsTrue((await manager.RestoreSourceItem(itemId)).IsSuccess);
            Assert.AreEqual(itemId, (await manager.GetManagedCertificates()).Single().Id);
            Assert.IsTrue((await manager.DisableSourceItem(itemId)).IsSuccess);

            var manifest = await manager.PlanSourceRemoval(itemId);
            Assert.IsNull(manifest.BlockedReason);
            Assert.IsTrue((await manager.RemoveSourceItem(itemId, manifest)).IsSuccess);
            Assert.IsFalse(File.Exists(Path.Combine(_server, "hc.renewal.json" + DisabledSuffix)));
        }

        [TestMethod]
        public async Task IisTargetCertificateStoreAndIisInstallationMigrate()
        {
            var webroot = Path.Combine(_root, "wwwroot");
            File.WriteAllText(Path.Combine(_server, "iis.renewal.json"), $$"""
            {
              "Id": "iis",
              "LastFriendlyName": "[IIS] Main Site",
              "TargetPluginOptions": { "CommonName": "site.example.com", "IncludeSiteIds": [ 4 ], "Plugin": "54deb3ee-b5df-4381-8485-fe386054055b" },
              "ValidationPluginOptions": { "Path": {{JsonSerializer.Serialize(webroot)}}, "CopyWebConfig": true, "Plugin": "1c77b3a4-5310-4c46-92c6-00d866e84d6b" },
              "CsrPluginOptions": { "Plugin": "b9060d4b-c2d3-49ac-b37f-962e7c3cbe9d" },
              "StorePluginOptions": [ { "StoreName": "WebHosting", "AclRead": [ "IIS_IUSRS" ], "AclFullControl": [ "NT AUTHORITY\\NETWORK SERVICE" ], "Plugin": "e30adc8e-d756-4e16-a6f2-450f784b1a97" } ],
              "InstallationPluginOptions": [ { "SiteId": 4, "NewBindingIp": "10.0.0.5", "NewBindingPort": 8443, "Plugin": "ea6a5be3-f8de-4d27-a6bd-750b619b2ee2" } ],
              "History": [ { "Date": "2025-06-01T00:00:00Z", "Success": true, "OrderResults": [ { "Name": "main", "Success": true, "ExpireDate": "2025-08-30T00:00:00Z", "Thumbprint": "AAAA" } ] } ]
            }
            """);

            var context = Context();
            context.DeploymentProviders.Add(new DeploymentProviderDefinition { Id = "Certify.Providers.DeploymentTasks.SetCertificateKeyPermissions", Title = "Set Key Permissions" });

            var plan = await (await GetManager()).PrepareMigrationPlan("ext-win-acme-iis", context, null);

            Assert.IsNotNull(plan);
            Assert.IsTrue(plan.CanImport, string.Join("; ", plan.Findings.Where(f => f.IsUnresolved).Select(f => f.Description)));

            var item = plan.ProposedItem!;
            Assert.AreEqual("4", item.ServerSiteId);
            Assert.AreEqual(DeploymentOption.SingleSite, item.RequestConfig.DeploymentSiteOption);
            Assert.IsTrue(item.RequestConfig.PerformAutomatedCertBinding);
            Assert.AreEqual("10.0.0.5", item.RequestConfig.BindingIPAddress);
            Assert.AreEqual("8443", item.RequestConfig.BindingPort);

            var challenge = item.RequestConfig.Challenges.Single();
            Assert.AreEqual(SupportedChallengeTypes.CHALLENGE_TYPE_HTTP, challenge.ChallengeType);
            Assert.AreEqual(webroot, challenge.ChallengeRootPath);

            var aclTasks = item.PostRequestTasks!.Where(t => t.TaskTypeId == "Certify.Providers.DeploymentTasks.SetCertificateKeyPermissions").ToList();
            Assert.AreEqual(2, aclTasks.Count);
            Assert.IsTrue(aclTasks.All(t => t.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_LOCAL));

            Assert.IsTrue(plan.Findings.Any(f => f.Key == "identifiers-fixed" && f.Level == ExternalMigrationFindingLevel.Assumption));
            Assert.IsTrue(plan.Findings.Any(f => f.Key == "store-0" && f.Level == ExternalMigrationFindingLevel.Assumption && f.Description.Contains("WebHosting")));
        }

        [TestMethod]
        public async Task PemPfxAndCentralSslStoresMapToExportAndCcsTasks()
        {
            var pemDir = Path.Combine(_root, "pem");
            var pfxDir = Path.Combine(_root, "pfx");
            var ccsDir = Path.Combine(_root, "ccs");

            WriteRenewal("cf",
                """{ "Plugin": "c7d5e050-9363-4ba1-b3a8-931b31c618b7" }""",
                stores: $$"""
                [
                  { "Path": {{JsonSerializer.Serialize(pemDir)}}, "PemPassword": "{{Protect("pem-pass")}}", "Plugin": "e57c70e4-cd60-4ba6-80f6-a41703e21031" },
                  { "Path": {{JsonSerializer.Serialize(pfxDir)}}, "PfxPassword": "{{Protect("pfx-pass")}}", "Plugin": "2a2c576f-7637-4ade-b8db-e8613b0bb33e" },
                  { "Path": {{JsonSerializer.Serialize(ccsDir)}}, "PfxPasswordProtected": "{{Protect("ccs-pass")}}", "Plugin": "af1f77b6-4e7b-4f96-bba5-c2eeb4d0dd42" }
                ]
                """);

            var context = Context();
            context.HttpChallengeServerEnabled = true;
            context.DeploymentProviders.Add(new DeploymentProviderDefinition { Id = "Certify.Providers.DeploymentTasks.CertificateExport", Title = "Export Certificate" });
            context.DeploymentProviders.Add(new DeploymentProviderDefinition { Id = "Certify.Providers.DeploymentTasks.CCS", Title = "Deploy to CCS" });

            var manager = await GetManager();
            var plan = await manager.PrepareMigrationPlan(ItemId, context, null);

            Assert.IsNotNull(plan);
            Assert.IsTrue(plan.CanImport, string.Join("; ", plan.Findings.Where(f => f.IsUnresolved).Select(f => f.Description)));

            var json = JsonSerializer.Serialize(plan);
            Assert.IsFalse(json.Contains("pem-pass") || json.Contains("pfx-pass") || json.Contains("ccs-pass"), "Store passwords stay out of the preview");

            var tasks = plan.ProposedItem!.PostRequestTasks!;
            Assert.AreEqual(5, tasks.Count(t => t.TaskTypeId == "Certify.Providers.DeploymentTasks.CertificateExport"), "4 PEM files + 1 PFX file");
            Assert.AreEqual(1, tasks.Count(t => t.TaskTypeId == "Certify.Providers.DeploymentTasks.CCS"));
            Assert.IsTrue(tasks.All(t => t.ChallengeProvider == StandardAuthTypes.STANDARD_AUTH_LOCAL));

            var resolved = new List<string>();
            foreach (var draft in plan.Credentials)
            {
                resolved.Add((await manager.ResolveCredentialValues(ItemId, draft))["password"]);
            }

            CollectionAssert.AreEquivalent(new[] { "pem-pass", "pfx-pass", "ccs-pass" }, resolved);
        }

        [TestMethod]
        public async Task ValidationJsonOverridesRenewalValidationByPriorityAndPattern()
        {
            var webroot = Path.Combine(_root, "www");
            File.WriteAllText(Path.Combine(_server, "validation.json"), $$"""
            [
              {
                "Pattern": "www.*",
                "Priority": 1,
                "ValidationPluginOptions": { "Path": {{JsonSerializer.Serialize(webroot)}}, "Plugin": "1c77b3a4-5310-4c46-92c6-00d866e84d6b" }
              }
            ]
            """);

            WriteRenewal("cf", $$"""{ "ApiToken": "{{Protect("cf-token")}}", "Plugin": "73af2c2e-4cf1-4198-a4c8-1129003cfb75" }""");

            var plan = await (await GetManager()).PrepareMigrationPlan(ItemId, Context(), null);

            Assert.IsNotNull(plan);
            Assert.IsTrue(plan.CanImport, string.Join("; ", plan.Findings.Where(f => f.IsUnresolved).Select(f => f.Description)));

            var challenges = plan.ProposedItem!.RequestConfig.Challenges;
            Assert.AreEqual(2, challenges.Count);

            var http = challenges.Single(c => c.ChallengeType == SupportedChallengeTypes.CHALLENGE_TYPE_HTTP);
            Assert.AreEqual("www.cf.example.com", http.DomainMatch);
            Assert.AreEqual(webroot, http.ChallengeRootPath);

            var dns = challenges.Single(c => c.ChallengeType == SupportedChallengeTypes.CHALLENGE_TYPE_DNS);
            Assert.AreEqual("cf.example.com", dns.DomainMatch);
            Assert.AreEqual(CloudflareProvider, dns.ChallengeProvider);
        }

        [TestMethod]
        public async Task AcmeDnsRegistrationIsDiscoveredAndResolvedAsInlineSecret()
        {
            var regFolder = Path.Combine(_root, "acme-dns", "auth.acme-dns.io");
            Directory.CreateDirectory(regFolder);
            var regJson = """{"username":"u1","password":"acme-dns-secret","fulldomain":"sub.auth.acme-dns.io","subdomain":"sub"}""";
            File.WriteAllText(Path.Combine(regFolder, "cf.example.com.json"), regJson);
            File.WriteAllText(Path.Combine(regFolder, "www.cf.example.com.json"), regJson);

            WriteRenewal("cf", """{ "BaseUri": "https://auth.acme-dns.io", "Plugin": "c13acc1b-7571-432b-9652-7a68a5f506c5" }""");

            var context = Context();
            context.ChallengeProviders.Add(new ChallengeProviderDefinition
            {
                Id = "DNS01.API.AcmeDns",
                Title = "acme-dns",
                ProviderParameters = [new ProviderParameter { Key = "api", IsCredential = false }, new ProviderParameter { Key = "credentials_json", IsCredential = false }]
            });

            var manager = await GetManager();
            var plan = await manager.PrepareMigrationPlan(ItemId, context, null);

            Assert.IsNotNull(plan);
            Assert.IsTrue(plan.CanImport, string.Join("; ", plan.Findings.Where(f => f.IsUnresolved).Select(f => f.Description)));
            Assert.IsFalse(JsonSerializer.Serialize(plan).Contains("acme-dns-secret"));

            var challenge = plan.ProposedItem!.RequestConfig.Challenges.First();
            var draftKey = challenge.Parameters!.Single(p => p.Key == "credentials_json").Value;
            var draft = plan.Credentials.Single(c => c.Key == draftKey);
            Assert.IsTrue(draft.IsInlineValue);
            Assert.AreEqual(regJson, (await manager.ResolveCredentialValues(ItemId, draft))[ExternalMigrationCredentialDraft.InlineValueKey]);
        }

        [TestMethod]
        public async Task SplitRenewalLinksRelatedItemsAndAdoptsOrderCertificate()
        {
            var cache = Path.Combine(_server, "Certificates");
            Directory.CreateDirectory(cache);

            string CreatePfx(string cn, string orderName, string password)
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var req = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256);
                var san = new SubjectAlternativeNameBuilder();
                san.AddDnsName(cn);
                req.CertificateExtensions.Add(san.Build());
                using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(60));
                File.WriteAllBytes(Path.Combine(cache, $"split-{orderName}-abc.pfx"), cert.Export(X509ContentType.Pfx, password));
                File.WriteAllText(Path.Combine(cache, $"split-{orderName}-abcdef-csr.pem"), req.CreateSigningRequestPem());
                return cert.Thumbprint;
            }

            var pfxPassword = "cache-password-123";
            var thumbA = CreatePfx("a.example.com", "a.example.com", pfxPassword);
            var thumbB = CreatePfx("b.example.com", "b.example.com", pfxPassword);

            File.WriteAllText(Path.Combine(_server, "split.renewal.json"), $$"""
            {
              "Id": "split",
              "LastFriendlyName": "[IIS] Split",
              "PfxPasswordProtected": "{{Protect(pfxPassword)}}",
              "TargetPluginOptions": { "CommonName": "a.example.com", "IncludeSiteIds": [ 1 ], "Plugin": "54deb3ee-b5df-4381-8485-fe386054055b" },
              "OrderPluginOptions": { "Plugin": "874a86e4-29c7-4294-9ab6-6908866847a0" },
              "ValidationPluginOptions": { "Plugin": "c7d5e050-9363-4ba1-b3a8-931b31c618b7" },
              "CsrPluginOptions": { "Plugin": "b9060d4b-c2d3-49ac-b37f-962e7c3cbe9d" },
              "StorePluginOptions": [],
              "InstallationPluginOptions": [],
              "History": [
                { "Date": "2025-06-01T00:00:00Z", "Success": true, "OrderResults": [
                  { "Name": "a.example.com", "Success": true, "ExpireDate": "2025-08-30T00:00:00Z", "Thumbprint": "{{thumbA}}" },
                  { "Name": "b.example.com", "Success": true, "ExpireDate": "2025-08-30T00:00:00Z", "Thumbprint": "{{thumbB}}" }
                ] }
              ]
            }
            """);

            var manager = await GetManager();
            var items = await manager.GetManagedCertificates();
            Assert.AreEqual(2, items.Count);

            var itemA = items.Single(i => i.Name!.Contains("a.example.com"));
            var itemB = items.Single(i => i.Name!.Contains("b.example.com"));

            var planA = await manager.PrepareMigrationPlan(itemA.Id!, Context(), null);
            Assert.IsNotNull(planA);
            Assert.IsTrue(planA.CanImport, string.Join("; ", planA.Findings.Where(f => f.IsUnresolved).Select(f => f.Description)));
            CollectionAssert.AreEqual(new[] { itemB.Id }, planA.RelatedSourceItemIds);
            Assert.IsTrue(planA.CanAdoptCurrentCertificate);
            Assert.AreEqual(thumbA, planA.CurrentCertificateThumbprint);

            var certMaterial = await manager.GetCurrentCertificate(itemA.Id!);
            Assert.IsNotNull(certMaterial?.PfxData);
            Assert.AreEqual(thumbA, certMaterial.Thumbprint);
            Assert.AreEqual(pfxPassword, certMaterial.PfxPassword);
        }

        [TestMethod]
        public async Task MissingInstallScriptAndVaultScriptArgsBlockImport()
        {
            var missingScript = Path.Combine(_root, "does-not-exist.ps1");
            WriteRenewal("cf",
                """{ "Plugin": "e45d62b9-f9a8-441e-b95f-c5ee0dcd8040" }""",
                installations: $$"""[ { "Script": {{JsonSerializer.Serialize(missingScript)}}, "ScriptParameters": "{CertThumbprint}", "Plugin": "3bb22c70-358d-4251-86bd-11858363d913" } ]""");

            var context = Context();
            context.DeploymentProviders.Add(new DeploymentProviderDefinition { Id = "Certify.Providers.DeploymentTasks.Powershell", Title = "Run PowerShell Script" });

            var missingPlan = await (await GetManager()).PrepareMigrationPlan(ItemId, context, null);
            Assert.IsTrue(missingPlan!.HasBlockers);
            Assert.IsFalse(missingPlan.CanImport);
            Assert.IsTrue(missingPlan.Findings.Any(f => f.Key == "install-0" && f.Level == ExternalMigrationFindingLevel.Blocker && f.Description.Contains("was not found")));

            var existingScript = Path.Combine(_root, "exists.ps1");
            File.WriteAllText(existingScript, "Write-Output ok");
            WriteRenewal("cf",
                """{ "Plugin": "e45d62b9-f9a8-441e-b95f-c5ee0dcd8040" }""",
                installations: $$"""[ { "Script": {{JsonSerializer.Serialize(existingScript)}}, "ScriptParameters": "vault://json/secret", "Plugin": "3bb22c70-358d-4251-86bd-11858363d913" } ]""");

            var vaultPlan = await (await GetManager()).PrepareMigrationPlan(ItemId, context, null);
            Assert.IsTrue(vaultPlan!.HasBlockers);
            Assert.IsFalse(vaultPlan.CanImport);
            Assert.IsTrue(vaultPlan.Findings.Any(f => f.Level == ExternalMigrationFindingLevel.Blocker && f.Description.Contains("secret store")));
        }

        [TestMethod]
        public async Task CacheFilesAreKeptWhenCacheFolderMatchesExportFolder()
        {
            var cache = Path.Combine(_server, "Certificates");
            Directory.CreateDirectory(cache);
            File.WriteAllText(Path.Combine(cache, "cf-main-abc.pfx"), "x");

            WriteRenewal("cf",
                """{ "Plugin": "e45d62b9-f9a8-441e-b95f-c5ee0dcd8040" }""",
                stores: $$"""[ { "Path": {{JsonSerializer.Serialize(cache)}}, "Plugin": "2a2c576f-7637-4ade-b8db-e8613b0bb33e" } ]""");

            var manager = await GetManager();
            Assert.IsTrue((await manager.DisableSourceItem(ItemId)).IsSuccess);

            var manifest = await manager.PlanSourceRemoval(ItemId);
            CollectionAssert.AreEqual(new[] { Path.Combine(_server, "cf.renewal.json") + DisabledSuffix }, manifest.FilesToDelete);
            Assert.IsTrue(manifest.Kept.Any(k => k.Contains("exported to the same folder")));
        }

        [TestMethod]
        public async Task DisableIsRefusedWhileToolMutexIsHeld()
        {
            if (!OperatingSystem.IsWindows())
            {
                Assert.Inconclusive("The wacs.exe mutex guard runs on Windows.");
            }

            WriteRenewal("cf", """{ "Plugin": "e45d62b9-f9a8-441e-b95f-c5ee0dcd8040" }""");
            var manager = await GetManager();

            var acquired = new ManualResetEventSlim();
            var release = new ManualResetEventSlim();
            var createdNew = false;

            // A named Mutex has OS thread affinity, so hold and release it on one dedicated thread
            var holder = new Thread(() =>
            {
                using var mutex = new Mutex(true, "wacs.exe", out createdNew);
                acquired.Set();

                if (createdNew)
                {
                    release.Wait();
                    mutex.ReleaseMutex();
                }
            });

            holder.Start();
            acquired.Wait();

            try
            {
                if (!createdNew)
                {
                    Assert.Inconclusive("Another process already holds the wacs.exe mutex.");
                }

                var blocked = await manager.DisableSourceItem(ItemId);
                Assert.IsFalse(blocked.IsSuccess);
                StringAssert.Contains(blocked.Message, "is running");
            }
            finally
            {
                release.Set();
                holder.Join();
            }

            Assert.IsTrue((await manager.DisableSourceItem(ItemId)).IsSuccess, "Once the mutex is released, disable succeeds");
        }
    }
}
