using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Certify.Config;
using Certify.Core.Management.DeploymentTasks;
using Certify.Models;
using Certify.Models.Config;
using Certify.Providers.DeploymentTasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Certify.Tests.DeploymentTaskTests
{
    [TestClass]
    public class DeploymentTasksExport : IntegrationTestBase
    {

        [TestInitialize]
        public override void Setup()
        {
            base.Setup();

            _pluginManager.LoadPlugins(new List<string> { "DeploymentTasks" }, false);
        }

        [TestMethod, TestCategory("Export")]
        public async Task TestPFxExport()
        {
            var deploymentTasks = new List<DeploymentTask>();

            var outputFile = ConfigSettings["TestLocalPath"] + "\\test_pfx_export_apache.pfx";

            var config = new DeploymentTaskConfig
            {
                TaskTypeId = Certify.Providers.DeploymentTasks.CertificateExport.Definition.Id.ToLower(),
                TaskName = "A test pfx export task",
                ChallengeProvider = StandardAuthTypes.STANDARD_AUTH_LOCAL,

                Parameters = new List<ProviderParameterSetting>
                {
                    new ProviderParameterSetting("path", outputFile),
                    new ProviderParameterSetting("type", "pfxfull")
                }
            };

            var provider = DeploymentTaskProviderFactory.Create(Certify.Providers.DeploymentTasks.CertificateExport.Definition.Id.ToLower(), _pluginManager.DeploymentTaskProviders);
            var t = new DeploymentTask(provider, config, null);

            deploymentTasks.Add(t);

            // perform preview deployments
            var managedCert = GetMockManagedCertificate("DeploymentTest", "123", PrimaryTestDomain, PrimaryIISRoot);

            foreach (var task in deploymentTasks)
            {
                var result = await task.Execute(_log, null, managedCert, new DeploymentContext { }, isPreviewOnly: false, cancellationToken: CancellationToken.None);
            }

            // assert new valid pfx exists in destination
            Assert.IsTrue(File.Exists(outputFile));
            File.Delete(outputFile);
        }

        [TestMethod, TestCategory("Export")]
        public async Task TestPemApacheExport()
        {

            var deploymentTasks = new List<DeploymentTask>();

            var outputPath = ConfigSettings["TestLocalPath"] + "\\test_pfx_export";

            var config = new DeploymentTaskConfig
            {
                TaskTypeId = Certify.Providers.DeploymentTasks.Apache.Definition.Id.ToLower(),
                TaskName = "A test Apache export task",
                ChallengeProvider = StandardAuthTypes.STANDARD_AUTH_LOCAL,

                Parameters = new List<ProviderParameterSetting>
                {
                    new ProviderParameterSetting("path_cert", outputPath+".crt"),
                    new ProviderParameterSetting("path_key", outputPath+".key"),
                    new ProviderParameterSetting("path_chain", outputPath+".chain")
                }
            };

            var provider = DeploymentTaskProviderFactory.Create(Certify.Providers.DeploymentTasks.Apache.Definition.Id.ToLower(), _pluginManager.DeploymentTaskProviders);
            var t = new DeploymentTask(provider, config, null);

            deploymentTasks.Add(t);

            // perform preview deployments
            var managedCert = GetMockManagedCertificate("LocalApacheDeploymentTest", "123", PrimaryTestDomain, PrimaryIISRoot);

            foreach (var task in deploymentTasks)
            {
                var result = await task.Execute(_log, null, managedCert, new DeploymentContext { }, isPreviewOnly: false, cancellationToken: CancellationToken.None);
            }

            // assert output exists in destination
            Assert.IsTrue(File.Exists(outputPath + ".crt"));
            Assert.IsTrue(File.Exists(outputPath + ".key"));
            Assert.IsTrue(File.Exists(outputPath + ".chain"));

            File.Delete(outputPath + ".crt");
            File.Delete(outputPath + ".key");
            File.Delete(outputPath + ".chain");
        }


        [TestMethod, TestCategory("Export")]
        public async Task TestPemApacheExportValidaton()
        {
            var outputPath = Path.Combine(Path.GetTempPath(), "test_pem_export_validation");

            var config = new DeploymentTaskConfig
            {
                TaskTypeId = Certify.Providers.DeploymentTasks.Apache.Definition.Id.ToLower(),
                TaskName = "A test Apache export task",
                ChallengeProvider = StandardAuthTypes.STANDARD_AUTH_LOCAL,

                Parameters = new List<ProviderParameterSetting>
                {
                    new ProviderParameterSetting("path_cert", " ")
                }
            };

            var provider = DeploymentTaskProviderFactory.Create(Certify.Providers.DeploymentTasks.Apache.Definition.Id.ToLower(), _pluginManager.DeploymentTaskProviders);
            var task = new DeploymentTask(provider, config, null);

            var managedCert = GetMockManagedCertificate("LocalApacheDeploymentTest", "123", PrimaryTestDomain, PrimaryIISRoot);

            // no output paths, in preview and in a real run
            var results = await task.Execute(_log, null, managedCert, new DeploymentContext { }, isPreviewOnly: true, cancellationToken: CancellationToken.None);
            Assert.IsTrue(results.Any(r => r.IsSuccess == false), "Results should have validation failure when no output path is set");

            results = await task.Execute(_log, null, managedCert, new DeploymentContext { }, isPreviewOnly: false, cancellationToken: CancellationToken.None);
            Assert.IsTrue(results.Any(r => r.IsSuccess == false), "Task should not run when no output path is set");

            // any single output path is enough, the key is not required
            foreach (var key in new[] { "path_cert", "path_key", "path_chain", "path_fullchain" })
            {
                config.Parameters = new List<ProviderParameterSetting> { new ProviderParameterSetting(key, outputPath + ".pem") };
                task = new DeploymentTask(provider, config, null);

                results = await task.Execute(_log, null, managedCert, new DeploymentContext { }, isPreviewOnly: true, cancellationToken: CancellationToken.None);

                Assert.IsFalse(results.Any(r => r.IsSuccess == false), $"Results should not have validation failure with only {key} set");
            }
        }

        [TestMethod, TestCategory("Export")]
        public async Task TestPemGenericServerExportWithoutKey()
        {
            var outputDir = Path.Combine(Path.GetTempPath(), "certify_test_" + System.Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(outputDir);

            try
            {
                var certPath = Path.Combine(outputDir, "cert.pem");
                var fullchainPath = Path.Combine(outputDir, "fullchain.pem");

                var config = new DeploymentTaskConfig
                {
                    TaskTypeId = GenericServer.Definition.Id.ToLower(),
                    TaskName = "A test Generic Server export task",
                    ChallengeProvider = StandardAuthTypes.STANDARD_AUTH_LOCAL,

                    Parameters = new List<ProviderParameterSetting>
                    {
                        new ProviderParameterSetting("path_cert", certPath),
                        new ProviderParameterSetting("path_fullchain", fullchainPath)
                    }
                };

                var provider = DeploymentTaskProviderFactory.Create(GenericServer.Definition.Id.ToLower(), _pluginManager.DeploymentTaskProviders);
                var task = new DeploymentTask(provider, config, null);

                var managedCert = GetMockManagedCertificate("LocalGenericServerDeploymentTest", "123", PrimaryTestDomain, PrimaryIISRoot);

                var results = await task.Execute(_log, null, managedCert, new DeploymentContext { }, isPreviewOnly: false, cancellationToken: CancellationToken.None);

                Assert.IsFalse(results.Any(r => r.IsSuccess == false), "Export without a key file should succeed");

                // only the files asked for are written, and neither holds the private key
                CollectionAssert.AreEquivalent(new[] { certPath, fullchainPath }, Directory.GetFiles(outputDir));
                Assert.IsFalse(File.ReadAllText(certPath).Contains("PRIVATE KEY"));
                Assert.IsFalse(File.ReadAllText(fullchainPath).Contains("PRIVATE KEY"));
            }
            finally
            {
                Directory.Delete(outputDir, recursive: true);
            }
        }

        [TestMethod, TestCategory("Export")]
        public async Task TestPemNginxExport()
        {

            var deploymentTasks = new List<DeploymentTask>();

            var outputPath = ConfigSettings["TestLocalPath"] + "\\test_pfx_export_nginx";

            var config = new DeploymentTaskConfig
            {
                TaskTypeId = Nginx.Definition.Id.ToLower(),
                TaskName = "A test Nginx export task",
                ChallengeProvider = StandardAuthTypes.STANDARD_AUTH_LOCAL,

                Parameters = new List<ProviderParameterSetting>
                {
                    new ProviderParameterSetting("path_cert", outputPath+".crt"),
                    new ProviderParameterSetting("path_key", outputPath+".key")
                }
            };

            var provider = DeploymentTaskProviderFactory.Create(Nginx.Definition.Id.ToLower(), _pluginManager.DeploymentTaskProviders);
            var t = new DeploymentTask(provider, config, null);

            deploymentTasks.Add(t);

            // perform preview deployments
            var managedCert = GetMockManagedCertificate("LocalNginxDeploymentTest", "123", PrimaryTestDomain, PrimaryIISRoot);

            foreach (var task in deploymentTasks)
            {
                var result = await task.Execute(_log, null, managedCert, new DeploymentContext { }, isPreviewOnly: false, cancellationToken: CancellationToken.None);
            }

            // assert output exists in destination
            Assert.IsTrue(File.Exists(outputPath + ".crt"));
            Assert.IsTrue(File.Exists(outputPath + ".key"));

            File.Delete(outputPath + ".crt");
            File.Delete(outputPath + ".key");
        }

    }
}
