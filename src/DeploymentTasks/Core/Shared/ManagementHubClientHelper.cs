using System;
using System.Threading;
using System.Threading.Tasks;
using Certify.Models.Config;
using Certify.Models.Hub;
using Certify.Providers.DeploymentTasks;
using HubApiClient = Certify.Server.Hub.Api.Client;
using HubApiException = Certify.Server.Hub.Api.ApiException;

namespace Certify.Providers.Deployment.Core.Shared
{
    /// <summary>
    /// Shared helpers for deployment tasks that interact with the connected Certify Management Hub API
    /// using the standard Hub API client provided on <see cref="DeploymentContext.ManagementHubApiClient"/>.
    /// </summary>
    public static class ManagementHubClientHelper
    {
        public static HubApiClient GetHubClient(DeploymentTaskExecutionParams execParams)
            => execParams?.Context?.ManagementHubApiClient as HubApiClient;

        public static string GetHubAssignedInstanceId(DeploymentTaskExecutionParams execParams)
            => execParams?.Context?.HubAssignedInstanceId;

        /// <summary>
        /// Prepare a short-lived capability-URL certificate download on the connected Management Hub.
        /// </summary>
        public static async Task<ActionResult<TempCertificateDownloadResponse>> PrepareTempDownloadAsync(
            DeploymentTaskExecutionParams execParams,
            string managedCertId,
            TempCertificateDownloadRequest request,
            CancellationToken cancellationToken = default)
        {
            var hubClient = GetHubClient(execParams);
            if (hubClient == null)
            {
                return new ActionResult<TempCertificateDownloadResponse>(
                    "Management Hub API client is not available. Ensure this instance is connected to a Management Hub with a configured Hub URL.",
                    false);
            }

            var instanceId = GetHubAssignedInstanceId(execParams);
            if (string.IsNullOrWhiteSpace(instanceId))
            {
                return new ActionResult<TempCertificateDownloadResponse>(
                    "This instance does not have a Hub-assigned instance ID.",
                    false);
            }

            if (string.IsNullOrWhiteSpace(managedCertId))
            {
                return new ActionResult<TempCertificateDownloadResponse>(
                    "Managed certificate ID is missing.",
                    false);
            }

            try
            {
                var response = await hubClient.PrepareTempDownloadAsync(
                    instanceId,
                    managedCertId,
                    request ?? new TempCertificateDownloadRequest(),
                    cancellationToken);

                if (response == null || string.IsNullOrWhiteSpace(response.DownloadUrl))
                {
                    return new ActionResult<TempCertificateDownloadResponse>(
                        "Management Hub returned an empty temporary download response.",
                        false);
                }

                return new ActionResult<TempCertificateDownloadResponse>
                {
                    IsSuccess = true,
                    Result = response
                };
            }
            catch (HubApiException ex)
            {
                return new ActionResult<TempCertificateDownloadResponse>(
                    $"Management Hub returned HTTP {ex.StatusCode} preparing temporary download: {ex.Response}",
                    false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return new ActionResult<TempCertificateDownloadResponse>(
                    $"Failed to prepare temporary certificate download on Management Hub: {ex.Message}",
                    false);
            }
        }

        /// <summary>
        /// Best-effort revocation of a previously prepared temporary certificate download on the Management Hub.
        /// </summary>
        public static async Task RevokeTempDownloadAsync(
            DeploymentTaskExecutionParams execParams,
            string token)
        {
            if (string.IsNullOrWhiteSpace(token))
            {
                return;
            }

            var hubClient = GetHubClient(execParams);
            if (hubClient == null)
            {
                return;
            }

            try
            {
                await hubClient.RevokeTempDownloadAsync(token, CancellationToken.None);
            }
            catch (Exception ex)
            {
                execParams?.Log?.Debug("Management Hub: failed to revoke temporary download token: {Error:l}", ex.Message);
            }
        }
    }
}
