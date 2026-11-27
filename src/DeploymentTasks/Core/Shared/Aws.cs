using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Amazon;
using Amazon.Runtime;
using Amazon.SecurityToken;
using Certify.Models.Config;
using Certify.Models.Providers;
using Certify.Providers.DeploymentTasks;
using AssumeRoleRequest = Amazon.SecurityToken.Model.AssumeRoleRequest;

namespace Certify.Providers.Deployment.Core.Shared
{
    /// <summary>
    /// Settings, sign in and error handling shared by tasks which deploy to AWS services with an AWS Access Key credential
    /// </summary>
    public static class Aws
    {
        public static readonly Regex ValidRegion = new Regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", RegexOptions.Compiled);

        /// <summary>
        /// An AWS Access Key credential (see <see cref="CredentialTypes.AwsAccessKey"/>)
        /// </summary>
        public sealed record AccessKey(string AccessKeyId, string SecretKey, bool AssumeRole, string RoleArn, string SessionName, string ExternalId);

        /// <summary>
        /// The task's AWS Access Key credential, or null if it has none
        /// </summary>
        public static AccessKey GetAccessKey(DeploymentTaskExecutionParams execParams)
        {
            var credentials = execParams.Credentials;
            string value(string key) => credentials?.TryGetValue(key, out var v) == true && !string.IsNullOrWhiteSpace(v) ? v.Trim() : null;

            var accessKeyId = value("accesskey");
            var secretKey = credentials?.GetValueOrDefault("secretaccesskey");
            if (accessKeyId == null || string.IsNullOrEmpty(secretKey))
            {
                return null;
            }

            _ = bool.TryParse(value("useassumerole"), out var assumeRole);

            return new AccessKey(accessKeyId, secretKey, assumeRole, value("rolearn"), value("rolesessionname") ?? "CertifyTheWeb", value("externalid"));
        }

        /// <summary>
        /// Check the task has a usable AWS Access Key credential, adding a failure result if not
        /// </summary>
        public static void ValidateAccessKey(AccessKey accessKey, List<ActionResult> results)
        {
            if (accessKey == null)
            {
                results.Add(new ActionResult("An AWS Access Key credential is required.", false));
            }
            else if (accessKey.AssumeRole && accessKey.RoleArn == null)
            {
                results.Add(new ActionResult("The AWS Access Key credential has Assume IAM role enabled, but no Role ARN.", false));
            }
        }

        /// <summary>
        /// Check a region setting, adding a failure result if it is set but is not a region code
        /// </summary>
        public static void ValidateRegion(string region, List<ActionResult> results)
        {
            if (region != null && !ValidRegion.IsMatch(region))
            {
                results.Add(new ActionResult("AWS Region must be a region code, e.g. us-east-1 or eu-west-1.", false));
            }
        }

        /// <summary>
        /// Parse a custom service endpoint setting (full http or https URL). Result is null if the setting is not valid.
        /// </summary>
        public static Uri ParseEndpoint(string endpoint)
            => Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp) ? uri : null;

        /// <summary>
        /// Apply the region, or a custom endpoint signed for the region, to a service client configuration
        /// </summary>
        public static T Configure<T>(T config, string region, Uri endpoint) where T : ClientConfig
        {
            if (endpoint != null)
            {
                config.ServiceURL = endpoint.ToString();
                config.AuthenticationRegion = region;
            }
            else
            {
                config.RegionEndpoint = RegionEndpoint.GetBySystemName(region);
            }

            return config;
        }

        /// <summary>
        /// AWS credentials for the access key, or for the IAM role it assumes
        /// </summary>
        public static async Task<AWSCredentials> SignIn(AccessKey accessKey, string region, CancellationToken cancellationToken, ILog log = null, string logPrefix = null)
        {
            AWSCredentials credentials = new BasicAWSCredentials(accessKey.AccessKeyId, accessKey.SecretKey);

            log?.Debug("{Prefix}: using access key ID {AccessKeyId:l} in region {Region:l}", logPrefix, MaskAccessKeyId(accessKey.AccessKeyId), region);

            if (!accessKey.AssumeRole)
            {
                return credentials;
            }

            log?.Debug("{Prefix}: assuming IAM role {RoleArn:l} as session '{SessionName:l}'{ExternalId:l}", logPrefix, accessKey.RoleArn, accessKey.SessionName, accessKey.ExternalId != null ? ", with an external ID" : "");

            using var sts = new AmazonSecurityTokenServiceClient(credentials, new AmazonSecurityTokenServiceConfig { RegionEndpoint = RegionEndpoint.GetBySystemName(region) });
            LogRequests(sts, log, logPrefix);

            var role = await sts.AssumeRoleAsync(new AssumeRoleRequest
            {
                RoleArn = accessKey.RoleArn,
                RoleSessionName = accessKey.SessionName,
                DurationSeconds = 900,
                ExternalId = accessKey.ExternalId
            }, cancellationToken);

            log?.Debug("{Prefix}: assumed role as {AssumedRoleArn:l}, until {Expiration:u}", logPrefix, role.AssumedRoleUser?.Arn, role.Credentials.Expiration);

            return new SessionAWSCredentials(role.Credentials.AccessKeyId, role.Credentials.SecretAccessKey, role.Credentials.SessionToken);
        }

        /// <summary>
        /// Error message for a failed AWS request. Sign in and permission failures say what to check, naming the permissions the task needs.
        /// </summary>
        public static string DescribeError(AmazonServiceException exp, IEnumerable<string> permissions)
        {
            var message = exp.Message?.TrimEnd('.');

            return exp.ErrorCode switch
            {
                "UnrecognizedClientException" or "InvalidClientTokenId" or "InvalidSignatureException" or "SignatureDoesNotMatch"
                    => $"access denied ({message}). Check the Access Key ID and Secret Access Key of the AWS Access Key credential.",
                "AccessDeniedException" or "AccessDenied"
                    => $"access denied ({message}). The IAM user or role needs the {JoinList(permissions.ToList())} permissions.",
                _ => $"{exp.ErrorCode}: {message}."
            };
        }

        /// <summary>
        /// Log each request a service client makes at debug level: the operation, status and AWS request ID, or the error. Request contents
        /// (which may include a private key) are not logged.
        /// </summary>
        public static T LogRequests<T>(T client, ILog log, string logPrefix) where T : AmazonServiceClient
        {
            if (log == null)
            {
                return client;
            }

            client.AfterResponseEvent += (_, e) =>
            {
                if (e is WebServiceResponseEventArgs args)
                {
                    log.Debug("{Prefix}: {Service:l} {Operation:l} returned {Status} (request ID {RequestId:l})", logPrefix, args.ServiceName, OperationName(args.Request),
                        (int?)args.Response?.HttpStatusCode, args.Response?.ResponseMetadata?.RequestId);
                }
            };

            client.ExceptionEvent += (_, e) =>
            {
                if (e is WebServiceExceptionEventArgs args)
                {
                    log.Debug("{Prefix}: {Service:l} {Operation:l} at {Endpoint:l} failed: {Error:l}", logPrefix, args.ServiceName, OperationName(args.Request), args.Endpoint, DescribeException(args.Exception));
                }
            };

            return client;
        }

        /// <summary>
        /// Log the details of a failed AWS request which the error message leaves out (error type, status and AWS request ID)
        /// </summary>
        public static void LogError(ILog log, string logPrefix, Exception exp)
            => log?.Debug("{Prefix}: AWS request failed: {Error:l}", logPrefix, DescribeException(exp));

        private static string DescribeException(Exception exp)
            => exp is AmazonServiceException service
                ? $"{service.ErrorCode} ({service.ErrorType}, HTTP {(int)service.StatusCode}, request ID {service.RequestId}): {DebugLog.Describe(exp)}"
                : DebugLog.Describe(exp);

        private static string OperationName(AmazonWebServiceRequest request)
        {
            var name = request?.GetType().Name;
            return name?.EndsWith("Request") == true ? name[..^"Request".Length] : name;
        }

        /// <summary>
        /// The access key ID with its middle masked, enough to tell which key is used
        /// </summary>
        private static string MaskAccessKeyId(string accessKeyId)
            => accessKeyId.Length > 8 ? $"{accessKeyId[..4]}...{accessKeyId[^4..]}" : "***";

        private static string JoinList(List<string> items)
            => items.Count <= 1 ? string.Concat(items) : $"{string.Join(", ", items.Take(items.Count - 1))} and {items.Last()}";
    }
}
