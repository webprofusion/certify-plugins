using System;
using System.Diagnostics;
using System.Linq;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Certify.Models.Providers;

namespace Certify.Providers.Deployment.Core.Shared
{
    /// <summary>
    /// Debug level logging shared by deployment tasks, so problems customers report can be diagnosed from the log with debug logging enabled.
    /// Nothing secret is logged: request and success response bodies (which may hold keys, passwords or tokens) are never logged, and query string
    /// values which may be secret are masked.
    /// </summary>
    public static class DebugLog
    {
        private const int MaxBodyLength = 2000;

        private static readonly HttpRequestOptionsKey<string> LoggedUrlOption = new("Certify.DebugLog.LoggedUrl");

        // whole names, optionally with an "api" or "xxx_" prefix (e.g. key, apikey, api_key, password, access_token, username), so names like mkey are still shown
        private static readonly Regex SecretQueryName = new Regex("^([a-z0-9]*[_-])?(api)?(key|pass(word|wd)?|pwd|token|secret|user(name)?|auth[a-z_]*|sig(nature)?|cred[a-z_]*|session[a-z_]*)$",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        /// <summary>
        /// The URL with query string values masked where the name suggests they may be secret (e.g. key, password, user)
        /// </summary>
        public static string RedactUrl(Uri url)
        {
            if (url == null)
            {
                return "";
            }

            var text = url.IsAbsoluteUri ? url.GetLeftPart(UriPartial.Path) : url.OriginalString.Split('?')[0];
            var query = url.IsAbsoluteUri ? url.Query.TrimStart('?') : (url.OriginalString.Contains('?') ? url.OriginalString[(url.OriginalString.IndexOf('?') + 1)..] : "");

            if (string.IsNullOrEmpty(query))
            {
                return text;
            }

            var parts = query.Split('&').Select(p =>
            {
                var name = p.Split('=')[0];
                return p.Contains('=') && SecretQueryName.IsMatch(Uri.UnescapeDataString(name)) ? $"{name}=***" : p;
            });

            return $"{text}?{string.Join("&", parts)}";
        }

        /// <summary>
        /// Log a request under the given URL instead of its own, for a URL with a secret in its path (e.g. a session token)
        /// </summary>
        public static HttpRequestMessage WithLoggedUrl(this HttpRequestMessage request, string loggedUrl)
        {
            request.Options.Set(LoggedUrlOption, loggedUrl);
            return request;
        }

        /// <summary>
        /// An exception's type and message, with those of its inner exceptions (e.g. the TLS or socket error behind an HttpRequestException)
        /// </summary>
        public static string Describe(Exception exp)
        {
            var text = new StringBuilder();
            for (var e = exp; e != null; e = e.InnerException)
            {
                text.Append(text.Length > 0 ? " --> " : "").Append(e.GetType().Name).Append(": ").Append(e.Message);
            }

            return text.ToString();
        }

        /// <summary>
        /// A short description of a certificate, to identify it in the log
        /// </summary>
        public static string Describe(X509Certificate2 certificate)
            => certificate == null ? "(none)" : $"subject '{certificate.Subject}', issuer '{certificate.Issuer}', valid {certificate.NotBefore:u} to {certificate.NotAfter:u}, thumbprint {certificate.Thumbprint}";

        /// <summary>
        /// Log why a server's TLS certificate was not accepted
        /// </summary>
        public static void TlsRejected(ILog log, string prefix, X509Certificate2 certificate, X509Chain chain, SslPolicyErrors errors, string reason = null)
        {
            if (log == null)
            {
                return;
            }

            var chainStatus = chain?.ChainStatus.Select(s => $"{s.Status} ({s.StatusInformation?.Trim()})").ToList();

            log.Debug("{Prefix}: server TLS certificate not accepted ({Errors}{Reason:l}): {Certificate:l}{ChainStatus:l}",
                prefix, errors, reason == null ? "" : ", " + reason, Describe(certificate),
                chainStatus?.Count > 0 ? ". Chain status: " + string.Join("; ", chainStatus) : "");
        }

        /// <summary>
        /// Message handler which logs each request at debug level: method, URL (secret query values masked), status and time taken,
        /// with the response body of a failed request, or the reason a request could not be sent
        /// </summary>
        public sealed class HttpHandler : DelegatingHandler
        {
            private readonly ILog _log;
            private readonly string _prefix;

            public HttpHandler(ILog log, string prefix, HttpMessageHandler inner) : base(inner)
            {
                _log = log;
                _prefix = prefix;
            }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                if (_log == null)
                {
                    return await base.SendAsync(request, cancellationToken);
                }

                var url = request.Options.TryGetValue(LoggedUrlOption, out var loggedUrl) ? loggedUrl : RedactUrl(request.RequestUri);
                var timer = Stopwatch.StartNew();

                HttpResponseMessage response;
                try
                {
                    response = await base.SendAsync(request, cancellationToken);
                }
                catch (Exception exp)
                {
                    _log.Debug("{Prefix}: {Method} {Url:l} failed after {Elapsed}ms: {Error:l}", _prefix, request.Method, url, timer.ElapsedMilliseconds, Describe(exp));
                    throw;
                }

                _log.Debug("{Prefix}: {Method} {Url:l} returned {Status} {Reason:l} in {Elapsed}ms", _prefix, request.Method, url, (int)response.StatusCode, response.ReasonPhrase, timer.ElapsedMilliseconds);

                if (!response.IsSuccessStatusCode && response.Content != null)
                {
                    try
                    {
                        // buffered, so the caller can still read the body
                        await response.Content.LoadIntoBufferAsync();
                        var body = (await response.Content.ReadAsStringAsync(cancellationToken)).Trim();
                        if (body.Length > 0)
                        {
                            _log.Debug("{Prefix}: {Method} {Url:l} response: {Body:l}", _prefix, request.Method, url, body.Length > MaxBodyLength ? body[..MaxBodyLength] + "..." : body);
                        }
                    }
                    catch (Exception exp) when (exp is HttpRequestException || exp is OperationCanceledException || exp is InvalidOperationException)
                    {
                        // the caller reads the body anyway, and reports any failure to do so
                    }
                }

                return response;
            }
        }
    }
}
