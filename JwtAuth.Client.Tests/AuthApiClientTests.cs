using System.Net;
using JwtAuth.Client.Auth;
using JwtAuth.Client.Models;
using JwtAuth.Client.Tests.Helpers;

namespace JwtAuth.Client.Tests
{
    [TestFixture]
    public class AuthApiClientTests
    {
        private const string LoginJson =
            "{\"access_token\":\"a1\",\"refresh_token\":\"r1\",\"token_type\":\"Bearer\",\"expires_in\":900}";

        private static (AuthApiClient client, InMemoryTokenStore store) Build(
            FakeHttpMessageHandler handler)
        {
            var http = new HttpClient(handler) { BaseAddress = new Uri("http://localhost/") };
            var store = new InMemoryTokenStore();
            return (new AuthApiClient(http, store, new RefreshCoordinator()), store);
        }

        [Test]
        public async Task LoginAsync_DeberiaGuardarTokens_EnExito()
        {
            var handler = new FakeHttpMessageHandler(req =>
                FakeHttpMessageHandler.Json(HttpStatusCode.OK, LoginJson));
            var (client, store) = Build(handler);

            LoginResult result = await client.LoginAsync("admin", "Admin123!");

            Assert.That(result, Is.EqualTo(LoginResult.Success));
            Assert.That(store.AccessToken, Is.EqualTo("a1"));
            Assert.That(store.RefreshToken, Is.EqualTo("r1"));
        }

        [Test]
        public async Task LoginAsync_DeberiaFallar_Con401()
        {
            var handler = new FakeHttpMessageHandler(req =>
                FakeHttpMessageHandler.Empty(HttpStatusCode.Unauthorized));
            var (client, store) = Build(handler);

            LoginResult result = await client.LoginAsync("admin", "mala");

            Assert.That(result, Is.EqualTo(LoginResult.InvalidCredentials));
            Assert.That(store.AccessToken, Is.Null);
        }

        [Test]
        public async Task LoginAsync_DeberiaDistinguirElLimiteDeIntentos()
        {
            var handler = new FakeHttpMessageHandler(req =>
                FakeHttpMessageHandler.Empty(HttpStatusCode.TooManyRequests));
            var (client, store) = Build(handler);

            LoginResult result = await client.LoginAsync("admin", "mala");

            Assert.That(result, Is.EqualTo(LoginResult.TooManyAttempts));
            Assert.That(store.AccessToken, Is.Null);
        }

        [Test]
        public async Task TryRefreshAsync_DeberiaBorrarLaSesion_SiLaApiRechazaElRefreshToken()
        {
            var handler = new FakeHttpMessageHandler(req =>
                FakeHttpMessageHandler.Empty(HttpStatusCode.Unauthorized));
            var (client, store) = Build(handler);
            store.AccessToken = "a1";
            store.RefreshToken = "r1";

            bool refreshed = await client.TryRefreshAsync();

            Assert.That(refreshed, Is.False);
            Assert.That(store.AccessToken, Is.Null);
            Assert.That(store.RefreshToken, Is.Null);
        }

        [Test]
        public async Task TryRefreshAsync_DeberiaConservarLaSesion_AnteUnFalloPasajero()
        {
            var handler = new FakeHttpMessageHandler(req =>
                FakeHttpMessageHandler.Empty(HttpStatusCode.ServiceUnavailable));
            var (client, store) = Build(handler);
            store.AccessToken = "a1";
            store.RefreshToken = "r1";

            bool refreshed = await client.TryRefreshAsync();

            Assert.That(refreshed, Is.False);
            Assert.That(store.RefreshToken, Is.EqualTo("r1"), "un 503 no significa que la sesión murió");
        }

        [Test]
        public async Task LogoutAsync_DeberiaLimpiarElStore_AunqueLaApiFalle()
        {
            var handler = new FakeHttpMessageHandler(req =>
                FakeHttpMessageHandler.Empty(HttpStatusCode.InternalServerError));
            var (client, store) = Build(handler);
            store.AccessToken = "a1";
            store.RefreshToken = "r1";

            await client.LogoutAsync();

            Assert.That(store.AccessToken, Is.Null);
            Assert.That(store.RefreshToken, Is.Null);
        }

        [Test]
        public async Task LogoutAsync_DeberiaEnviarElRefreshToken_SinAccessToken()
        {
            HttpRequestMessage? captured = null;
            string? body = null;
            var handler = new FakeHttpMessageHandler(req =>
            {
                captured = req;
                body = req.Content!.ReadAsStringAsync().Result;
                return FakeHttpMessageHandler.Json(HttpStatusCode.OK, "{\"message\":\"ok\"}");
            });
            var (client, store) = Build(handler);
            store.AccessToken = "a1-expirado";
            store.RefreshToken = "r1";

            await client.LogoutAsync();

            Assert.That(captured!.RequestUri!.AbsolutePath, Is.EqualTo("/api/auth/logout"));
            Assert.That(captured.Headers.Authorization, Is.Null,
                "el logout no debe depender de un access token vigente");
            Assert.That(body, Does.Contain("\"refresh_token\":\"r1\""));
            Assert.That(store.RefreshToken, Is.Null);
        }
    }
}
