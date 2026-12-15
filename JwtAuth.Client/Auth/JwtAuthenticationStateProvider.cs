using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;

namespace JwtAuth.Client.Auth
{
    /// <summary>
    /// Proveedor de estado de autenticación para Blazor. Construye el
    /// <see cref="ClaimsPrincipal"/> a partir del access token almacenado y,
    /// si éste expiró, intenta renovarlo con el refresh token.
    /// </summary>
    public class JwtAuthenticationStateProvider : AuthenticationStateProvider
    {
        private static readonly AuthenticationState Anonymous =
            new(new ClaimsPrincipal(new ClaimsIdentity()));

        private readonly ITokenStore _tokenStore;
        private readonly AuthApiClient _apiClient;

        public JwtAuthenticationStateProvider(ITokenStore tokenStore, AuthApiClient apiClient)
        {
            _tokenStore = tokenStore;
            _apiClient = apiClient;
        }

        public override async Task<AuthenticationState> GetAuthenticationStateAsync()
        {
            string? accessToken = await _tokenStore.GetAccessTokenAsync();
            if (string.IsNullOrEmpty(accessToken))
                return Anonymous;

            if (JwtParser.IsExpired(accessToken))
            {
                // El access token expiró: se intenta renovar con el refresh token.
                // Si la API rechaza el refresh token, TryRefreshAsync ya borró la
                // sesión; si solo falló un momento, los tokens se conservan y la
                // próxima evaluación vuelve a intentarlo.
                if (!await _apiClient.TryRefreshAsync())
                    return Anonymous;
                accessToken = await _tokenStore.GetAccessTokenAsync();
            }

            return string.IsNullOrEmpty(accessToken)
                ? Anonymous
                : new AuthenticationState(BuildPrincipal(accessToken));
        }

        /// <summary>
        /// Re-evalúa el estado y notifica a la UI. Debe llamarse tras un login
        /// o logout para que los componentes se actualicen.
        /// </summary>
        public async Task NotifyAuthenticationChangedAsync()
        {
            AuthenticationState state = await GetAuthenticationStateAsync();
            NotifyAuthenticationStateChanged(Task.FromResult(state));
        }

        private static ClaimsPrincipal BuildPrincipal(string accessToken)
        {
            // Contrato común: el nombre viene en el claim "username" y el rol en
            // "role"; se declaran como tipos de nombre y rol para que
            // AuthorizeView/IsInRole funcionen correctamente.
            var identity = new ClaimsIdentity(
                JwtParser.ParseClaimsFromJwt(accessToken),
                authenticationType: "jwt",
                nameType: "username",
                roleType: "role");

            return new ClaimsPrincipal(identity);
        }
    }
}
