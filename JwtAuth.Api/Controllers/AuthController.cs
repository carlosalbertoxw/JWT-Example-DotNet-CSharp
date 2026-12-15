using JwtAuth.Security;
using JwtAuth.Services;
using JwtAuth.Tokens;
using JwtAuth.Api.Contracts;
using JwtAuth.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace JwtAuth.Api.Controllers
{
    /// <summary>
    /// Endpoints de autenticación: login, refresh, logout y consulta del
    /// usuario autenticado. Toda la lógica JWT vive en el proyecto JwtAuth;
    /// este controlador solo traduce entre HTTP y la librería. Login y refresh
    /// responden 429 con Retry-After tras varios intentos fallidos.
    /// </summary>
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly IAuthService _authService;
        private readonly AuthRateLimits _limits;

        public AuthController(IAuthService authService, AuthRateLimits limits)
        {
            _authService = authService;
            _limits = limits;
        }

        /// <summary>Valida credenciales y devuelve un par de tokens.</summary>
        [HttpPost("login")]
        [AllowAnonymous]
        [ProducesResponseType(typeof(TokenResponse), StatusCodes.Status200OK)]
        [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status401Unauthorized)]
        [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status429TooManyRequests)]
        public IActionResult Login([FromBody] LoginRequest request)
        {
            // Dos contadores de fallos:
            //  - por cuenta: frena la fuerza bruta contra un usuario aunque el atacante rote de IP;
            //  - por IP: frena el "password spraying" (una contraseña contra muchas cuentas).
            // Cada intento se reserva antes de verificar la contraseña (ver
            // RateLimiter): si falla, las reservas quedan como fallos.
            string accountKey = "login:user:" + request.Username.ToLowerInvariant();
            string ipKey = "login:ip:" + ClientIp();
            if (!_limits.Account.TryAcquire(accountKey, out DateTimeOffset accountAttempt))
                return TooMany(_limits.Account, accountKey);
            if (!_limits.Ip.TryAcquire(ipKey, out DateTimeOffset ipAttempt))
            {
                _limits.Account.Release(accountKey, accountAttempt);
                return TooMany(_limits.Ip, ipKey);
            }

            AuthResult result = _authService.Login(request.Username, request.Password);
            if (!result.Succeeded)
                return Unauthorized(new ErrorResponse(result.Error!));

            // Login correcto: se borra el contador de la cuenta, pero de la IP solo
            // se devuelve este intento. Si se borrara todo el de la IP, un atacante
            // con una cuenta propia podría reiniciarlo a voluntad.
            _limits.Account.Clear(accountKey);
            _limits.Ip.Release(ipKey, ipAttempt);
            return Ok(ToResponse(result));
        }

        /// <summary>Renueva el par de tokens a partir de un refresh token válido.</summary>
        [HttpPost("refresh")]
        [AllowAnonymous]
        [ProducesResponseType(typeof(TokenResponse), StatusCodes.Status200OK)]
        [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status401Unauthorized)]
        [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status429TooManyRequests)]
        public IActionResult Refresh([FromBody] RefreshRequest request)
        {
            // Límite por IP para impedir adivinar refresh tokens. Un canje correcto
            // solo devuelve su propio intento: si borrara el contador, un atacante
            // con un token propio podría intercalar canjes válidos para reiniciarlo.
            string ipKey = "refresh:ip:" + ClientIp();
            if (!_limits.Ip.TryAcquire(ipKey, out DateTimeOffset attempt))
                return TooMany(_limits.Ip, ipKey);

            AuthResult result = _authService.Refresh(request.RefreshToken);
            if (!result.Succeeded)
                return Unauthorized(new ErrorResponse(result.Error!));

            _limits.Ip.Release(ipKey, attempt);
            return Ok(ToResponse(result));
        }

        /// <summary>
        /// Revoca el refresh token enviado y cierra solo esa sesión. Es público:
        /// quien tiene el refresh token ya puede usarlo, así que poseerlo basta
        /// para revocarlo, y el cliente no necesita un access token vigente (ni
        /// renovarlo) para salir. Responde 200 aunque el token no exista, para no
        /// revelar su validez.
        /// </summary>
        [HttpPost("logout")]
        [AllowAnonymous]
        [ProducesResponseType(typeof(MessageResponse), StatusCodes.Status200OK)]
        public IActionResult Logout([FromBody] RefreshRequest request)
        {
            _authService.Logout(request.RefreshToken);
            return Ok(new MessageResponse("Sesión cerrada"));
        }

        /// <summary>Devuelve la información del usuario autenticado (claims del token).</summary>
        [HttpGet("me")]
        [Authorize]
        [ProducesResponseType(typeof(MeResponse), StatusCodes.Status200OK)]
        [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status401Unauthorized)]
        public IActionResult Me()
        {
            _ = long.TryParse(User.FindFirst("exp")?.Value, out long exp);
            return Ok(new MeResponse(
                User.FindFirst("sub")?.Value,
                User.FindFirst(TokenService.UsernameClaim)?.Value,
                User.FindFirst(TokenService.RoleClaim)?.Value,
                exp));
        }

        private static TokenResponse ToResponse(AuthResult result) =>
            new(result.Tokens!.AccessToken, result.Tokens.RefreshToken, result.Tokens.ExpiresInSeconds);

        private string ClientIp() => HttpContext.Connection.RemoteIpAddress?.ToString() ?? "desconocida";

        /// <summary>Respuesta 429 con Retry-After para una clave que agotó sus intentos.</summary>
        private ObjectResult TooMany(RateLimiter limiter, string key)
        {
            Response.Headers.RetryAfter = limiter.RetryAfterSeconds(key).ToString();
            return StatusCode(StatusCodes.Status429TooManyRequests,
                new ErrorResponse("Demasiados intentos; espera antes de reintentar"));
        }
    }
}
