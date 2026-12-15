namespace JwtAuth.Models
{
    /// <summary>
    /// Por qué se revocó un refresh token. Solo el reuso de un token que NO se
    /// cerró con logout indica un posible robo.
    /// </summary>
    public enum RevocationReason
    {
        /// <summary>Se canjeó por un par nuevo (rotación).</summary>
        Rotated,

        /// <summary>Su dueño cerró la sesión.</summary>
        Logout,

        /// <summary>Se revocó toda la familia del usuario tras detectar un reuso.</summary>
        ReuseDetected
    }
}
