using JwtAuth.Stores;

namespace JwtAuth.Security
{
    /// <summary>
    /// Límite de intentos con ventana deslizante (protección anti fuerza bruta).
    /// Solo cuentan los intentos FALLIDOS: tras <c>maxAttempts</c> fallos dentro
    /// de la ventana, la clave queda bloqueada hasta que el más antiguo salga de
    /// ella. La clave agrupa los intentos, p. ej. <c>login:user:&lt;usuario&gt;</c>
    /// o <c>login:ip:&lt;ip&gt;</c>.
    /// </summary>
    /// <remarks>
    /// Cada intento se reserva ANTES de verificar la contraseña
    /// (<see cref="TryAcquire"/>) y se devuelve si sale bien (<see cref="Release"/>).
    /// Así, peticiones simultáneas no pueden saltarse el límite: cada una ocupa su
    /// lugar en el contador mientras se verifica, en vez de mirar un contador que
    /// todavía no se actualizó.
    /// </remarks>
    public class RateLimiter
    {
        private readonly IAttemptStore _attempts;
        private readonly int _maxAttempts;
        private readonly TimeSpan _window;
        private readonly TimeProvider _time;

        public RateLimiter(IAttemptStore attempts, int maxAttempts, TimeSpan window, TimeProvider time)
        {
            _attempts = attempts;
            _maxAttempts = maxAttempts;
            _window = window;
            _time = time;
        }

        /// <summary>
        /// Reserva un intento. Devuelve false si la clave ya agotó sus intentos (hay
        /// que responder 429); si no, <paramref name="attempt"/> identifica la
        /// reserva para devolverla con <see cref="Release"/>.
        /// </summary>
        public bool TryAcquire(string key, out DateTimeOffset attempt)
        {
            attempt = _time.GetUtcNow();
            // Mantenimiento oportunista: descartar intentos fuera de la ventana.
            _attempts.PurgeBefore(attempt - _window);
            return _attempts.TryAdd(key, attempt - _window, _maxAttempts, attempt);
        }

        /// <summary>Devuelve un intento reservado que terminó bien: no cuenta como fallo.</summary>
        public void Release(string key, DateTimeOffset attempt) => _attempts.RemoveOne(key, attempt);

        /// <summary>Segundos que faltan para poder reintentar (para el header Retry-After).</summary>
        public int RetryAfterSeconds(string key)
        {
            DateTimeOffset? oldest = _attempts.OldestSince(key, WindowStart());
            if (oldest is null)
                return 0;
            return Math.Max(0, (int)Math.Ceiling((oldest.Value + _window - _time.GetUtcNow()).TotalSeconds));
        }

        public void Clear(string key) => _attempts.DeleteKey(key);

        private DateTimeOffset WindowStart() => _time.GetUtcNow() - _window;
    }
}
