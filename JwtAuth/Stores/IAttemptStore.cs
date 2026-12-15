namespace JwtAuth.Stores
{
    /// <summary>
    /// Registro de intentos fallidos para el rate limiting (clave + instante de cada fallo).
    /// </summary>
    public interface IAttemptStore
    {
        /// <summary>
        /// Registra el intento solo si la clave tiene menos de <paramref name="max"/>
        /// desde <paramref name="since"/>. Debe ser atómico: contar y registrar en una
        /// sola operación, para que dos peticiones simultáneas no vean el mismo
        /// conteo y pasen las dos. Devuelve true si el intento quedó registrado.
        /// </summary>
        bool TryAdd(string key, DateTimeOffset since, int max, DateTimeOffset at);

        /// <summary>Quita un intento registrado (uno reservado que terminó bien).</summary>
        void RemoveOne(string key, DateTimeOffset at);

        DateTimeOffset? OldestSince(string key, DateTimeOffset since);

        void DeleteKey(string key);

        void PurgeBefore(DateTimeOffset before);
    }
}
