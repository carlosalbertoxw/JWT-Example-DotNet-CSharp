using JwtAuth.Stores;

namespace JwtAuth.Data.Stores
{
    /// <summary>
    /// Intentos fallidos de login/refresh en memoria (para el rate limiting).
    /// Un único candado protege todas las claves: contar y registrar no se pueden
    /// intercalar entre peticiones simultáneas.
    /// </summary>
    public class InMemoryAttemptStore : IAttemptStore
    {
        private readonly object _gate = new();
        private readonly Dictionary<string, List<DateTimeOffset>> _attempts = new();

        public bool TryAdd(string key, DateTimeOffset since, int max, DateTimeOffset at)
        {
            lock (_gate)
            {
                List<DateTimeOffset> attempts = Attempts(key);
                if (attempts.Count(a => a >= since) >= max)
                    return false;
                attempts.Add(at);
                return true;
            }
        }

        public void RemoveOne(string key, DateTimeOffset at)
        {
            lock (_gate)
            {
                if (_attempts.TryGetValue(key, out List<DateTimeOffset>? attempts) && attempts.Remove(at)
                    && attempts.Count == 0)
                    _attempts.Remove(key);
            }
        }

        public DateTimeOffset? OldestSince(string key, DateTimeOffset since)
        {
            lock (_gate)
            {
                if (!_attempts.TryGetValue(key, out List<DateTimeOffset>? attempts))
                    return null;
                DateTimeOffset[] inWindow = attempts.Where(a => a >= since).ToArray();
                return inWindow.Length == 0 ? null : inWindow.Min();
            }
        }

        public void DeleteKey(string key)
        {
            lock (_gate)
                _attempts.Remove(key);
        }

        public void PurgeBefore(DateTimeOffset before)
        {
            lock (_gate)
            {
                foreach (string key in _attempts.Keys.ToArray())
                {
                    List<DateTimeOffset> attempts = _attempts[key];
                    attempts.RemoveAll(a => a < before);
                    if (attempts.Count == 0)
                        _attempts.Remove(key);
                }
            }
        }

        private List<DateTimeOffset> Attempts(string key)
        {
            if (!_attempts.TryGetValue(key, out List<DateTimeOffset>? attempts))
            {
                attempts = [];
                _attempts[key] = attempts;
            }
            return attempts;
        }
    }
}
