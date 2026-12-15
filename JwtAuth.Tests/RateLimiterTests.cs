using JwtAuth.Security;
using JwtAuth.Data.Stores;

namespace JwtAuth.Tests
{
    [TestFixture]
    public class RateLimiterTests
    {
        private ManualTimeProvider _time = null!;
        private RateLimiter _limiter = null!;

        [SetUp]
        public void SetUp()
        {
            _time = new ManualTimeProvider(DateTimeOffset.UtcNow);
            _limiter = new RateLimiter(new InMemoryAttemptStore(), 3, TimeSpan.FromMinutes(1), _time);
        }

        [Test]
        public void DeberiaReservarHastaElLimite_LuegoBloquear_YReportarRetryAfter()
        {
            for (int i = 0; i < 3; i++)
                Assert.That(_limiter.TryAcquire("login:user:admin", out _), Is.True);

            Assert.That(_limiter.TryAcquire("login:user:admin", out _), Is.False);
            Assert.That(_limiter.RetryAfterSeconds("login:user:admin"), Is.InRange(1, 60));
        }

        [Test]
        public void UnIntentoDevuelto_NoCuentaComoFallo()
        {
            for (int i = 0; i < 5; i++)
            {
                Assert.That(_limiter.TryAcquire("login:ip:10.0.0.1", out DateTimeOffset attempt), Is.True);
                _limiter.Release("login:ip:10.0.0.1", attempt);
            }

            Assert.That(_limiter.TryAcquire("login:ip:10.0.0.1", out _), Is.True);
        }

        [Test]
        public void CadaClaveSeLimitaPorSeparado_YClearReinicia()
        {
            for (int i = 0; i < 3; i++)
                _limiter.TryAcquire("login:user:admin", out _);

            Assert.That(_limiter.TryAcquire("login:user:user", out _), Is.True);
            _limiter.Clear("login:user:admin");
            Assert.That(_limiter.TryAcquire("login:user:admin", out _), Is.True);
        }

        [Test]
        public void LosFallosFueraDeLaVentanaNoCuentan()
        {
            for (int i = 0; i < 3; i++)
                _limiter.TryAcquire("login:ip:10.0.0.1", out _);

            _time.Advance(TimeSpan.FromSeconds(61));

            Assert.That(_limiter.TryAcquire("login:ip:10.0.0.1", out _), Is.True);
        }

        [Test]
        public void UnaRafagaSimultanea_NoSuperaElLimite()
        {
            int acquired = 0;
            Parallel.For(0, 32, i =>
            {
                if (_limiter.TryAcquire("login:user:rafaga", out _))
                    Interlocked.Increment(ref acquired);
            });

            Assert.That(acquired, Is.EqualTo(3));
        }
    }
}
