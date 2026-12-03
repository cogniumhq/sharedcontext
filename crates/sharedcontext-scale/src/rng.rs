//! A small deterministic PRNG (SplitMix64) and the think-time distributions. No dependency: the
//! harness only needs uniform, Bernoulli, exponential and log-normal draws.

#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    /// A stream for one actor of one run: the same `(seed, stream)` gives the same draws.
    pub fn stream(seed: u64, stream: u64) -> Rng {
        let mut r = Rng::new(seed.wrapping_mul(0xA24B_AED4_963E_E407) ^ stream.wrapping_mul(0x9FB2_1C65_1E98_DF25));
        r.next_u64();
        r
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in [0, 1).
    pub fn f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// Uniform in [0, n); 0 when n == 0.
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }
    pub fn range(&mut self, lo: f64, hi: f64) -> f64 {
        lo + (hi - lo) * self.f64()
    }
    pub fn chance(&mut self, p: f64) -> bool {
        p > 0.0 && self.f64() < p
    }
    pub fn exp(&mut self, mean: f64) -> f64 {
        -mean * (1.0 - self.f64()).ln()
    }
    /// Standard normal (Box-Muller).
    pub fn normal(&mut self) -> f64 {
        let u1 = 1.0 - self.f64();
        let u2 = self.f64();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
}

/// A think-time distribution in milliseconds. Spec strings: `fixed:MS`, `uniform:MIN:MAX`,
/// `exp:MEAN`, `lognormal:MEDIAN:SIGMA`.
#[derive(Clone, Debug, PartialEq)]
pub enum Dist {
    Fixed(f64),
    Uniform(f64, f64),
    Exp(f64),
    LogNormal { median: f64, sigma: f64 },
}

impl Dist {
    pub fn parse(s: &str) -> Result<Dist, String> {
        let parts: Vec<&str> = s.split(':').collect();
        let num = |i: usize| -> Result<f64, String> { parts.get(i).ok_or_else(|| format!("{s}: missing value"))?.parse::<f64>().map_err(|e| format!("{s}: {e}")) };
        let d = match parts[0] {
            "fixed" => Dist::Fixed(num(1)?),
            "uniform" => Dist::Uniform(num(1)?, num(2)?),
            "exp" => Dist::Exp(num(1)?),
            "lognormal" => Dist::LogNormal { median: num(1)?, sigma: num(2)? },
            other => return Err(format!("unknown distribution {other:?} (fixed:MS | uniform:MIN:MAX | exp:MEAN | lognormal:MEDIAN:SIGMA)")),
        };
        match &d {
            Dist::Uniform(a, b) if a > b || *a < 0.0 => Err(format!("{s}: need 0 <= min <= max")),
            Dist::Fixed(v) | Dist::Exp(v) if *v < 0.0 => Err(format!("{s}: negative")),
            Dist::LogNormal { median, sigma } if *median <= 0.0 || *sigma < 0.0 => Err(format!("{s}: need median > 0, sigma >= 0")),
            _ => Ok(d),
        }
    }
    pub fn sample(&self, r: &mut Rng) -> f64 {
        match *self {
            Dist::Fixed(v) => v,
            Dist::Uniform(a, b) => r.range(a, b),
            Dist::Exp(m) => r.exp(m),
            Dist::LogNormal { median, sigma } => median * (sigma * r.normal()).exp(),
        }
    }
    pub fn mean(&self) -> f64 {
        match *self {
            Dist::Fixed(v) => v,
            Dist::Uniform(a, b) => (a + b) / 2.0,
            Dist::Exp(m) => m,
            Dist::LogNormal { median, sigma } => median * (sigma * sigma / 2.0).exp(),
        }
    }
    pub fn spec(&self) -> String {
        match self {
            Dist::Fixed(v) => format!("fixed:{v}"),
            Dist::Uniform(a, b) => format!("uniform:{a}:{b}"),
            Dist::Exp(m) => format!("exp:{m}"),
            Dist::LogNormal { median, sigma } => format!("lognormal:{median}:{sigma}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_are_deterministic_and_distinct() {
        let a: Vec<u64> = (0..4).map(|_| Rng::stream(7, 1).next_u64()).collect();
        assert!(a.iter().all(|x| *x == a[0]));
        assert_ne!(Rng::stream(7, 1).next_u64(), Rng::stream(7, 2).next_u64());
        assert_ne!(Rng::stream(7, 1).next_u64(), Rng::stream(8, 1).next_u64());
    }

    #[test]
    fn distributions_parse_and_have_the_stated_mean() {
        for (spec, mean) in [("fixed:100", 100.0), ("uniform:0:200", 100.0), ("exp:100", 100.0), ("lognormal:100:0.5", 100.0 * (0.125f64).exp())] {
            let d = Dist::parse(spec).unwrap();
            assert_eq!(Dist::parse(&d.spec()).unwrap(), d);
            let mut r = Rng::new(1);
            let n = 200_000;
            let m = (0..n).map(|_| d.sample(&mut r)).sum::<f64>() / n as f64;
            assert!((m - mean).abs() / mean < 0.02, "{spec}: sample mean {m} vs {mean}");
            assert!((d.mean() - mean).abs() < 1e-9);
        }
        assert!(Dist::parse("poisson:3").is_err());
        assert!(Dist::parse("uniform:5:1").is_err());
        assert!(Dist::parse("exp").is_err());
    }
}
