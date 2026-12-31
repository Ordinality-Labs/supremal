//! Deterministic primitives for simulating time and faults without I/O.

/// A seeded SplitMix64 generator for simulation, not cryptography.
pub struct SimRng {
    state: u64,
}

impl SimRng {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    /// Draw a uniform value in `0..upper`. Panics if `upper` is zero.
    pub fn next_range(&mut self, upper: u64) -> u64 {
        assert!(upper > 0, "upper bound must not be zero");
        let threshold = upper.wrapping_neg() % upper;
        loop {
            let value = self.next_u64();
            if value >= threshold {
                return value % upper;
            }
        }
    }

    /// Draw an outcome in basis points. Panics for probabilities above 10,000.
    pub fn next_bool(&mut self, probability_bps: u16) -> bool {
        assert!(probability_bps <= 10_000, "invalid probability");
        self.next_range(10_000) < u64::from(probability_bps)
    }
}

/// A monotonic clock in simulated milliseconds.
pub struct SimClock {
    now_ms: u64,
}

impl SimClock {
    pub const fn new(start_ms: u64) -> Self {
        Self { now_ms: start_ms }
    }

    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Advance explicitly, saturating at the largest representable timestamp.
    pub fn advance_ms(&mut self, delta: u64) {
        self.now_ms = self.now_ms.saturating_add(delta);
    }
}

pub struct SimContext {
    pub rng: SimRng,
    pub clock: SimClock,
}

impl SimContext {
    pub const fn new(seed: u64, start_ms: u64) -> Self {
        Self {
            rng: SimRng::new(seed),
            clock: SimClock::new(start_ms),
        }
    }

    pub fn should_inject_fault(&mut self, probability_bps: u16) -> bool {
        self.rng.next_bool(probability_bps)
    }
}

#[cfg(test)]
mod tests {
    use super::{SimClock, SimContext, SimRng};

    fn replay(seed: u64) -> [u8; 16 * 17] {
        let mut sim = SimContext::new(seed, 100);
        let mut trace = [0; 16 * 17];
        let mut state = 0_u64;

        for event in trace.as_chunks_mut::<17>().0 {
            let elapsed_ms = sim.rng.next_range(25);
            sim.clock.advance_ms(elapsed_ms);
            let fault = sim.should_inject_fault(2_500);
            if !fault {
                state += sim.rng.next_range(10);
            }
            event[..8].copy_from_slice(&sim.clock.now_ms().to_le_bytes());
            event[8] = u8::from(fault);
            event[9..].copy_from_slice(&state.to_le_bytes());
        }

        trace
    }

    #[test]
    fn replays_time_state_and_faults_byte_for_byte() {
        let trace = replay(42);
        assert_eq!(trace, replay(42));
        assert_ne!(trace, replay(43));
        let (events, _) = trace.as_chunks::<17>();
        assert!(events.iter().any(|event| event[8] == 1));
        assert!(events.iter().any(|event| event[8] == 0));
    }

    #[test]
    fn matches_the_seeded_rng_sequence() {
        let mut rng = SimRng::new(0);
        assert_eq!(rng.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(rng.next_u64(), 0x6e78_9e6a_a1b9_65f4);
    }

    #[test]
    fn handles_empty_advance_and_probability_boundaries() {
        let mut clock = SimClock::new(u64::MAX - 1);
        clock.advance_ms(0);
        assert_eq!(clock.now_ms(), u64::MAX - 1);
        clock.advance_ms(2);
        assert_eq!(clock.now_ms(), u64::MAX);

        let mut sim = SimContext::new(0, 0);
        assert_eq!(sim.rng.next_range(1), 0);
        assert!(!sim.should_inject_fault(0));
        assert!(sim.should_inject_fault(10_000));
    }

    #[test]
    #[should_panic(expected = "upper bound must not be zero")]
    fn rejects_an_empty_range() {
        SimRng::new(0).next_range(0);
    }

    #[test]
    #[should_panic(expected = "invalid probability")]
    fn rejects_an_invalid_probability() {
        SimRng::new(0).next_bool(10_001);
    }
}
