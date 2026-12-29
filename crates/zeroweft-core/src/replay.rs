//! 64-bit sliding anti-replay window for DataFrame counters.

const WINDOW_SIZE: u64 = 64;

/// Tracks seen packet counters within a 64-packet sliding window.
///
/// Use [`check`](Self::check) before AEAD decryption and [`accept`](Self::accept)
/// only after authentication succeeds so forged packets cannot shift the window.
#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    last_counter: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `counter` would be accepted without mutating state.
    pub fn check(&self, counter: u64) -> bool {
        if !self.initialized || counter > self.last_counter {
            return true;
        }
        let diff = self.last_counter - counter;
        if diff >= WINDOW_SIZE {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    /// Records `counter` as seen. Returns `false` if it was a duplicate or too old.
    pub fn accept(&mut self, counter: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.last_counter = counter;
            self.bitmap = 1;
            return true;
        }
        if counter > self.last_counter {
            let diff = counter - self.last_counter;
            self.bitmap = if diff >= WINDOW_SIZE {
                1
            } else {
                (self.bitmap << diff) | 1
            };
            self.last_counter = counter;
            return true;
        }
        let diff = self.last_counter - counter;
        if diff >= WINDOW_SIZE {
            return false;
        }
        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }
}
