//! 1024-bit sliding anti-replay window for DataFrame counters.
//!
//! The window was widened from 64 to 1024 counters so that bursts of
//! reordering (relay fallback, multipath, retransmission after path
//! switches) do not push still-legitimate packets out of the window.
//! Memory cost is a fixed 128-byte bitmap per session slot.

/// Number of counters tracked behind (and including) the highest seen counter.
pub const REPLAY_WINDOW_SIZE: u64 = 1024;

const BITMAP_WORDS: usize = (REPLAY_WINDOW_SIZE / 64) as usize;

/// Tracks seen packet counters within a 1024-packet sliding window.
///
/// Bit `d` of the bitmap records whether counter `last_counter - d` has been
/// accepted. Use [`check`](Self::check) before AEAD decryption and
/// [`accept`](Self::accept) only after authentication succeeds so forged
/// packets cannot shift the window.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    last_counter: u64,
    bitmap: [u64; BITMAP_WORDS],
    initialized: bool,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            last_counter: 0,
            bitmap: [0; BITMAP_WORDS],
            initialized: false,
        }
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    fn bit(&self, diff: u64) -> bool {
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.bitmap[word] >> bit) & 1 == 1
    }

    fn set_bit(&mut self, diff: u64) {
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        self.bitmap[word] |= 1u64 << bit;
    }

    /// Shifts the bitmap left by `diff` positions (toward older counters),
    /// dropping bits that fall out of the window. Caller guarantees
    /// `diff < REPLAY_WINDOW_SIZE`.
    fn shift_left(&mut self, diff: u64) {
        let word_shift = (diff / 64) as usize;
        let bit_shift = (diff % 64) as u32;
        let mut shifted = [0u64; BITMAP_WORDS];
        for i in (0..BITMAP_WORDS).rev() {
            if i < word_shift {
                break;
            }
            let src = i - word_shift;
            let mut v = self.bitmap[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                v |= self.bitmap[src - 1] >> (64 - bit_shift);
            }
            shifted[i] = v;
        }
        self.bitmap = shifted;
    }

    /// Returns `true` if `counter` would be accepted without mutating state.
    pub fn check(&self, counter: u64) -> bool {
        if !self.initialized || counter > self.last_counter {
            return true;
        }
        let diff = self.last_counter - counter;
        if diff >= REPLAY_WINDOW_SIZE {
            return false;
        }
        !self.bit(diff)
    }

    /// Records `counter` as seen. Returns `false` if it was a duplicate or too old.
    pub fn accept(&mut self, counter: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.last_counter = counter;
            self.bitmap = [0; BITMAP_WORDS];
            self.set_bit(0);
            return true;
        }
        if counter > self.last_counter {
            let diff = counter - self.last_counter;
            if diff >= REPLAY_WINDOW_SIZE {
                self.bitmap = [0; BITMAP_WORDS];
            } else {
                self.shift_left(diff);
            }
            self.last_counter = counter;
            self.set_bit(0);
            return true;
        }
        let diff = self.last_counter - counter;
        if diff >= REPLAY_WINDOW_SIZE || self.bit(diff) {
            return false;
        }
        self.set_bit(diff);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_tracks_1024_counters() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(10_000));
        assert!(!w.accept(10_000)); // duplicate head
                                    // Oldest in-window counter: diff = 1023.
        assert!(w.accept(10_000 - 1023));
        assert!(!w.accept(10_000 - 1023)); // duplicate at window edge
                                           // diff = 1024: too old.
        assert!(!w.accept(10_000 - 1024));
        assert!(!w.check(10_000 - 1024));
        // Out-of-order fill across word boundaries.
        for d in [1u64, 63, 64, 65, 127, 128, 511, 512, 1000] {
            assert!(w.check(10_000 - d), "diff {d} should be unseen");
            assert!(w.accept(10_000 - d), "diff {d} should accept");
            assert!(!w.accept(10_000 - d), "diff {d} duplicate");
        }
    }

    #[test]
    fn advancing_shifts_bitmap_across_words() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(0));
        // Advance by 100: counter 0 now at diff 100 (word 1).
        assert!(w.accept(100));
        assert!(!w.accept(0));
        assert!(w.accept(1));
        assert!(!w.accept(1));
        // Advance by exactly 64 (word shift, no bit shift).
        assert!(w.accept(164));
        assert!(!w.accept(100)); // diff 64, was head
        assert!(!w.accept(0)); // diff 164
        assert!(w.accept(101));
        // Advance by 1023: counter 164 lands at diff 1023 (still tracked).
        assert!(w.accept(164 + 1023));
        assert!(!w.accept(164));
        assert!(!w.accept(163)); // diff 1024: fell out
    }

    #[test]
    fn jump_beyond_window_resets_bitmap() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(5));
        assert!(w.accept(5 + REPLAY_WINDOW_SIZE)); // diff == window: reset
        assert!(!w.accept(5)); // now too old
        assert!(w.accept(5 + REPLAY_WINDOW_SIZE - 1));
        // Huge jump (counter wrap-ish / new session counter base).
        assert!(w.accept(u64::MAX - 1));
        assert!(!w.accept(u64::MAX - 1));
        assert!(w.accept(u64::MAX));
        assert!(!w.accept(0));
    }
}
