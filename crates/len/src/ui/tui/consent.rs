//! Tells a deliberate key press from auto-repeat and from typing that was already under way.
//!
//! Many terminals report a held key as a series of ordinary presses. The first repeat follows
//! after a longer pause, the rest arrive quickly. Only keys that grant consent pass through here.

use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent};

/// A new decision needs this long on screen before a key can accept it.
const READING_TIME: Duration = Duration::from_millis(300);
/// Longest usual pause between a press and its first repeat.
const FIRST_REPEAT: Duration = Duration::from_millis(1000);
/// Longest usual pause between later repeats.
const NEXT_REPEAT: Duration = Duration::from_millis(300);

#[derive(Debug, Default)]
pub(super) struct PressFilter {
    last: Option<(KeyCode, Instant)>,
    maybe_held: bool,
}

impl PressFilter {
    pub(super) const fn grants(code: KeyCode) -> bool {
        matches!(code, KeyCode::Char('a' | 'f' | 'y') | KeyCode::Enter)
    }

    /// Record every key. Returns whether a consent key may act on a decision shown at `shown_at`.
    pub(super) fn deliberate(&mut self, key: &KeyEvent, shown_at: Instant, now: Instant) -> bool {
        let previous = self.last.replace((key.code, now));
        let pause = previous
            .filter(|(code, _)| *code == key.code)
            .map(|(_, at)| now.saturating_duration_since(at));
        let separate = match pause {
            Some(pause) if pause < NEXT_REPEAT => {
                self.maybe_held = false;
                false
            }
            // A first repeat looks like a quick second press. A held key then speeds up,
            // so another press at this pace is deliberate.
            Some(pause) if pause < FIRST_REPEAT && !self.maybe_held => {
                self.maybe_held = true;
                false
            }
            _ => {
                self.maybe_held = false;
                true
            }
        };
        separate && now.saturating_duration_since(shown_at) >= READING_TIME
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    /// Feed presses at the given times (ms) and return the times that were accepted.
    fn accepted(presses: &[(u64, char)], shown_at: u64) -> Vec<u64> {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut filter = PressFilter::default();
        presses
            .iter()
            .filter(|(ms, c)| {
                let key = KeyEvent::new(KeyCode::Char(*c), KeyModifiers::NONE);
                filter.deliberate(&key, at(shown_at), at(*ms))
            })
            .map(|(ms, _)| *ms)
            .collect()
    }

    #[test]
    fn a_held_key_is_one_press_at_every_usual_repeat_rate() {
        for (delay, interval) in [
            (250, 15),
            (500, 33),
            (660, 40),
            (400, 100),
            (500, 200),
            (900, 250),
        ] {
            let mut held = vec![(1000, 'y')];
            held.extend((0..100).map(|n| (1000 + delay + n * interval, 'y')));
            assert_eq!(accepted(&held, 0), [1000], "{delay}/{interval}");
        }
    }

    #[test]
    fn separate_presses_are_accepted_and_impatient_ones_soon_get_through() {
        assert_eq!(accepted(&[(1000, 'y'), (2000, 'y')], 0), [1000, 2000]);
        assert_eq!(
            accepted(&[(1000, 'y'), (1400, 'y'), (1800, 'y')], 0),
            [1000, 1800]
        );
        assert_eq!(accepted(&[(1000, 'j'), (1100, 'y')], 0), [1000, 1100]);
    }

    #[test]
    fn typing_under_way_cannot_answer_a_question_that_just_appeared() {
        assert_eq!(accepted(&[(1000, 'y'), (1200, 'a')], 950), [0; 0]);
        assert_eq!(accepted(&[(1400, 'y')], 950), [1400]);
    }
}
