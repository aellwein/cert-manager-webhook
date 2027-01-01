// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! Remembers what access reviews said, as the Go library does, so that the API server is not asked
//! again for every request.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::time::Instant;

/// How many answers are remembered, and how long a question may be to be remembered, both as of
/// the Kubernetes API server library.
const MOST: usize = 8192;
const LONGEST: usize = 10_000;

/// What a review said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    Allowed,
    /// Refused for good.
    Denied,
    /// Nothing allows it, which refuses as well.
    NoOpinion,
}

/// What a review said, and until when that holds.
#[derive(Clone, Copy)]
struct Answer {
    decision: Decision,
    until: Instant,
}

/// The answers of access reviews by their questions.
#[derive(Default)]
pub(crate) struct Reviews {
    allowed_for: Duration,
    denied_for: Duration,
    answers: Mutex<HashMap<String, Answer>>,
}

impl Reviews {
    /// Remembers an allowing answer for `allowed_for` and a denying one for `denied_for`. Zero
    /// remembers nothing.
    pub(crate) fn new(allowed_for: Duration, denied_for: Duration) -> Self {
        Self {
            allowed_for,
            denied_for,
            answers: Mutex::default(),
        }
    }

    /// What was answered to `question`, if that still holds.
    pub(crate) fn recall(&self, question: &str) -> Option<Decision> {
        let now = Instant::now();
        self.answers()
            .get(question)
            .filter(|answer| now < answer.until)
            .map(|answer| answer.decision)
    }

    pub(crate) fn remember(&self, question: String, decision: Decision) {
        let holds = if decision == Decision::Allowed {
            self.allowed_for
        } else {
            self.denied_for
        };
        if holds.is_zero() || question.len() > LONGEST {
            return;
        }
        let now = Instant::now();
        // A time too far ahead for the clock is not remembered.
        let Some(until) = now.checked_add(holds) else {
            return;
        };
        let mut answers = self.answers();
        if answers.len() >= MOST {
            answers.retain(|_, answer| now < answer.until);
            // All of them still hold: start over rather than grow.
            if answers.len() >= MOST {
                answers.clear();
            }
        }
        answers.insert(question, Answer { decision, until });
    }

    fn answers(&self) -> MutexGuard<'_, HashMap<String, Answer>> {
        // Nothing can leave the map half changed.
        self.answers.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use tokio::time;

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    #[tokio::test(start_paused = true)]
    async fn forgets_each_answer_in_its_time() {
        let reviews = Reviews::new(SECOND * 10, SECOND);
        reviews.remember("yes".to_owned(), Decision::Allowed);
        reviews.remember("no".to_owned(), Decision::NoOpinion);
        assert_eq!(reviews.recall("yes"), Some(Decision::Allowed));
        assert_eq!(reviews.recall("no"), Some(Decision::NoOpinion));

        time::advance(SECOND).await;
        assert_eq!(reviews.recall("yes"), Some(Decision::Allowed));
        assert_eq!(reviews.recall("no"), None);

        time::advance(SECOND * 9).await;
        assert_eq!(reviews.recall("yes"), None);
    }

    #[tokio::test]
    async fn remembers_nothing_for_no_time() {
        let reviews = Reviews::new(Duration::ZERO, Duration::ZERO);
        reviews.remember("yes".to_owned(), Decision::Allowed);
        reviews.remember("no".to_owned(), Decision::NoOpinion);

        assert_eq!(reviews.recall("yes"), None);
        assert_eq!(reviews.recall("no"), None);
    }

    #[tokio::test]
    async fn stays_bounded() {
        let reviews = Reviews::new(SECOND, SECOND);
        reviews.remember("x".repeat(LONGEST + 1), Decision::Allowed);
        assert_eq!(reviews.answers().len(), 0);

        for question in 0..=MOST {
            reviews.remember(question.to_string(), Decision::Allowed);
        }
        assert!(reviews.answers().len() <= MOST);
        assert_eq!(reviews.recall(&MOST.to_string()), Some(Decision::Allowed));
    }
}
