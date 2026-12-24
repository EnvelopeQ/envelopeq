//! The threads that run `open`. Not the pool of libuv: a callback that uses the file system or DNS
//! needs that pool while an open waits for it.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

/// Work for a thread. It returns what to do after its place is free again: whoever learns that an
/// open has ended can start the next one.
pub(crate) type Job = Box<dyn FnOnce() -> Done + Send>;
pub(crate) type Done = Box<dyn FnOnce() + Send>;

/// No thread is free, and no further job may wait.
#[derive(Debug)]
pub(crate) struct Busy;

/// Threads that are started when needed and end when no job waits.
pub(crate) struct Workers {
    max_threads: usize,
    /// Running and waiting together.
    max_jobs: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    threads: usize,
    /// Running and waiting together.
    jobs: usize,
    waiting: VecDeque<Job>,
}

impl Workers {
    pub(crate) fn new(max_threads: usize, max_waiting: usize) -> Self {
        Self {
            max_threads,
            max_jobs: max_threads.saturating_add(max_waiting),
            state: Mutex::default(),
        }
    }

    pub(crate) fn is_full(&self) -> bool {
        self.lock().jobs >= self.max_jobs
    }

    /// Runs `job` on a thread, after the jobs that already wait.
    pub(crate) fn submit(self: &Arc<Self>, job: Job) -> Result<(), Busy> {
        let mut state = self.lock();
        if state.jobs >= self.max_jobs {
            return Err(Busy);
        }
        state.jobs += 1;
        state.waiting.push_back(job);
        if state.threads < self.max_threads {
            let workers = Arc::clone(self);
            let thread = thread::Builder::new().name("envelopeq-open".into());
            if thread.spawn(move || workers.run()).is_ok() {
                state.threads += 1;
            } else if state.threads == 0 {
                // The system has no thread for us, and none of ours will take the job.
                state.jobs -= 1;
                let job = state.waiting.pop_back();
                drop(state);
                drop(job);
                return Err(Busy);
            }
        }
        Ok(())
    }

    fn run(&self) {
        let mut state = self.lock();
        while let Some(job) = state.waiting.pop_front() {
            drop(state);
            // A panic must not take the place with it. The promise is rejected when the job drops it.
            let done = catch_unwind(AssertUnwindSafe(job)).ok();
            let finish = || {
                if let Some(done) = done {
                    let _ = catch_unwind(AssertUnwindSafe(done));
                }
            };
            state = self.lock();
            state.jobs -= 1;
            if state.waiting.is_empty() {
                state.threads -= 1;
                drop(state);
                finish();
                return;
            }
            drop(state);
            finish();
            state = self.lock();
        }
        state.threads -= 1;
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // No code of others runs under the lock, so the state is valid even after a panic.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
