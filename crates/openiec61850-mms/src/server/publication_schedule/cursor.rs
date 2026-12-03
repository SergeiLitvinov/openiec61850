//! One bounded fairness/observation policy for log-only and mixed original producers.
#[derive(Clone, Debug)]
pub(in crate::server) struct Cursor {
    maximum: usize,
    next: usize,
    last_now: Option<u64>,
}
pub(in crate::server) enum Error<E> {
    Configuration,
    Clock,
    Source { index: usize, error: E },
}
pub(in crate::server) struct Turn<'a> {
    cursor: &'a mut Cursor,
    index: Option<usize>,
    now: u64,
}
impl Turn<'_> {
    pub const fn index(&self) -> Option<usize> {
        self.index
    }
    pub const fn now(&self) -> u64 {
        self.now
    }
    pub fn commit(self) {
        self.cursor.last_now = Some(self.now);
    }
}
impl Cursor {
    pub fn new(maximum: usize) -> Option<Self> {
        (1..=64).contains(&maximum).then_some(Self {
            maximum,
            next: 0,
            last_now: None,
        })
    }
    pub fn prepare<E>(
        &mut self,
        now: u64,
        ready: impl IntoIterator<Item = Result<Option<u64>, E>>,
    ) -> Result<Turn<'_>, Error<E>> {
        if self.last_now.is_some_and(|last| now < last) {
            return Err(Error::Clock);
        }
        let mut after = None;
        let mut wrapped = None;
        let mut count = 0;
        for (index, ready) in ready.into_iter().enumerate() {
            if index >= self.maximum {
                return Err(Error::Configuration);
            }
            let ready = ready.map_err(|error| Error::Source { index, error })?;
            count = index + 1;
            if ready.is_some_and(|at| now >= at) {
                if index >= self.next {
                    after = after.or(Some(index));
                } else {
                    wrapped = wrapped.or(Some(index));
                }
            }
        }
        let index = after.or(wrapped);
        if let Some(index) = index {
            self.next = (index + 1) % count;
        }
        Ok(Turn {
            cursor: self,
            index,
            now,
        })
    }
    pub fn wake_at<E>(
        &self,
        ready: impl IntoIterator<Item = Result<Option<u64>, E>>,
    ) -> Result<Option<u64>, Error<E>> {
        let mut wake = None;
        for (index, ready) in ready.into_iter().enumerate() {
            if index >= self.maximum {
                return Err(Error::Configuration);
            }
            if let Some(at) = ready.map_err(|error| Error::Source { index, error })? {
                wake = Some(wake.map_or(at, |old: u64| old.min(at)));
            }
        }
        Ok(wake)
    }
}
