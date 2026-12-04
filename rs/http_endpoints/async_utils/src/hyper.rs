use std::future::Future;

/// An implementation of hyper Executor that spawns futures on a tokio runtime
/// handle.
#[derive(Clone, Debug)]
pub struct ExecuteOnTokioRuntime(pub tokio::runtime::Handle);

impl<F> hyper::rt::Executor<F> for ExecuteOnTokioRuntime
where
    F: Future + 'static + Send,
    <F as Future>::Output: Send,
{
    fn execute(&self, fut: F) {
        self.0.spawn(fut);
    }
}

/// An implementation of hyper Executor that spawns futures on a tokio runtime
/// handle and can abort all of them together, e.g. the tasks of a connection
/// that must not outlive its user. A connection whose peer stops reading a
/// request body stays open as long as its tasks run, even once all handles to
/// it are dropped.
#[derive(Clone, Debug)]
pub struct TaskGroup {
    rt: tokio::runtime::Handle,
    tasks: std::sync::Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl TaskGroup {
    pub fn new(rt: tokio::runtime::Handle) -> Self {
        Self {
            rt,
            tasks: Default::default(),
        }
    }

    /// Aborts every task spawned so far.
    pub fn abort(&self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

impl<F> hyper::rt::Executor<F> for TaskGroup
where
    F: Future + 'static + Send,
    <F as Future>::Output: Send,
{
    fn execute(&self, fut: F) {
        let task = self.rt.spawn(fut);
        let mut tasks = self.tasks.lock().unwrap();
        tasks.retain(|task| !task.is_finished());
        tasks.push(task.abort_handle());
    }
}

/// Aborts the tasks of a [`TaskGroup`] when dropped.
#[derive(Debug)]
pub struct AbortTasksOnDrop(pub TaskGroup);

impl Drop for AbortTasksOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::rt::Executor;

    #[tokio::test]
    async fn task_group_aborts_its_tasks() {
        let tasks = TaskGroup::new(tokio::runtime::Handle::current());
        let (sender, receiver) = tokio::sync::oneshot::channel::<()>();
        tasks.execute(async move {
            let _sender = sender;
            std::future::pending::<()>().await
        });
        drop(AbortTasksOnDrop(tasks.clone()));
        // The aborted task dropped its future, and with it the sender.
        assert!(receiver.await.is_err());
    }
}
