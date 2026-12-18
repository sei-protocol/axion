//! Task exit tests check that a stopped task and a panicking task report
//! distinct outcomes.

use crate::startup::ended;

#[tokio::test]
async fn an_ended_task_says_why() {
    assert_eq!(ended("x", tokio::spawn(async {})).await, "x stopped");
    let panicked = tokio::spawn(async { panic!("p") });
    assert_eq!(ended("x", panicked).await, "x panicked");
}
