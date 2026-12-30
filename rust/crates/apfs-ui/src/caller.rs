//! Who asked for what is being done now. Work for a command answers the command and leaves the
//! window as it is; work for the person at the PC shows what it has to say.

use std::cell::RefCell;
use std::sync::mpsc::{channel, Sender};

use apfs_ipc::app::AppAnswer;

#[derive(Clone, Default)]
pub enum Caller {
    #[default]
    Window,
    Tray,
    /// The command line. With `force` it goes on although files are open.
    Command { answers: Sender<AppAnswer>, force: bool },
}

thread_local! {
    static CALLER: RefCell<Caller> = RefCell::default();
}

pub fn current() -> Caller {
    CALLER.with_borrow(Clone::clone)
}

/// Gives the answer to the command that asked; false when it was a person.
pub fn answer(answer: impl FnOnce() -> AppAnswer) -> bool {
    let Caller::Command { answers, .. } = current() else { return false };
    let _ = answers.send(answer());
    true
}

pub fn is_command() -> bool {
    matches!(current(), Caller::Command { .. })
}

pub fn on_behalf(caller: Caller, work: impl FnOnce()) {
    let before = CALLER.replace(caller);
    work();
    CALLER.set(before);
}

/// A thread that goes on with work for the same one.
pub fn spawn(work: impl FnOnce() + Send + 'static) {
    let caller = current();
    std::thread::spawn(move || on_behalf(caller, work));
}

/// Does `work` for a command and waits until all of it has ended, also in other threads. The first
/// problem counts, otherwise what was said last. `is_last` ends the waiting early.
pub fn hear(force: bool, is_last: bool, work: impl FnOnce()) -> AppAnswer {
    let (answers, heard) = channel();
    on_behalf(Caller::Command { answers, force }, work);
    let mut said = AppAnswer::of(Ok(String::new()));
    for answer in heard {
        if said.success {
            said = answer;
        }
        if is_last {
            break;
        }
    }
    said
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_hears_of_everything_done_for_it() {
        let say = |text: &'static str| move || AppAnswer::of(Ok(text.into()));
        let said = hear(false, false, || {
            answer(say("first"));
            spawn(move || spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                assert!(is_command() && answer(say("last")));
            }));
        });
        assert_eq!(said.message, "last");
        assert!(!is_command() && !answer(say("nobody")));
        let failed = hear(false, false, || {
            answer(|| AppAnswer::of(Err("no".into())));
            answer(say("done"));
        });
        assert_eq!((failed.success, failed.message.as_str()), (false, "no"));
    }
}
