//! The parts of the launcher `APFS Access.exe`, and the update that replaces it.
//!
//! The launcher contains the whole program. It unpacks it below Program Files, where only
//! administrators can write, so that nothing can change the files between the check and the start
//! with administrator rights. What the program writes stays beside the launcher.

pub mod install;
pub mod package;
pub mod takeover;
pub mod update;
pub mod winfsp;
