//! Platform-specific child process creation flags behind a target-neutral helper.

use std::process::Command;

/// Configure a child command so it starts without opening a console window on Windows.
pub(crate) fn apply_windowless(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(crate::process_starts::NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}
