//! winwatch: diagnostic observations of windows shown on this desktop and console hosts discovered by polling,
//! with process and ancestry context that can help trace background work.

fn main() {
    std::process::exit(winwatch::cli::run_main());
}
