#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Runs an Autobahn follower or a committee validator, according to configuration.
fn main() -> std::process::ExitCode {
    axion_follow::entrypoint()
}
