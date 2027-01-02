//! Isolated browser socket and its JSON protocol.

pub mod protocol;
mod server;

pub use server::{
    BrowserConnection, BrowserServeOptions, BrowserServerHandle, BrowserSource, serve_browser,
};

pub const BROWSER_MAX_FRAME: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_frames_are_capped_at_64_kib() {
        assert_eq!(BROWSER_MAX_FRAME, 65_536);
    }
}
