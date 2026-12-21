//! Graphical user session metadata (Wayland/X11 detection).
#[derive(Debug, Clone, Default)]
pub struct SessionContext {
    pub display_server: String,
}
