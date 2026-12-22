//! AppKit glue for the UI process: the activation policy (a Dock icon only while the Manager is
//! open), bringing the app forward, and the Quick Panel's place on the cursor's screen.

#[cfg(target_os = "macos")]
use crate::hooks::{DockIcon, WindowPlacement};

/// The Quick Panel's top edge sits this far down the screen (ui-refinements.md).
const QUICK_PANEL_TOP: f32 = 0.22;

/// A screen rectangle in AppKit's global coordinates: points, origin at the bottom left of the
/// primary screen, y growing upwards.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScreenRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl ScreenRect {
    fn contains(&self, x: f64, y: f64) -> bool {
        x >= self.x && x < self.x + self.width && y >= self.y && y < self.y + self.height
    }
}

/// Top-left origin of a `width` × `height` panel centred on `screen`, its top at 22% of the
/// screen height, in the top-left-origin logical coordinates winit uses (flipped against the
/// primary screen's height).
#[must_use]
pub fn quick_panel_origin_in(
    screen: ScreenRect,
    primary_height: f64,
    width: f32,
    height: f32,
) -> slint::LogicalPosition {
    let screen_top = primary_height - (screen.y + screen.height);
    let x = screen.x + (screen.width - f64::from(width)) / 2.0;
    let mut top = screen_top + screen.height * f64::from(QUICK_PANEL_TOP);
    let bottom_limit = screen_top + screen.height - f64::from(height);
    if top > bottom_limit {
        top = bottom_limit.max(screen_top);
    }
    #[allow(clippy::cast_possible_truncation)]
    slint::LogicalPosition::new(x as f32, top as f32)
}

/// The screen under `(x, y)`, else the first one (the primary).
#[must_use]
pub fn screen_at(screens: &[ScreenRect], x: f64, y: f64) -> Option<ScreenRect> {
    screens
        .iter()
        .copied()
        .find(|screen| screen.contains(x, y))
        .or_else(|| screens.first().copied())
}

/// Whether the system appearance is dark; `None` off the main thread or when AppKit cannot tell.
#[must_use]
pub fn system_dark() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        macos::system_dark()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Whether the menu bar is drawn dark; `None` off the main thread or before the tray's status
/// item has a window.
#[must_use]
pub fn menu_bar_dark() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        macos::menu_bar_dark()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
pub use macos::{MenuBarWatch, ReopenWatch};
/// Stands in for the key-value observation handle, which only exists on macOS.
#[cfg(not(target_os = "macos"))]
pub struct MenuBarWatch;

/// Calls `on_change` on the main thread whenever the menu bar's appearance changes, until the
/// returned handle is dropped. `None` off the main thread or before the tray's status item has a
/// window; the caller retries.
#[must_use]
pub fn watch_menu_bar(on_change: impl Fn() + 'static) -> Option<MenuBarWatch> {
    #[cfg(target_os = "macos")]
    {
        macos::watch_menu_bar(on_change)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = on_change;
        None
    }
}

/// Calls `on_reopen` on the main thread when macOS asks the running app to reopen: Spotlight,
/// Launchpad, Finder or `open` on an app that is already running. Without a handler the request
/// is dropped, and the second launch never reaches the process that could show a window. Must
/// run after the event loop has started, since AppKit installs its own handler while finishing
/// the launch and would replace one registered earlier.
#[cfg(target_os = "macos")]
#[must_use]
pub fn watch_reopen(on_reopen: impl Fn() + 'static) -> Option<ReopenWatch> {
    macos::watch_reopen(on_reopen)
}

/// How often the Dock icon is matched to the system appearance while it is shown. Slint follows
/// the theme on its own, so nothing tells this code when it changes; one AppKit read per tick.
#[cfg(target_os = "macos")]
const ICON_THEME_POLL: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(target_os = "macos")]
pub(super) fn activate() {
    macos::activate();
}

#[cfg(target_os = "macos")]
pub struct AppKitDock;

#[cfg(target_os = "macos")]
impl DockIcon for AppKitDock {
    fn set_visible(&self, visible: bool) {
        macos::set_regular(visible);
        macos::follow_theme_in_dock(visible);
    }

    fn activate(&self) {
        macos::activate();
    }

    /// The order is put back once the activation lands, when the prompt takes the keyboard.
    fn activate_for_prompt(&self) {
        if !macos::is_active() {
            super::window_stack::hold();
        }
        macos::activate();
    }

    /// An inactive app's closing window hands nothing forward.
    fn hold_window_order(&self) {
        if macos::is_active() {
            super::window_stack::hold();
        }
    }

    fn restore_window_order(&self) {
        super::window_stack::restore();
    }

    fn forget_window_order(&self) {
        super::window_stack::forget();
    }

    fn hide(&self) {
        macos::hide();
    }
}

#[cfg(target_os = "macos")]
pub struct CursorScreen;

#[cfg(target_os = "macos")]
impl WindowPlacement for CursorScreen {
    fn quick_panel_origin(&self, width: f32, height: f32) -> Option<slint::LogicalPosition> {
        let (screens, (x, y)) = macos::screens_and_mouse()?;
        let primary_height = screens.first()?.height;
        let screen = screen_at(&screens, x, y)?;
        Some(quick_panel_origin_in(screen, primary_height, width, height))
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{
        cell::{Cell, RefCell},
        ffi::c_void,
    };

    use objc2::{
        AllocAnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
        rc::Retained, runtime::AnyObject, sel,
    };
    use objc2_app_kit::{
        NSAppearance, NSAppearanceCustomization, NSAppearanceNameAqua, NSAppearanceNameDarkAqua,
        NSApplication, NSApplicationActivationPolicy, NSEvent, NSImage, NSScreen, NSWindow,
    };
    use objc2_foundation::{
        NSAppleEventManager, NSArray, NSData, NSDictionary, NSKeyValueChangeKey,
        NSKeyValueObservingOptions, NSObject, NSObjectNSKeyValueObserverRegistration,
        NSObjectProtocol, NSString, ns_string,
    };

    use super::{ICON_THEME_POLL, ScreenRect};

    // Light: white background, dark: black (packaging/macos/icon*.svg rendered at 512 px). The
    // bundle's .icns stays light, so Finder shows that one; only the running app's Dock and
    // app-switcher icon follow the theme.
    const ICON_LIGHT: &[u8] = include_bytes!("../../resources/app-icon-light.png");
    const ICON_DARK: &[u8] = include_bytes!("../../resources/app-icon-dark.png");

    thread_local! {
        static ICON_TIMER: RefCell<Option<slint::Timer>> = const { RefCell::new(None) };
        static ICON_DARK_SHOWN: Cell<Option<bool>> = const { Cell::new(None) };
    }

    pub(super) fn follow_theme_in_dock(visible: bool) {
        if !visible {
            ICON_TIMER.with_borrow_mut(|timer| *timer = None);
            return;
        }
        match_icon_to_theme();
        ICON_TIMER.with_borrow_mut(|timer| {
            let poll = timer.get_or_insert_with(slint::Timer::default);
            if !poll.running() {
                poll.start(
                    slint::TimerMode::Repeated,
                    ICON_THEME_POLL,
                    match_icon_to_theme,
                );
            }
        });
    }

    fn match_icon_to_theme() {
        let Some(dark) = system_dark() else {
            return;
        };
        if ICON_DARK_SHOWN.get() == Some(dark) {
            return;
        }
        let Some(mtm) = main_thread() else {
            return;
        };
        let data = NSData::with_bytes(if dark { ICON_DARK } else { ICON_LIGHT });
        let Some(image) = NSImage::initWithData(NSImage::alloc(), &data) else {
            tracing::warn!("embedded app icon did not decode");
            return;
        };
        // SAFETY: called on the main thread (checked above) with a valid image.
        unsafe { NSApplication::sharedApplication(mtm).setApplicationIconImage(Some(&image)) };
        ICON_DARK_SHOWN.set(Some(dark));
    }

    /// Every caller is a Slint callback, which runs on the main thread; elsewhere this is a no-op.
    fn main_thread() -> Option<MainThreadMarker> {
        let marker = MainThreadMarker::new();
        if marker.is_none() {
            tracing::warn!("AppKit call off the main thread ignored");
        }
        marker
    }

    pub(super) fn set_regular(regular: bool) {
        let Some(mtm) = main_thread() else {
            return;
        };
        let app = NSApplication::sharedApplication(mtm);
        let policy = if regular {
            NSApplicationActivationPolicy::Regular
        } else {
            NSApplicationActivationPolicy::Accessory
        };
        if !app.setActivationPolicy(policy) {
            tracing::debug!(regular, "activation policy unchanged");
        }
        if regular {
            activate_app(&app);
        }
    }

    pub(super) fn is_active() -> bool {
        MainThreadMarker::new().is_some_and(|mtm| NSApplication::sharedApplication(mtm).isActive())
    }

    pub(super) fn activate() {
        if let Some(mtm) = main_thread() {
            activate_app(&NSApplication::sharedApplication(mtm));
        }
    }

    /// Only while active: hiding an app in the background would do nothing useful, and macOS
    /// activates the app that was in front before vaultkeeper.
    pub(super) fn hide() {
        let Some(mtm) = main_thread() else {
            return;
        };
        let app = NSApplication::sharedApplication(mtm);
        if app.isActive() {
            app.hide(None);
        }
    }

    // Cooperative `activate()` (macOS 14+) is ignored when another app is frontmost, which is
    // always the case when the daemon's hotkey or tray asks this process for a window.
    #[allow(deprecated)]
    fn activate_app(app: &NSApplication) {
        // `hide` on the last window close; a hidden app's new windows would stay hidden.
        if app.isHidden() {
            app.unhideWithoutActivation();
        }
        app.activateIgnoringOtherApps(true);
    }

    pub(super) fn system_dark() -> Option<bool> {
        let mtm = MainThreadMarker::new()?;
        is_dark(&NSApplication::sharedApplication(mtm).effectiveAppearance())
    }

    fn is_dark(appearance: &NSAppearance) -> Option<bool> {
        // SAFETY: the appearance names are immutable framework constants.
        let (aqua, dark) = unsafe { (NSAppearanceNameAqua, NSAppearanceNameDarkAqua) };
        let best =
            appearance.bestMatchFromAppearancesWithNames(&NSArray::from_slice(&[aqua, dark]))?;
        Some(&*best == dark)
    }

    /// The appearance the menu bar is drawn in, which follows the wallpaper behind it (a bright
    /// wallpaper gives a light bar even in a dark system) and so differs from `system_dark`. Read
    /// from the status item's own window; `None` until that window exists.
    pub(super) fn menu_bar_dark() -> Option<bool> {
        let window = status_bar_window(MainThreadMarker::new()?)?;
        is_dark(&window.effectiveAppearance())
    }

    fn status_bar_window(mtm: MainThreadMarker) -> Option<Retained<NSWindow>> {
        NSApplication::sharedApplication(mtm)
            .windows()
            .iter()
            .find(|window| {
                AnyObject::class(window.as_ref())
                    .name()
                    .to_string_lossy()
                    .contains("StatusBar")
            })
    }

    struct ObserverIvars {
        on_change: Box<dyn Fn()>,
    }

    define_class!(
        #[unsafe(super = NSObject)]
        #[thread_kind = MainThreadOnly]
        #[ivars = ObserverIvars]
        struct AppearanceObserver;

        unsafe impl NSObjectProtocol for AppearanceObserver {}

        impl AppearanceObserver {
            #[unsafe(method(observeValueForKeyPath:ofObject:change:context:))]
            fn observe(
                &self,
                _key_path: Option<&NSString>,
                _object: Option<&AnyObject>,
                _change: Option<&NSDictionary<NSKeyValueChangeKey, AnyObject>>,
                _context: *mut c_void,
            ) {
                (self.ivars().on_change)();
            }
        }
    );

    /// Keeps the key-value observation alive; dropping it unregisters the observer.
    pub struct MenuBarWatch {
        window: Retained<NSWindow>,
        observer: Retained<AppearanceObserver>,
    }

    impl Drop for MenuBarWatch {
        fn drop(&mut self) {
            // SAFETY: registered for this key path in `watch_menu_bar` and not removed since.
            unsafe {
                self.window
                    .removeObserver_forKeyPath(&self.observer, ns_string!("effectiveAppearance"));
            }
        }
    }

    pub(super) fn watch_menu_bar(on_change: impl Fn() + 'static) -> Option<MenuBarWatch> {
        let mtm = MainThreadMarker::new()?;
        let window = status_bar_window(mtm)?;
        let this = AppearanceObserver::alloc(mtm).set_ivars(ObserverIvars {
            on_change: Box::new(on_change),
        });
        // SAFETY: plain `init` on a freshly allocated NSObject subclass.
        let observer: Retained<AppearanceObserver> = unsafe { msg_send![super(this), init] };
        // SAFETY: the observer outlives the registration (`MenuBarWatch` removes it on drop) and
        // implements `observeValueForKeyPath:ofObject:change:context:`.
        unsafe {
            window.addObserver_forKeyPath_options_context(
                &observer,
                ns_string!("effectiveAppearance"),
                NSKeyValueObservingOptions::New,
                std::ptr::null_mut(),
            );
        }
        Some(MenuBarWatch { window, observer })
    }

    /// 'aevt' / 'rapp': kCoreEventClass / kAEReopenApplication.
    const CORE_EVENT_CLASS: u32 = u32::from_be_bytes(*b"aevt");
    const REOPEN_APPLICATION: u32 = u32::from_be_bytes(*b"rapp");

    struct ReopenIvars {
        on_reopen: Box<dyn Fn()>,
    }

    define_class!(
        #[unsafe(super = NSObject)]
        #[thread_kind = MainThreadOnly]
        #[ivars = ReopenIvars]
        struct ReopenHandler;

        unsafe impl NSObjectProtocol for ReopenHandler {}

        impl ReopenHandler {
            #[unsafe(method(handleReopen:withReplyEvent:))]
            fn handle_reopen(&self, _event: &AnyObject, _reply: &AnyObject) {
                (self.ivars().on_reopen)();
            }
        }
    );

    /// Keeps the Apple event handler registered; dropping it unregisters it.
    pub struct ReopenWatch {
        manager: Retained<NSAppleEventManager>,
        // The manager does not retain its handler.
        _handler: Retained<ReopenHandler>,
    }

    impl Drop for ReopenWatch {
        fn drop(&mut self) {
            // SAFETY: registered for this class and id in `watch_reopen` and not removed since.
            unsafe {
                let _: () = msg_send![
                    &*self.manager,
                    removeEventHandlerForEventClass: CORE_EVENT_CLASS,
                    andEventID: REOPEN_APPLICATION
                ];
            }
        }
    }

    pub(super) fn watch_reopen(on_reopen: impl Fn() + 'static) -> Option<ReopenWatch> {
        let mtm = MainThreadMarker::new()?;
        let this = ReopenHandler::alloc(mtm).set_ivars(ReopenIvars {
            on_reopen: Box::new(on_reopen),
        });
        // SAFETY: plain `init` on a freshly allocated NSObject subclass.
        let handler: Retained<ReopenHandler> = unsafe { msg_send![super(this), init] };
        let manager = NSAppleEventManager::sharedAppleEventManager();
        // SAFETY: `handler` implements `handleReopen:withReplyEvent:` with the two event
        // descriptors AppKit passes, and `ReopenWatch` keeps it alive until it unregisters.
        unsafe {
            let _: () = msg_send![
                &*manager,
                setEventHandler: &*handler,
                andSelector: sel!(handleReopen:withReplyEvent:),
                forEventClass: CORE_EVENT_CLASS,
                andEventID: REOPEN_APPLICATION
            ];
        }
        Some(ReopenWatch {
            manager,
            _handler: handler,
        })
    }

    pub(super) fn screens_and_mouse() -> Option<(Vec<ScreenRect>, (f64, f64))> {
        let mtm = main_thread()?;
        let screens: Vec<ScreenRect> = NSScreen::screens(mtm)
            .iter()
            .map(|screen| {
                let frame = screen.frame();
                ScreenRect {
                    x: frame.origin.x,
                    y: frame.origin.y,
                    width: frame.size.width,
                    height: frame.size.height,
                }
            })
            .collect();
        let mouse = NSEvent::mouseLocation();
        Some((screens, (mouse.x, mouse.y)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMARY: ScreenRect = ScreenRect {
        x: 0.0,
        y: 0.0,
        width: 1512.0,
        height: 982.0,
    };
    /// A 1920×1080 display placed to the right of the primary, bottoms aligned.
    const RIGHT: ScreenRect = ScreenRect {
        x: 1512.0,
        y: 0.0,
        width: 1920.0,
        height: 1080.0,
    };

    #[test]
    fn panel_is_centred_with_its_top_at_22_percent_of_the_primary() {
        let origin = quick_panel_origin_in(PRIMARY, 982.0, 560.0, 340.0);
        assert!((origin.x - 476.0).abs() < 0.01, "{origin:?}");
        assert!((origin.y - 216.04).abs() < 0.01, "{origin:?}");
    }

    #[test]
    fn a_taller_secondary_screen_is_flipped_against_the_primary_height() {
        // Its top is 98 pt above the primary's top, i.e. y = -98 in top-left coordinates.
        let origin = quick_panel_origin_in(RIGHT, 982.0, 560.0, 340.0);
        assert!((origin.x - 2192.0).abs() < 0.01, "{origin:?}");
        assert!((origin.y - (-98.0 + 237.6)).abs() < 0.01, "{origin:?}");
    }

    #[test]
    fn a_short_screen_keeps_the_panel_on_it() {
        let short = ScreenRect {
            height: 400.0,
            ..PRIMARY
        };
        let origin = quick_panel_origin_in(short, 400.0, 560.0, 340.0);
        assert!((origin.y - 60.0).abs() < 0.01, "bottom-aligned: {origin:?}");
    }

    #[test]
    fn the_cursor_picks_its_screen_and_falls_back_to_the_primary() {
        let screens = [PRIMARY, RIGHT];
        assert_eq!(screen_at(&screens, 2000.0, 500.0), Some(RIGHT));
        assert_eq!(screen_at(&screens, 10.0, 10.0), Some(PRIMARY));
        assert_eq!(screen_at(&screens, -50.0, 10.0), Some(PRIMARY));
        assert_eq!(screen_at(&[], 0.0, 0.0), None);
    }
}
