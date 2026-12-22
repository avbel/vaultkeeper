//! Activating Vaultkeeper for a prompt (the autofill picker, the SSH approval, the Quick Panel)
//! makes AppKit raise the window that last had the keyboard, Settings say, on whichever display it
//! is on; closing the prompt raises it again. Each of Vaultkeeper's windows is put back right under
//! the other app's window that was above it before.

use std::{
    cell::RefCell,
    time::{Duration, Instant},
};

use objc2::{MainThreadMarker, msg_send, rc::Retained, runtime::AnyObject};
use objc2_app_kit::{NSApplication, NSView, NSWindow};
use objc2_core_foundation::{CFArray, CFString};
use objc2_core_graphics::{
    CGWindowListCopyWindowInfo, CGWindowListOption, kCGNullWindowID, kCGWindowLayer,
    kCGWindowNumber, kCGWindowOwnerPID,
};
use objc2_foundation::{NSArray, NSDictionary, NSNumber, NSString};
use slint::winit_030::{
    WinitWindowAccessor,
    winit::raw_window_handle::{HasWindowHandle, RawWindowHandle},
};

/// How long a prompt waits for the activation before it gives up on the keyboard. A UI process
/// the daemon has just started was still inactive 380 ms after entering its event loop (a running
/// one is active by the first retry), and a prompt that gave up stayed without the keys.
pub const ACTIVATION_WAIT: Duration = Duration::from_millis(1500);
/// An order no activation picked up by then belongs to an earlier request. Longer than
/// [`ACTIVATION_WAIT`], so a prompt that gets the keys late still puts the windows back.
const HELD_FOR: Duration = Duration::from_secs(2);
/// `NSWindowBelow`.
const BELOW: isize = -1;
/// `kCGNormalWindowLevel`: the Manager and Settings; the prompts float above it.
const NORMAL_LEVEL: isize = 0;

thread_local! {
    static HELD: RefCell<Option<(Vec<Place>, Instant)>> = const { RefCell::new(None) };
}

/// One of Vaultkeeper's windows and the other app's window right above it.
#[derive(Debug, PartialEq, Eq)]
struct Place {
    own: isize,
    under: isize,
}

/// Remembers where Vaultkeeper's windows are until [`restore`].
pub fn hold() {
    HELD.set(Some((places(), Instant::now())));
}

pub fn forget() {
    HELD.set(None);
}

pub fn restore() {
    let Some((places, held_at)) = HELD.take() else {
        return;
    };
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    if held_at.elapsed() > HELD_FOR {
        return;
    }
    let app = NSApplication::sharedApplication(mtm);
    // Back to front: each goes right under its neighbour, so a window that was in front of another
    // under the same neighbour is placed last and ends up above it again.
    for place in places.iter().rev() {
        let Some(window) = app.windowWithWindowNumber(place.own) else {
            continue;
        };
        if window.isVisible() {
            // SAFETY: `orderWindow:relativeTo:` takes an NSWindowOrderingMode and a window number.
            let _: () = unsafe { msg_send![&window, orderWindow: BELOW, relativeTo: place.under] };
        }
    }
}

/// Gives a prompt the keyboard once the activation it asked for has landed, after putting the
/// other windows back. `false` until then, so the caller retries.
pub fn take_keyboard(window: &slint::Window) -> bool {
    let Some(mtm) = MainThreadMarker::new() else {
        tracing::warn!("prompt shown off the main thread");
        return true;
    };
    if !NSApplication::sharedApplication(mtm).isActive() {
        // A process still finishing its launch can drop the request it was started with.
        super::appkit::activate();
        return false;
    }
    restore();
    window
        .with_winit_window(|native| {
            let Some(ns_window) = ns_window(native) else {
                return false;
            };
            if !ns_window.isKeyWindow() {
                ns_window.makeKeyAndOrderFront(None);
            }
            ns_window.isKeyWindow()
        })
        .unwrap_or(false)
}

fn ns_window(native: &slint::winit_030::winit::window::Window) -> Option<Retained<NSWindow>> {
    let handle = native.window_handle().ok()?;
    let RawWindowHandle::AppKit(handle) = handle.as_raw() else {
        return None;
    };
    // SAFETY: the handle refers to the live NSView owned by this winit window, and this runs on
    // the UI thread that owns it.
    let view = unsafe { &*handle.ns_view.as_ptr().cast::<NSView>() };
    view.window()
}

/// Front to back, the window server's list of the windows on screen.
fn places() -> Vec<Place> {
    let Some(list) = CGWindowListCopyWindowInfo(
        CGWindowListOption::OptionOnScreenOnly | CGWindowListOption::ExcludeDesktopElements,
        kCGNullWindowID,
    ) else {
        return Vec::new();
    };
    // SAFETY: a CFArray of CFDictionary is toll-free bridged to an NSArray of NSDictionary.
    let list: &NSArray<NSDictionary<NSString, AnyObject>> =
        unsafe { &*std::ptr::from_ref::<CFArray>(&list).cast() };
    let own_pid = isize::try_from(std::process::id()).unwrap_or(-1);
    let windows = list.iter().filter_map(|info| {
        // SAFETY: the keys are the window server's constants.
        let (number, level, pid) = unsafe {
            (
                number(&info, kCGWindowNumber)?,
                number(&info, kCGWindowLayer)?,
                number(&info, kCGWindowOwnerPID)?,
            )
        };
        Some(Window { number, level, pid })
    });
    places_among(windows, own_pid)
}

struct Window {
    number: isize,
    level: isize,
    pid: isize,
}

/// `windows` front to back. Only the normal level counts: the prompts and the menu bar sit above
/// it, and a window is only ordered among windows of its own level.
fn places_among(windows: impl Iterator<Item = Window>, own_pid: isize) -> Vec<Place> {
    let mut above = None;
    let mut places = Vec::new();
    for window in windows.filter(|window| window.level == NORMAL_LEVEL) {
        if window.pid != own_pid {
            above = Some(window.number);
        } else if let Some(under) = above {
            places.push(Place {
                own: window.number,
                under,
            });
        }
    }
    places
}

fn number(info: &NSDictionary<NSString, AnyObject>, key: &CFString) -> Option<isize> {
    // SAFETY: a CFString is toll-free bridged to an NSString.
    let key: &NSString = unsafe { &*std::ptr::from_ref(key).cast() };
    let value = info.objectForKey(key)?;
    Some(value.downcast::<NSNumber>().ok()?.integerValue())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: isize = 7;

    fn window(number: isize, level: isize, pid: isize) -> Window {
        Window { number, level, pid }
    }

    #[test]
    fn each_window_is_placed_under_the_nearest_other_app_window_above_it() {
        // The two-display report: Firefox, then the terminal, with Settings and the Manager
        // behind it; the picker floats above everything.
        let windows = [
            window(30, 3, OWN),
            window(10, 0, 100),
            window(20, 0, 200),
            window(40, 0, OWN),
            window(50, 0, OWN),
            window(60, 25, 300),
        ];
        assert_eq!(
            places_among(windows.into_iter(), OWN),
            [Place { own: 40, under: 20 }, Place { own: 50, under: 20 }]
        );
    }

    #[test]
    fn a_window_in_front_of_every_other_app_keeps_no_place() {
        let windows = [window(40, 0, OWN), window(10, 0, 100), window(50, 0, OWN)];
        assert_eq!(
            places_among(windows.into_iter(), OWN),
            [Place { own: 50, under: 10 }]
        );
    }
}
