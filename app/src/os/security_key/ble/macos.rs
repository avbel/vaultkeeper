//! CoreBluetooth: a key that offers the FIDO service, already connected to the Mac or found
//! advertising, its GATT characteristics, writes with response and fidoStatus notifications.
//! CoreBluetooth calls the delegate on a queue of its own; the delegate turns each call into an
//! `Event` for the search thread, which owns every CoreBluetooth object and waits on the events.
//! macOS asks the user to pair the key the first time its encrypted characteristics are used.

use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{
        Mutex,
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    time::{Duration, Instant},
};

use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::{
    AllocAnyThread, DefinedClass, define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, NSObject, NSObjectProtocol, ProtocolObject},
};
use objc2_core_bluetooth::{
    CBCentralManager, CBCentralManagerDelegate, CBCharacteristic, CBCharacteristicWriteType,
    CBManagerState, CBPeripheral, CBPeripheralDelegate, CBService, CBUUID,
};
use objc2_foundation::{NSArray, NSData, NSDictionary, NSError, NSNumber, NSString, NSUUID};

use super::{
    CONTROL_POINT, CONTROL_POINT_LENGTH, FIDO_SERVICE, Gatt, MIN_WRITE, SERVICE_REVISION_BITFIELD,
    STATUS, choose_revision,
};

/// How long one GATT step (discovery, a read, a write) may take.
const STEP: Duration = Duration::from_secs(10);
const CONNECT: Duration = Duration::from_secs(15);
/// How often a wait looks at whether the request still wants a key.
const TICK: Duration = Duration::from_millis(250);

/// What the delegate saw, as plain values the search thread can take.
enum Event {
    State(CBManagerState),
    Discovered([u8; 16]),
    Connected,
    ConnectFailed(String),
    Disconnected,
    Services(Option<String>),
    Characteristics(Option<String>),
    Value {
        characteristic: String,
        value: Result<Vec<u8>, String>,
    },
    Written(Option<String>),
    Notifying(Option<String>),
}

struct DelegateIvars {
    events: Mutex<Sender<Event>>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements and `Delegate` does not implement Drop.
    #[unsafe(super = NSObject)]
    #[name = "VaultkeeperBluetoothKeyDelegate"]
    #[ivars = DelegateIvars]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl CBCentralManagerDelegate for Delegate {
        #[unsafe(method(centralManagerDidUpdateState:))]
        fn did_update_state(&self, central: &CBCentralManager) {
            // SAFETY: a property read on the manager that called the delegate.
            self.send(Event::State(unsafe { central.state() }));
        }

        #[unsafe(method(centralManager:didDiscoverPeripheral:advertisementData:RSSI:))]
        fn did_discover(
            &self,
            _central: &CBCentralManager,
            peripheral: &CBPeripheral,
            _advertisement: &NSDictionary<NSString, AnyObject>,
            _rssi: &NSNumber,
        ) {
            // SAFETY: a property read on the peripheral passed to the delegate.
            self.send(Event::Discovered(
                unsafe { peripheral.identifier() }.as_bytes(),
            ));
        }

        #[unsafe(method(centralManager:didConnectPeripheral:))]
        fn did_connect(&self, _central: &CBCentralManager, _peripheral: &CBPeripheral) {
            self.send(Event::Connected);
        }

        #[unsafe(method(centralManager:didFailToConnectPeripheral:error:))]
        fn did_fail_to_connect(
            &self,
            _central: &CBCentralManager,
            _peripheral: &CBPeripheral,
            error: Option<&NSError>,
        ) {
            let text = describe(error).unwrap_or_else(|| "no reason given".to_owned());
            self.send(Event::ConnectFailed(text));
        }

        #[unsafe(method(centralManager:didDisconnectPeripheral:error:))]
        fn did_disconnect(
            &self,
            _central: &CBCentralManager,
            _peripheral: &CBPeripheral,
            _error: Option<&NSError>,
        ) {
            self.send(Event::Disconnected);
        }
    }

    unsafe impl CBPeripheralDelegate for Delegate {
        #[unsafe(method(peripheral:didDiscoverServices:))]
        fn did_discover_services(&self, _peripheral: &CBPeripheral, error: Option<&NSError>) {
            self.send(Event::Services(describe(error)));
        }

        #[unsafe(method(peripheral:didDiscoverCharacteristicsForService:error:))]
        fn did_discover_characteristics(
            &self,
            _peripheral: &CBPeripheral,
            _service: &CBService,
            error: Option<&NSError>,
        ) {
            self.send(Event::Characteristics(describe(error)));
        }

        #[unsafe(method(peripheral:didUpdateValueForCharacteristic:error:))]
        fn did_update_value(
            &self,
            _peripheral: &CBPeripheral,
            characteristic: &CBCharacteristic,
            error: Option<&NSError>,
        ) {
            let value = match describe(error) {
                Some(text) => Err(text),
                // SAFETY: a property read on the characteristic passed to the delegate.
                None => Ok(unsafe { characteristic.value() }
                    .map(|data| data.to_vec())
                    .unwrap_or_default()),
            };
            self.send(Event::Value {
                characteristic: characteristic_uuid(characteristic),
                value,
            });
        }

        #[unsafe(method(peripheral:didWriteValueForCharacteristic:error:))]
        fn did_write_value(
            &self,
            _peripheral: &CBPeripheral,
            _characteristic: &CBCharacteristic,
            error: Option<&NSError>,
        ) {
            self.send(Event::Written(describe(error)));
        }

        #[unsafe(method(peripheral:didUpdateNotificationStateForCharacteristic:error:))]
        fn did_update_notification_state(
            &self,
            _peripheral: &CBPeripheral,
            _characteristic: &CBCharacteristic,
            error: Option<&NSError>,
        ) {
            self.send(Event::Notifying(describe(error)));
        }
    }
);

impl Delegate {
    fn new(events: Sender<Event>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(DelegateIvars {
            events: Mutex::new(events),
        });
        // SAFETY: plain `init` on a freshly allocated NSObject subclass.
        unsafe { msg_send![super(this), init] }
    }

    fn send(&self, event: Event) {
        if let Ok(events) = self.ivars().events.lock() {
            // The search may have ended; nothing waits for the event then.
            let _ = events.send(event);
        }
    }
}

fn describe(error: Option<&NSError>) -> Option<String> {
    error.map(|error| error.localizedDescription().to_string())
}

/// The UUID in the lowercase 128-bit form of the constants in `ble.rs`.
fn uuid_text(uuid: &CBUUID) -> String {
    // SAFETY: a property read on a CBUUID.
    let text = unsafe { uuid.UUIDString() }
        .to_string()
        .to_ascii_lowercase();
    if text.len() == 4 {
        format!("0000{text}-0000-1000-8000-00805f9b34fb")
    } else {
        text
    }
}

fn characteristic_uuid(characteristic: &CBCharacteristic) -> String {
    // SAFETY: a property read on a CBCharacteristic.
    uuid_text(&*unsafe { characteristic.UUID() })
}

pub(super) struct MacGatt {
    events: Receiver<Event>,
    manager: Retained<CBCentralManager>,
    peripheral: Option<Retained<CBPeripheral>>,
    characteristics: HashMap<String, Retained<CBCharacteristic>>,
    notifications: VecDeque<Vec<u8>>,
    max_write: usize,
    /// Called by CoreBluetooth while the manager lives, which holds it weakly.
    delegate: Retained<Delegate>,
    _queue: DispatchRetained<DispatchQueue>,
}

/// Why opening the key's service stopped short.
enum Stop {
    /// The request no longer wants a key.
    Ended,
    /// The text the login window shows.
    Failed(String),
}

impl From<String> for Stop {
    fn from(text: String) -> Self {
        Self::Failed(text)
    }
}

/// The key's FIDO service and the revision written to it; `Ok(None)` when the request ended
/// first; `Err` with the text the login window shows.
pub(super) fn open(wanted: &dyn Fn() -> bool) -> Result<Option<(MacGatt, Option<u8>)>, String> {
    let (sender, events) = mpsc::channel();
    let delegate = Delegate::new(sender);
    let queue = DispatchQueue::new("app.vaultkeeper.security-key.bluetooth", None);
    // SAFETY: the delegate implements CBCentralManagerDelegate and is called on `queue`, a
    // serial queue kept alive with the manager.
    let manager = unsafe {
        CBCentralManager::initWithDelegate_queue(
            CBCentralManager::alloc(),
            Some(ProtocolObject::from_ref(&*delegate)),
            Some(&queue),
        )
    };
    let mut gatt = MacGatt {
        events,
        manager,
        peripheral: None,
        characteristics: HashMap::new(),
        notifications: VecDeque::new(),
        max_write: MIN_WRITE,
        delegate,
        _queue: queue,
    };
    let opened = gatt
        .power_on(wanted)
        .and_then(|()| gatt.connect(wanted))
        .and_then(|peripheral| gatt.discover(wanted, &peripheral).map(|()| peripheral))
        .and_then(|peripheral| gatt.prepare(wanted, &peripheral));
    match opened {
        Ok(revision) => Ok(Some((gatt, revision))),
        Err(Stop::Ended) => Ok(None),
        Err(Stop::Failed(text)) => Err(text),
    }
}

impl MacGatt {
    fn power_on(&mut self, wanted: &dyn Fn() -> bool) -> Result<(), Stop> {
        let state = self.wait(wanted, Some(STEP), |event| match event {
            Event::State(state)
                if state != CBManagerState::Unknown && state != CBManagerState::Resetting =>
            {
                Some(Ok(state))
            }
            _ => None,
        })?;
        let text = match state {
            CBManagerState::PoweredOn => return Ok(()),
            CBManagerState::PoweredOff => "Bluetooth is off: turn it on to use a Bluetooth key",
            CBManagerState::Unauthorized => {
                "Allow Vaultkeeper to use Bluetooth in System Settings, Privacy & Security, \
                 Bluetooth"
            }
            _ => "Bluetooth cannot be used on this computer",
        };
        Err(Stop::Failed(text.to_owned()))
    }

    fn connect(&mut self, wanted: &dyn Fn() -> bool) -> Result<Retained<CBPeripheral>, Stop> {
        let peripheral = self.find_key(wanted)?;
        self.peripheral = Some(peripheral.clone());
        // SAFETY: the peripheral came from this manager.
        unsafe { self.manager.connectPeripheral_options(&peripheral, None) };
        self.wait(wanted, Some(CONNECT), |event| match event {
            Event::Connected => Some(Ok(())),
            Event::ConnectFailed(text) => Some(Err(text)),
            _ => None,
        })?;
        Ok(peripheral)
    }

    /// A key already connected to the Mac, or else the first one found advertising.
    fn find_key(&mut self, wanted: &dyn Fn() -> bool) -> Result<Retained<CBPeripheral>, Stop> {
        let services = NSArray::from_retained_slice(&[fido_service_uuid()]);
        // SAFETY: the manager is powered on.
        let connected = unsafe {
            self.manager
                .retrieveConnectedPeripheralsWithServices(&services)
        };
        if let Some(peripheral) = connected.firstObject() {
            return Ok(peripheral);
        }
        // SAFETY: the manager is powered on; the scan is stopped below on every path.
        unsafe {
            self.manager
                .scanForPeripheralsWithServices_options(Some(&services), None);
        };
        let found = self.wait(wanted, None, |event| match event {
            Event::Discovered(identifier) => Some(Ok(identifier)),
            _ => None,
        });
        // SAFETY: stops the scan started above.
        unsafe { self.manager.stopScan() };
        let identifiers = NSArray::from_retained_slice(&[NSUUID::from_bytes(found?)]);
        // SAFETY: the identifier was reported by this manager.
        let known = unsafe {
            self.manager
                .retrievePeripheralsWithIdentifiers(&identifiers)
        };
        known.firstObject().ok_or_else(|| Stop::Failed(lost()))
    }

    /// Finds the FIDO service's characteristics.
    fn discover(
        &mut self,
        wanted: &dyn Fn() -> bool,
        peripheral: &CBPeripheral,
    ) -> Result<(), Stop> {
        // SAFETY: the delegate implements CBPeripheralDelegate; CoreBluetooth holds it weakly
        // and `self` keeps it alive while the peripheral is in use.
        unsafe {
            peripheral.setDelegate(Some(ProtocolObject::from_ref(&*self.delegate)));
            peripheral
                .discoverServices(Some(&NSArray::from_retained_slice(&[fido_service_uuid()])));
        }
        self.wait(wanted, Some(STEP), |event| match event {
            Event::Services(error) => Some(error.map_or(Ok(()), Err)),
            _ => None,
        })?;
        // SAFETY: property reads on the connected peripheral and its services.
        let service = unsafe { peripheral.services() }
            .unwrap_or_else(NSArray::new)
            .iter()
            .find(|service| uuid_text(&*unsafe { service.UUID() }) == FIDO_SERVICE)
            .ok_or_else(|| Stop::Failed("The Bluetooth key offers no FIDO service".to_owned()))?;
        // SAFETY: the service belongs to the connected peripheral.
        unsafe { peripheral.discoverCharacteristics_forService(None, &service) };
        self.wait(wanted, Some(STEP), |event| match event {
            Event::Characteristics(error) => Some(error.map_or(Ok(()), Err)),
            _ => None,
        })?;
        // SAFETY: a property read on the discovered service.
        self.characteristics = unsafe { service.characteristics() }
            .unwrap_or_else(NSArray::new)
            .iter()
            .map(|characteristic| (characteristic_uuid(&characteristic), characteristic))
            .collect();
        Ok(())
    }

    /// Reads the fragment size, writes the revision and turns fidoStatus notifications on.
    fn prepare(
        &mut self,
        wanted: &dyn Fn() -> bool,
        peripheral: &CBPeripheral,
    ) -> Result<Option<u8>, Stop> {
        let status = self.characteristic(STATUS)?;
        let length = self.read(wanted, CONTROL_POINT_LENGTH)?;
        self.max_write = match length.as_slice() {
            [high, low] => usize::from(u16::from_be_bytes([*high, *low])).max(MIN_WRITE),
            _ => MIN_WRITE,
        };
        let revision = if self.characteristics.contains_key(SERVICE_REVISION_BITFIELD) {
            let revision = choose_revision(Some(&self.read(wanted, SERVICE_REVISION_BITFIELD)?));
            if let Some(revision) = revision {
                self.write_to(SERVICE_REVISION_BITFIELD, &[revision])?;
            }
            revision
        } else {
            None
        };
        // SAFETY: the characteristic belongs to the connected peripheral.
        unsafe { peripheral.setNotifyValue_forCharacteristic(true, &status) };
        self.wait(wanted, Some(STEP), |event| match event {
            Event::Notifying(error) => Some(error.map_or(Ok(()), Err)),
            _ => None,
        })?;
        Ok(revision)
    }

    fn characteristic(&self, uuid: &str) -> Result<Retained<CBCharacteristic>, String> {
        self.characteristics
            .get(uuid)
            .cloned()
            .ok_or_else(|| "The Bluetooth key offers no usable FIDO service".to_owned())
    }

    fn read(&mut self, wanted: &dyn Fn() -> bool, uuid: &str) -> Result<Vec<u8>, Stop> {
        let characteristic = self.characteristic(uuid)?;
        let peripheral = self.peripheral.clone().ok_or_else(lost)?;
        // SAFETY: the characteristic belongs to the connected peripheral.
        unsafe { peripheral.readValueForCharacteristic(&characteristic) };
        self.wait(wanted, Some(STEP), |event| match event {
            Event::Value {
                characteristic,
                value,
            } if characteristic == uuid => Some(value),
            _ => None,
        })
    }

    /// A write with response; fidoStatus notifications that come meanwhile are kept.
    fn write_to(&mut self, uuid: &str, value: &[u8]) -> Result<(), String> {
        let characteristic = self.characteristic(uuid)?;
        let peripheral = self.peripheral.clone().ok_or_else(lost)?;
        // SAFETY: the characteristic belongs to the connected peripheral.
        unsafe {
            peripheral.writeValue_forCharacteristic_type(
                &NSData::with_bytes(value),
                &characteristic,
                CBCharacteristicWriteType::WithResponse,
            );
        }
        let written = self.wait(&|| true, Some(STEP), |event| match event {
            Event::Written(error) => Some(error.map_or(Ok(()), Err)),
            _ => None,
        });
        match written {
            Ok(()) => Ok(()),
            Err(Stop::Ended) => Err(lost()),
            Err(Stop::Failed(text)) => Err(text),
        }
    }

    /// Waits for the event `pick` takes; `Stop::Ended` once the request no longer wants a key,
    /// `Stop::Failed` past `deadline`, on an error `pick` returns or when the key
    /// disconnects. fidoStatus values that come meanwhile are kept for `notification`.
    fn wait<T>(
        &mut self,
        wanted: &dyn Fn() -> bool,
        deadline: Option<Duration>,
        mut pick: impl FnMut(Event) -> Option<Result<T, String>>,
    ) -> Result<T, Stop> {
        let until = deadline.map(|deadline| Instant::now() + deadline);
        loop {
            if !wanted() {
                return Err(Stop::Ended);
            }
            if until.is_some_and(|until| Instant::now() >= until) {
                return Err(Stop::Failed("The Bluetooth key did not answer".to_owned()));
            }
            let event = match self.events.recv_timeout(TICK) {
                Ok(event) => event,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Err(Stop::Failed(lost())),
            };
            match event {
                Event::Disconnected => return Err(Stop::Failed(lost())),
                Event::Value {
                    characteristic,
                    value: Ok(value),
                } if characteristic == STATUS => self.notifications.push_back(value),
                other => {
                    if let Some(result) = pick(other) {
                        return result.map_err(|text| {
                            tracing::warn!(%text, "Bluetooth key step failed");
                            Stop::Failed(lost())
                        });
                    }
                }
            }
        }
    }
}

fn fido_service_uuid() -> Retained<CBUUID> {
    // SAFETY: a well-formed UUID string.
    unsafe { CBUUID::UUIDWithString(&NSString::from_str(FIDO_SERVICE)) }
}

fn lost() -> String {
    "The connection to the Bluetooth key was lost".to_owned()
}

impl Gatt for MacGatt {
    fn max_write(&self) -> usize {
        self.max_write
    }

    fn write(&mut self, fragment: &[u8]) -> io::Result<()> {
        self.write_to(CONTROL_POINT, fragment)
            .map_err(io::Error::other)
    }

    fn notification(&mut self, wait: Duration) -> io::Result<Option<Vec<u8>>> {
        if let Some(value) = self.notifications.pop_front() {
            return Ok(Some(value));
        }
        let until = Instant::now() + wait;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            match self.events.recv_timeout(left) {
                Ok(Event::Value {
                    characteristic,
                    value,
                }) if characteristic == STATUS => {
                    return value.map(Some).map_err(io::Error::other);
                }
                Ok(Event::Disconnected) | Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other(lost()));
                }
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => return Ok(None),
            }
        }
    }
}

impl Drop for MacGatt {
    fn drop(&mut self) {
        if let Some(peripheral) = &self.peripheral {
            // SAFETY: the peripheral came from this manager; cancelling an unconnected one is
            // allowed.
            unsafe { self.manager.cancelPeripheralConnection(peripheral) };
        }
    }
}
