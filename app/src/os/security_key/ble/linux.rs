//! BlueZ over the system bus: a paired device that offers the FIDO service, its GATT
//! characteristics, writes through `WriteValue` and notifications through `AcquireNotify`'s
//! socket. The D-Bus calls run on a small runtime of this search's own thread.

use std::{
    collections::HashMap,
    io,
    os::unix::net::UnixDatagram,
    time::{Duration, Instant},
};

use zbus::{Connection, OwnedFd, OwnedObjectPath, OwnedVariant, Variant};

use super::{
    CONTROL_POINT, CONTROL_POINT_LENGTH, FIDO_SERVICE, Gatt, MIN_WRITE, SERVICE_REVISION_BITFIELD,
    STATUS, choose_revision,
};

const BLUEZ: &str = "org.bluez";
const DEVICE: &str = "org.bluez.Device1";
const ADAPTER: &str = "org.bluez.Adapter1";
const GATT_SERVICE: &str = "org.bluez.GattService1";
const CHARACTERISTIC: &str = "org.bluez.GattCharacteristic1";
/// One connection attempt; a key that is asleep is tried again until the request times out.
const CONNECT_ATTEMPT: Duration = Duration::from_secs(8);
const RETRY_PAUSE: Duration = Duration::from_millis(500);
const SERVICES_RESOLVED_WAIT: Duration = Duration::from_secs(10);

type Properties = HashMap<String, OwnedVariant>;
type Objects = HashMap<OwnedObjectPath, HashMap<String, Properties>>;

pub(super) struct BluezGatt {
    runtime: tokio::runtime::Runtime,
    connection: Connection,
    /// Disconnected on drop: the key was not connected before this search.
    connected_by_us: Option<OwnedObjectPath>,
    control_point: OwnedObjectPath,
    notifications: UnixDatagram,
    mtu: usize,
    max_write: usize,
}

/// The paired key's FIDO service and the revision written to it; `Ok(None)` when the request
/// ended first; `Err` with the text the login window shows.
pub(super) fn open(wanted: &dyn Fn() -> bool) -> Result<Option<(BluezGatt, Option<u8>)>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| unavailable(&error))?;
    let opened = runtime.block_on(open_service(wanted));
    let Some(service) = opened? else {
        return Ok(None);
    };
    Ok(Some((
        BluezGatt {
            runtime,
            connection: service.connection,
            connected_by_us: service.connected_by_us,
            control_point: service.control_point,
            notifications: service.notifications,
            mtu: service.mtu,
            max_write: service.max_write,
        },
        service.revision,
    )))
}

struct OpenService {
    connection: Connection,
    connected_by_us: Option<OwnedObjectPath>,
    control_point: OwnedObjectPath,
    notifications: UnixDatagram,
    mtu: usize,
    max_write: usize,
    revision: Option<u8>,
}

async fn open_service(wanted: &dyn Fn() -> bool) -> Result<Option<OpenService>, String> {
    let connection = Connection::system()
        .await
        .map_err(|error| unavailable(&error))?;
    let objects = managed_objects(&connection).await?;
    if !objects
        .values()
        .filter_map(|interfaces| interfaces.get(ADAPTER))
        .any(|adapter| flag(adapter, "Powered"))
    {
        return Err("Bluetooth is off: turn it on to use a Bluetooth key".to_owned());
    }
    let keys: Vec<OwnedObjectPath> = objects
        .iter()
        .filter(|(_, interfaces)| {
            interfaces.get(DEVICE).is_some_and(|device| {
                flag(device, "Paired")
                    && strings(device, "UUIDs")
                        .iter()
                        .any(|uuid| uuid == FIDO_SERVICE)
            })
        })
        .map(|(path, _)| path.clone())
        .collect();
    if keys.is_empty() {
        return Err(
            "No paired Bluetooth security key: pair it in the system's Bluetooth settings first"
                .to_owned(),
        );
    }
    let Some((device, ours)) = connect_any(&connection, &keys, wanted).await else {
        return Ok(None);
    };
    let opened = open_fido(&connection, &device, wanted).await;
    if ours && !matches!(opened, Ok(Some(_))) {
        disconnect(&connection, &device).await;
    }
    Ok(opened?.map(|service| OpenService {
        connection,
        connected_by_us: ours.then_some(device),
        ..service
    }))
}

/// The FIDO service of the connected `device`, ready for requests.
async fn open_fido(
    connection: &Connection,
    device: &OwnedObjectPath,
    wanted: &dyn Fn() -> bool,
) -> Result<Option<OpenService>, String> {
    if !services_resolved(connection, device, wanted).await {
        return Ok(None);
    }
    let objects = managed_objects(connection).await?;
    let characteristics = fido_characteristics(&objects, device);
    let (Some(control_point), Some(status), Some(length)) = (
        characteristics.get(CONTROL_POINT),
        characteristics.get(STATUS),
        characteristics.get(CONTROL_POINT_LENGTH),
    ) else {
        return Err("The Bluetooth key offers no usable FIDO service".to_owned());
    };
    let length = read_value(connection, length).await?;
    let max_write = match length.as_slice() {
        [high, low] => usize::from(u16::from_be_bytes([*high, *low])).max(MIN_WRITE),
        _ => MIN_WRITE,
    };
    let revision = match characteristics.get(SERVICE_REVISION_BITFIELD) {
        Some(bitfield) => {
            let revision = choose_revision(Some(&read_value(connection, bitfield).await?));
            if let Some(revision) = revision {
                write_value(connection, bitfield, &[revision])
                    .await
                    .map_err(|error| lost(&error))?;
            }
            revision
        }
        None => None,
    };
    let (fd, mtu) = connection
        .call_method(
            Some(BLUEZ),
            status,
            Some(CHARACTERISTIC),
            "AcquireNotify",
            &HashMap::<&str, Variant<'_>>::new(),
        )
        .await
        .and_then(|reply| reply.body().deserialize::<(OwnedFd, u16)>())
        .map_err(|error| lost(&error))?;
    Ok(Some(OpenService {
        connection: connection.clone(),
        connected_by_us: None,
        control_point: control_point.clone(),
        notifications: UnixDatagram::from(std::os::fd::OwnedFd::from(fd)),
        mtu: usize::from(mtu),
        max_write,
        revision,
    }))
}

/// The first key that connects, trying each in turn until the request ends, and whether this
/// search connected it (rather than finding it connected already).
async fn connect_any(
    connection: &Connection,
    keys: &[OwnedObjectPath],
    wanted: &dyn Fn() -> bool,
) -> Option<(OwnedObjectPath, bool)> {
    while wanted() {
        for key in keys {
            if device_flag(connection, key, "Connected").await {
                return Some((key.clone(), false));
            }
            let attempt = tokio::time::timeout(
                CONNECT_ATTEMPT,
                connection.call_method(Some(BLUEZ), key, Some(DEVICE), "Connect", &()),
            )
            .await;
            match attempt {
                Ok(Ok(_)) => return Some((key.clone(), true)),
                Ok(Err(error)) => {
                    tracing::debug!(%error, path = %key, "Bluetooth key did not connect");
                }
                Err(_) => {
                    tracing::debug!(path = %key, "Bluetooth key connection timed out");
                    // Abandons the pending connection, which BlueZ would otherwise complete.
                    disconnect(connection, key).await;
                }
            }
            if !wanted() {
                return None;
            }
        }
        tokio::time::sleep(RETRY_PAUSE).await;
    }
    None
}

async fn disconnect(connection: &Connection, device: &OwnedObjectPath) {
    let reply = connection
        .call_method(Some(BLUEZ), device, Some(DEVICE), "Disconnect", &())
        .await;
    if let Err(error) = reply {
        tracing::debug!(%error, path = %device, "Bluetooth key disconnect");
    }
}

async fn services_resolved(
    connection: &Connection,
    device: &OwnedObjectPath,
    wanted: &dyn Fn() -> bool,
) -> bool {
    let until = Instant::now() + SERVICES_RESOLVED_WAIT;
    while wanted() && Instant::now() < until {
        if device_flag(connection, device, "ServicesResolved").await {
            return true;
        }
        tokio::time::sleep(RETRY_PAUSE).await;
    }
    false
}

/// The FIDO service's characteristics on `device`, by UUID.
fn fido_characteristics(
    objects: &Objects,
    device: &OwnedObjectPath,
) -> HashMap<String, OwnedObjectPath> {
    let services: Vec<&OwnedObjectPath> = objects
        .iter()
        .filter(|(_, interfaces)| {
            interfaces.get(GATT_SERVICE).is_some_and(|service| {
                text(service, "UUID").as_deref() == Some(FIDO_SERVICE)
                    && path(service, "Device").as_ref() == Some(device)
            })
        })
        .map(|(path, _)| path)
        .collect();
    objects
        .iter()
        .filter_map(|(object, interfaces)| {
            let characteristic = interfaces.get(CHARACTERISTIC)?;
            let service = path(characteristic, "Service")?;
            services
                .contains(&&service)
                .then(|| Some((text(characteristic, "UUID")?, object.clone())))?
        })
        .collect()
}

async fn managed_objects(connection: &Connection) -> Result<Objects, String> {
    connection
        .call_method(
            Some(BLUEZ),
            "/",
            Some("org.freedesktop.DBus.ObjectManager"),
            "GetManagedObjects",
            &(),
        )
        .await
        .and_then(|reply| reply.body().deserialize::<Objects>())
        .map_err(|error| unavailable(&error))
}

async fn device_flag(connection: &Connection, device: &OwnedObjectPath, name: &str) -> bool {
    let reply = connection
        .call_method(
            Some(BLUEZ),
            device,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(DEVICE, name),
        )
        .await;
    reply
        .and_then(|reply| reply.body().deserialize::<OwnedVariant>())
        .ok()
        .and_then(|value| value.downcast_ref::<bool>().ok())
        .unwrap_or(false)
}

async fn read_value(
    connection: &Connection,
    characteristic: &OwnedObjectPath,
) -> Result<Vec<u8>, String> {
    connection
        .call_method(
            Some(BLUEZ),
            characteristic,
            Some(CHARACTERISTIC),
            "ReadValue",
            &HashMap::<&str, Variant<'_>>::new(),
        )
        .await
        .and_then(|reply| reply.body().deserialize::<Vec<u8>>())
        .map_err(|error| lost(&error))
}

/// A write with response, as fidoControlPoint and fidoServiceRevisionBitfield take.
async fn write_value(
    connection: &Connection,
    characteristic: &OwnedObjectPath,
    value: &[u8],
) -> zbus::Result<()> {
    let options = HashMap::from([("type", Variant::from("request"))]);
    connection
        .call_method(
            Some(BLUEZ),
            characteristic,
            Some(CHARACTERISTIC),
            "WriteValue",
            &(value.to_vec(), options),
        )
        .await
        .map(|_| ())
}

fn flag(properties: &Properties, name: &str) -> bool {
    properties
        .get(name)
        .and_then(|value| value.downcast_ref::<bool>().ok())
        .unwrap_or(false)
}

fn text(properties: &Properties, name: &str) -> Option<String> {
    let value = properties.get(name)?.try_clone().ok()?;
    let text: String = value.try_into().ok()?;
    Some(text.to_ascii_lowercase())
}

fn strings(properties: &Properties, name: &str) -> Vec<String> {
    properties
        .get(name)
        .and_then(|value| value.try_clone().ok())
        .and_then(|value| Vec::<String>::try_from(value).ok())
        .map(|uuids| {
            uuids
                .into_iter()
                .map(|uuid| uuid.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

fn path(properties: &Properties, name: &str) -> Option<OwnedObjectPath> {
    properties.get(name)?.try_clone().ok()?.try_into().ok()
}

fn unavailable(error: &dyn std::fmt::Display) -> String {
    tracing::warn!(%error, "Bluetooth unavailable");
    "Bluetooth cannot be used on this computer".to_owned()
}

fn lost(error: &dyn std::fmt::Display) -> String {
    tracing::warn!(%error, "Bluetooth key connection failed");
    "The connection to the Bluetooth key was lost".to_owned()
}

impl Gatt for BluezGatt {
    fn max_write(&self) -> usize {
        self.max_write
    }

    fn write(&mut self, fragment: &[u8]) -> io::Result<()> {
        self.runtime
            .block_on(write_value(&self.connection, &self.control_point, fragment))
            .map_err(io::Error::other)
    }

    fn notification(&mut self, wait: Duration) -> io::Result<Option<Vec<u8>>> {
        self.notifications.set_read_timeout(Some(wait))?;
        let mut buffer = vec![0_u8; self.mtu.max(MIN_WRITE)];
        match self.notifications.recv(&mut buffer) {
            Ok(0) => Err(io::Error::other("the Bluetooth key disconnected")),
            Ok(length) => {
                buffer.truncate(length);
                Ok(Some(buffer))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

impl Drop for BluezGatt {
    fn drop(&mut self) {
        if let Some(device) = &self.connected_by_us {
            self.runtime.block_on(disconnect(&self.connection, device));
        }
    }
}
