//! The server check of the login screen and Settings: `/alive`, then the software from
//! `/api/config` and the release from `/api/version`.

use std::time::Duration;

use url::Url;
use vk_api::Prober;

use crate::{Error, Result, model::ServerProbe};

/// The whole check ends by then, so a server that does not answer leaves the login line and the
/// Settings row waiting a moment, not the full request timeout.
const PROBE_DEADLINE: Duration = Duration::from_secs(3);

/// A check past the deadline is [`Error::Offline`].
pub(super) async fn probe(server: &Url, timeout: Duration) -> Result<ServerProbe> {
    let deadline = timeout.min(PROBE_DEADLINE);
    // A request's own timeout outlasts the deadline: otherwise a stalled /api/config could time
    // out first, count as "software unknown" and pass a server that never answered.
    let prober = Prober::new(server, deadline + Duration::from_secs(1))?;
    let check = async {
        prober.alive().await?;
        let (software, version) = tokio::join!(prober.software(), prober.version());
        Ok(ServerProbe { software, version })
    };
    tokio::time::timeout(deadline, check)
        .await
        .map_err(|_| Error::Offline)?
}
