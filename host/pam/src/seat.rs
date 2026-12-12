//! Refuses requests that don't come from a local, seated login session, using logind.

use std::collections::HashMap;
use std::fmt;

use zbus::wire::Structure;
use zbus::{Connection, OwnedObjectPath, OwnedVariant};

use crate::{Error, PamEnv};

const DEST: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const NO_SESSION_FOR_PID: &str = "org.freedesktop.login1.NoSessionForPID";
/// Fixed, so `DBUS_SYSTEM_BUS_ADDRESS` from the caller's environment can't point at a fake logind.
const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";
/// The only service whose helper can run outside the user's session (polkit 127+).
const POLKIT_SERVICE: &str = "polkit-1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeatError {
    /// The session is remote or has no seat.
    NotLocal,
    /// No session qualifies.
    NoSession,
    /// logind couldn't be queried.
    Bus(String),
}

impl fmt::Display for SeatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLocal => f.write_str("session is remote or has no seat"),
            Self::NoSession => f.write_str("no local seated session"),
            Self::Bus(why) => write!(f, "logind unavailable: {why}"),
        }
    }
}

impl std::error::Error for SeatError {}

/// The logind session properties the decision uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub user: String,
    pub remote: bool,
    pub seat: String,
    pub active: bool,
}

impl SessionInfo {
    fn local_seated(&self) -> bool {
        !self.remote && !self.seat.is_empty()
    }
}

/// What logind said about the parent process.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PidSession {
    Found(SessionInfo),
    NoSession,
}

/// Accepts a local seated session of the parent process. Without one, only polkit falls back
/// to an active local seated session of `user`. `list` runs only for that fallback.
fn decide(
    pid: PidSession,
    service: &str,
    user: &str,
    list: impl FnOnce() -> Result<Vec<SessionInfo>, SeatError>,
) -> Result<(), SeatError> {
    match pid {
        PidSession::Found(session) if session.local_seated() => Ok(()),
        PidSession::Found(_) => Err(SeatError::NotLocal),
        PidSession::NoSession if service == POLKIT_SERVICE => {
            let found = list()?
                .iter()
                .any(|session| session.user == user && session.local_seated() && session.active);

            if found {
                Ok(())
            } else {
                Err(SeatError::NoSession)
            }
        }
        PidSession::NoSession => Err(SeatError::NoSession),
    }
}

/// Checks the session of the parent process (sudo or polkit-agent-helper-1) over the system bus.
pub fn check(env: &PamEnv) -> Result<(), Error> {
    let ppid = std::os::unix::process::parent_id();

    zbus::block_on(check_async(ppid, env)).map_err(Error::Seat)
}

async fn check_async(ppid: u32, env: &PamEnv) -> Result<(), SeatError> {
    let conn = zbus::connection::Builder::address(SYSTEM_BUS)
        .build()
        .await
        .map_err(bus)?;
    let pid = match call(&conn, MANAGER, "GetSessionByPID", &(ppid,)).await {
        Ok(reply) => {
            let path: OwnedObjectPath = reply.body().deserialize().map_err(bus)?;

            PidSession::Found(session_info(&conn, path.as_str()).await?)
        }
        Err(zbus::Error::MethodError(name, ..)) if name.as_str() == NO_SESSION_FOR_PID => {
            PidSession::NoSession
        }
        Err(err) => return Err(bus(err)),
    };

    // Resolved before `decide` so the fallback's bus calls can be awaited.
    let sessions = if pid == PidSession::NoSession && env.service == POLKIT_SERVICE {
        list_user_sessions(&conn, &env.user).await
    } else {
        Ok(vec![])
    };

    decide(pid, &env.service, &env.user, || sessions)
}

fn bus(err: impl fmt::Display) -> SeatError {
    SeatError::Bus(err.to_string())
}

async fn call(
    conn: &Connection,
    interface: &str,
    method: &str,
    body: &(impl serde::Serialize + zbus::DynamicType),
) -> zbus::Result<zbus::Message> {
    conn.call_method(Some(DEST), MANAGER_PATH, Some(interface), method, body)
        .await
}

async fn list_user_sessions(conn: &Connection, user: &str) -> Result<Vec<SessionInfo>, SeatError> {
    let reply = call(conn, MANAGER, "ListSessions", &())
        .await
        .map_err(bus)?;
    let listed: Vec<(String, u32, String, String, OwnedObjectPath)> =
        reply.body().deserialize().map_err(bus)?;
    let mut sessions = vec![];

    for (_, _, name, _, path) in listed {
        if name == user {
            sessions.push(session_info(conn, path.as_str()).await?);
        }
    }

    Ok(sessions)
}

async fn session_info(conn: &Connection, path: &str) -> Result<SessionInfo, SeatError> {
    let reply = conn
        .call_method(
            Some(DEST),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &(SESSION,),
        )
        .await
        .map_err(bus)?;
    let props: HashMap<String, OwnedVariant> = reply.body().deserialize().map_err(bus)?;

    Ok(SessionInfo {
        user: prop::<&str>(&props, "Name")?.to_owned(),
        remote: prop(&props, "Remote")?,
        seat: seat_id(&props)?,
        active: prop(&props, "Active")?,
    })
}

fn prop<'a, T>(props: &'a HashMap<String, OwnedVariant>, name: &str) -> Result<T, SeatError>
where
    T: TryFrom<&'a OwnedVariant>,
    T::Error: fmt::Display,
{
    let value = props
        .get(name)
        .ok_or_else(|| SeatError::Bus(format!("session has no {name} property")))?;

    T::try_from(value).map_err(bus)
}

/// The `Seat` property is `(so)`: the seat id and its object path.
fn seat_id(props: &HashMap<String, OwnedVariant>) -> Result<String, SeatError> {
    let seat: &Structure = prop(props, "Seat")?;
    let id = seat
        .fields()
        .first()
        .ok_or_else(|| SeatError::Bus("session Seat property is empty".into()))?;

    id.downcast_ref::<&str>().map(str::to_owned).map_err(bus)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(user: &str, remote: bool, seat: &str, active: bool) -> SessionInfo {
        SessionInfo {
            user: user.into(),
            remote,
            seat: seat.into(),
            active,
        }
    }

    fn found(remote: bool, seat: &str) -> PidSession {
        PidSession::Found(session("jesse", remote, seat, true))
    }

    fn no_list() -> Result<Vec<SessionInfo>, SeatError> {
        panic!("session list read");
    }

    #[test]
    fn local_seated_pid_session_is_accepted() {
        assert_eq!(
            decide(found(false, "seat0"), "sudo", "jesse", no_list),
            Ok(())
        );
    }

    #[test]
    fn remote_pid_session_is_refused() {
        let result = decide(found(true, "seat0"), "sudo", "jesse", no_list);

        assert_eq!(result, Err(SeatError::NotLocal));
    }

    #[test]
    fn seatless_pid_session_is_refused() {
        let result = decide(found(false, ""), "sudo", "jesse", no_list);

        assert_eq!(result, Err(SeatError::NotLocal));
    }

    #[test]
    fn remote_pid_session_under_polkit_has_no_fallback() {
        let result = decide(found(true, "seat0"), POLKIT_SERVICE, "jesse", no_list);

        assert_eq!(result, Err(SeatError::NotLocal));
    }

    #[test]
    fn polkit_falls_back_to_an_active_local_seated_session_of_the_user() {
        let list = || Ok(vec![session("jesse", false, "seat0", true)]);

        let result = decide(PidSession::NoSession, POLKIT_SERVICE, "jesse", list);

        assert_eq!(result, Ok(()));
    }

    #[test]
    fn polkit_fallback_rejects_unsuitable_sessions() {
        let sessions = [
            session("other", false, "seat0", true),
            session("jesse", true, "seat0", true),
            session("jesse", false, "", true),
            session("jesse", false, "seat0", false),
        ];

        for rejected in sessions {
            let list = || Ok(vec![rejected]);

            let result = decide(PidSession::NoSession, POLKIT_SERVICE, "jesse", list);

            assert_eq!(result, Err(SeatError::NoSession));
        }
    }

    #[test]
    fn polkit_fallback_accepts_one_good_session_among_bad_ones() {
        let list = || {
            Ok(vec![
                session("jesse", true, "seat0", true),
                session("jesse", false, "seat0", true),
            ])
        };

        let result = decide(PidSession::NoSession, POLKIT_SERVICE, "jesse", list);

        assert_eq!(result, Ok(()));
    }

    #[test]
    fn polkit_fallback_passes_on_a_list_failure() {
        let list = || Err(SeatError::Bus("gone".into()));

        let result = decide(PidSession::NoSession, POLKIT_SERVICE, "jesse", list);

        assert_eq!(result, Err(SeatError::Bus("gone".into())));
    }

    #[test]
    fn other_services_get_no_fallback() {
        let result = decide(PidSession::NoSession, "sudo", "jesse", no_list);

        assert_eq!(result, Err(SeatError::NoSession));
    }
}
