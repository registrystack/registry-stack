// SPDX-License-Identifier: Apache-2.0
//! Which processes serve this deployment, read from the sessions that
//! PostgreSQL lists. Coordinator writes nothing for it.
//!
//! The list informs and decides nothing: a process that was killed can stay in
//! it for a while, and a connection pooler can hide the names.

use super::*;

/// What a process does with its sessions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum SessionMode {
    Serve,
    RecoveryOnly,
    /// A command of `coordinatorctl`. It serves nothing and is not listed.
    #[serde(skip)]
    Command,
}

impl SessionMode {
    const ALL: [Self; 3] = [Self::Serve, Self::RecoveryOnly, Self::Command];

    fn as_str(self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::RecoveryOnly => "recovery",
            Self::Command => "ctl",
        }
    }
}

/// Characters of the settings mark in a session name.
const MARK: usize = 12;

/// One process that has a database session of this deployment.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServingProcess {
    pub version: String,
    pub(crate) mode: SessionMode,
    /// Whether it has the connection settings that were last applied.
    pub same_settings: bool,
    /// Whether it is the process that answers.
    pub this_process: bool,
    /// When its oldest open session began.
    pub connected_since: Option<DateTime<Utc>>,
    /// Seconds since one of its sessions last did something. A healthy process
    /// asks many times a second.
    pub last_seen_seconds_ago: Option<i64>,
}

/// The start of the session names of one deployment. Every login of the server
/// can read a session name, so the mark is keyed. It tells two deployments in
/// one database apart, as after an upgrade into a new namespace.
fn deployment_prefix(security: &StoreSecurity, namespace: &str) -> String {
    let mark = security.keys.commitment(
        "database-session",
        &[security.database_id.as_bytes(), namespace.as_bytes()],
    );
    format!("coordinator/{}/", &mark[..8])
}

/// The name of every session of this process. PostgreSQL keeps 63 bytes, so the
/// version, which can be long, is last.
pub(crate) fn session_name(
    security: &StoreSecurity,
    namespace: &str,
    mode: SessionMode,
    settings: Option<&str>,
) -> String {
    let process = Uuid::new_v4().simple().to_string();
    format!(
        "{}{}/{}/{}/{}",
        deployment_prefix(security, namespace),
        mode.as_str(),
        &process[..8],
        settings.map_or("-", |mark| &mark[..MARK]),
        env!("CARGO_PKG_VERSION"),
    )
}

impl Store {
    /// What the process does, and the name that the sessions of this store
    /// have, given to the driver before the store was opened.
    #[must_use]
    pub(crate) fn with_session(mut self, session: (SessionMode, String)) -> Self {
        self.session = Some(session);
        self
    }

    /// The processes that serve this deployment, or `None` when they are not
    /// known: the store does not find its own session, for example behind a
    /// connection pooler, or the read failed. The list only informs, so its
    /// failure goes to the log and stops nobody who asks for more than it.
    pub async fn processes(&self) -> Option<Vec<ServingProcess>> {
        let (_, own) = self.session.as_ref()?;
        match self.read_processes(own).await {
            Ok(processes) => processes,
            Err(error) => {
                tracing::warn!(code = %error.code, "the list of serving processes could not be read");
                None
            }
        }
    }

    async fn read_processes(&self, own: &str) -> Result<Option<Vec<ServingProcess>>> {
        let client = self.client().await.map_err(unavailable)?;
        let applied: Option<String> = client
            .query_one(
                &format!(
                    "SELECT active_settings FROM {}.control WHERE id",
                    self.namespace
                ),
                &[],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        let prefix = deployment_prefix(&self.security, &self.namespace);
        let sessions = client
            .query(
                "SELECT application_name,min(backend_start),
                        floor(extract(epoch FROM
                            clock_timestamp()-max(GREATEST(query_start,state_change))))::bigint
                   FROM pg_catalog.pg_stat_activity
                  WHERE datname=current_database() AND starts_with(application_name,$1)
                  GROUP BY application_name ORDER BY 2,1",
                &[&prefix],
            )
            .await
            .map_err(unavailable)?;
        let mut found = false;
        let mut processes = Vec::new();
        for session in &sessions {
            let name: &str = session.get(0);
            found |= name == own;
            let mut parts = name[prefix.len()..].splitn(4, '/');
            let (Some(mode), Some(_), Some(mark), Some(version)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let known = SessionMode::ALL.into_iter().find(|m| m.as_str() == mode);
            let Some(mode) = known.filter(|mode| *mode != SessionMode::Command) else {
                continue;
            };
            processes.push(ServingProcess {
                version: version.to_owned(),
                mode,
                same_settings: applied
                    .as_deref()
                    .is_some_and(|applied| applied.get(..MARK) == Some(mark)),
                this_process: name == own,
                connected_since: session.get(1),
                last_seen_seconds_ago: session.get::<_, Option<i64>>(2).map(|age| age.max(0)),
            });
        }
        Ok(found.then_some(processes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn security(database: &str) -> StoreSecurity {
        StoreSecurity {
            database_id: database.to_owned(),
            keys: StateKeys::new(1, BTreeMap::from([(1, [0x11; 32])]), [0x22; 32]).unwrap(),
            audit: AuditWriter::from_line_sink(
                Box::new(std::io::sink()),
                registry_platform_config::Posture::Production,
            ),
            audit_profile: AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
                vec![0x33; 32],
            ))
            .unwrap(),
        }
    }

    #[test]
    fn a_session_name_is_short_and_shows_no_identity_of_the_database() {
        let security = security("permits-production");
        let mark = "0123456789ab".repeat(5);
        let name = session_name(
            &security,
            "coordinator_permits",
            SessionMode::RecoveryOnly,
            Some(&mark),
        );
        let version = env!("CARGO_PKG_VERSION");
        assert!(name.starts_with("coordinator/"), "{name}");
        assert!(
            name.ends_with(&format!("/0123456789ab/{version}")),
            "{name}"
        );
        assert!(!name.contains("permits"), "{name}");
        assert!(name.len() <= 63, "{name}");
        assert_ne!(
            name,
            session_name(
                &security,
                "coordinator_permits",
                SessionMode::RecoveryOnly,
                Some(&mark)
            ),
            "each process has a name of its own"
        );
        let prefix = deployment_prefix(&security, "coordinator_permits");
        for other in [
            deployment_prefix(&security, "coordinator_permits_next"),
            deployment_prefix(&self::security("permits-test"), "coordinator_permits"),
        ] {
            assert_ne!(prefix, other);
        }
    }

    #[cfg(feature = "postgres-test")]
    #[tokio::test]
    async fn doctor_says_not_known_when_it_finds_no_session_of_its_own() {
        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("COORDINATOR_TEST_DATABASE_URL must name a disposable PostgreSQL database");
        let namespace = format!("coordinator_processes_{}", Uuid::new_v4().simple());
        let security = security(&namespace);
        let name = session_name(&security, &namespace, SessionMode::Serve, None);
        let mut config: tokio_postgres::Config = url.parse().unwrap();
        config.application_name(&name);
        let store = Store::open_config(config, &namespace, security, None, 1)
            .await
            .unwrap();
        store.migrate().await.unwrap();
        assert!(
            store.processes().await.is_none(),
            "a store without a name knows nothing"
        );
        let store = store.with_session((SessionMode::Serve, name));
        let listed = store.processes().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].this_process);
        assert!(!listed[0].same_settings, "nothing was applied");

        // A pooler gives its sessions names of its own.
        store
            .client()
            .await
            .unwrap()
            .batch_execute("SET application_name TO 'synthetic-pooler'")
            .await
            .unwrap();
        assert!(store.processes().await.is_none());
        let doctor = serde_json::to_value(store.doctor().await.unwrap()).unwrap();
        assert_eq!(doctor["processes"], Value::Null);

        // The list only informs, so its failure is no failure of `doctor`.
        assert!(store.read_processes("synthetic").await.is_ok());
        let column = "ALTER TABLE {schema}.control RENAME COLUMN active_settings TO hidden";
        let hide = column.replace("{schema}", &namespace);
        store
            .client()
            .await
            .unwrap()
            .batch_execute(&hide)
            .await
            .unwrap();
        assert!(store.read_processes("synthetic").await.is_err());
        assert!(store.processes().await.is_none());
    }
}
