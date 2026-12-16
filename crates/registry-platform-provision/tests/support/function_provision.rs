// SPDX-License-Identifier: Apache-2.0

use super::{
    admin_config, assert_clean, lock, memberships, quote, quote_literal, random_hex, renderings,
    run_script, Fixture, ProvisionError, Raw, RoleCredential, StatementOutcome,
    NON_SUPERUSER_ADMIN,
};
use registry_platform_config::service_compiler::postgres_names;
use registry_platform_provision::{
    execute_functions, render_function_script, ConnectionOutcome, FunctionFailure, FunctionOutcome,
    FunctionPlan, Needs, Scope,
};
use tokio_postgres::error::SqlState;

struct Connection {
    name: &'static str,
    database: String,
    role: String,
    password: String,
}

impl Connection {
    fn new(fixture: &Fixture, name: &'static str) -> Self {
        let (database, role) = postgres_names(&service(fixture), name);
        Self {
            name,
            database,
            role,
            password: random_hex(32),
        }
    }

    async fn session(&self, fixture: &Fixture) -> Raw {
        let session = fixture
            .server
            .session(&self.role, &self.password, &self.database)
            .await;
        assert!(
            session
                .flag(&format!(
                    "SELECT current_user = {} AND current_database() = {}",
                    quote_literal(&self.role),
                    quote_literal(&self.database)
                ))
                .await
        );
        session
    }

    async fn cleanup(&self, fixture: &Fixture) {
        let su = &fixture.server.superuser;
        su.exec(&format!(
            "DROP DATABASE {} WITH (FORCE)",
            quote(&self.database)
        ))
        .await;
        su.exec(&format!("DROP ROLE {}", quote(&self.role))).await;
    }
}

fn service(fixture: &Fixture) -> String {
    format!("service-{}", fixture.suffix)
}

fn targets(connections: &[&Connection]) -> Vec<(&'static str, RoleCredential)> {
    connections
        .iter()
        .map(|connection| {
            (
                connection.name,
                RoleCredential::new(&connection.role, &connection.password),
            )
        })
        .collect()
}

async fn try_provision(
    fixture: &Fixture,
    connections: &[&Connection],
) -> Result<FunctionOutcome, FunctionFailure> {
    execute_functions(
        &fixture.admin(),
        &service(fixture),
        &targets(connections),
        false,
    )
    .await
}

async fn provision(fixture: &Fixture, connections: &[&Connection]) -> Vec<ConnectionOutcome> {
    let outcomes = try_provision(fixture, connections)
        .await
        .unwrap_or_else(|_| panic!("function provisioning failed"))
        .outcomes;
    assert_eq!(outcomes.len(), connections.len());
    for entry in &outcomes {
        assert!(entry
            .plan
            .statements
            .iter()
            .map(|statement| statement.step)
            .eq(entry.reached.iter().map(|(step, _)| *step)));
    }
    outcomes
}

fn created(entry: &ConnectionOutcome) -> Vec<&'static str> {
    entry
        .reached
        .iter()
        .filter_map(|(step, outcome)| (*outcome == StatementOutcome::Created).then_some(*step))
        .collect()
}

#[tokio::test]
async fn function_database_and_role_are_created_and_marked() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let connection = Connection::new(&fixture, "records");
    let first = provision(&fixture, &[&connection]).await;
    assert_eq!(created(&first[0]), ["role.function", "database.create"]);

    let session = connection.session(&fixture).await;
    assert_marked(&fixture, &connection, &session).await;
    drop(session);
    connection.cleanup(&fixture).await;
    fixture.cleanup().await;
}

async fn assert_marked(fixture: &Fixture, connection: &Connection, session: &Raw) {
    let marker = format!(
        "registry-functions:{}/{}",
        service(fixture),
        connection.name
    );
    assert!(
        session
            .flag(&format!(
                "SELECT shobj_description(r.oid, 'pg_authid') IS NOT DISTINCT FROM {marker} \
                     AND shobj_description(d.oid, 'pg_database') IS NOT DISTINCT FROM {marker} \
                     AND pg_get_userbyid(d.datdba) = {admin} \
                     AND d.datallowconn AND NOT d.datistemplate \
                     AND r.rolcanlogin AND r.rolconnlimit = 20 AND NOT r.rolinherit \
                     AND NOT r.rolsuper AND NOT r.rolcreatedb AND NOT r.rolcreaterole \
                     AND NOT r.rolreplication AND NOT r.rolbypassrls \
                  FROM pg_roles r, pg_database d \
                  WHERE r.rolname = current_user AND d.datname = current_database()",
                marker = quote_literal(&marker),
                admin = quote_literal(&fixture.admin_name())
            ))
            .await
    );
}

async fn snapshot(connection: &Connection, fixture: &Fixture) -> String {
    connection
        .session(fixture)
        .await
        .text(
            "SELECT concat_ws('|', r.oid, d.oid, d.datdba, d.datacl, n.nspowner, n.nspacl, \
                                    shobj_description(r.oid, 'pg_authid'), \
                                    shobj_description(d.oid, 'pg_database')) \
              FROM pg_roles r, pg_database d, pg_namespace n \
              WHERE r.rolname = current_user AND d.datname = current_database() \
                AND n.nspname = 'public'",
        )
        .await
}

#[tokio::test]
async fn second_run_creates_nothing_and_leaves_grants_and_owner_unchanged() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let connection = Connection::new(&fixture, "records");
    provision(&fixture, &[&connection]).await;
    let before = snapshot(&connection, &fixture).await;
    let second = provision(&fixture, &[&connection]).await;
    assert!(created(&second[0]).is_empty());
    for step in ["role.function", "database.create"] {
        assert!(second[0]
            .reached
            .contains(&(step, StatementOutcome::Present)));
    }
    assert!(second[0]
        .reached
        .contains(&("role.password", StatementOutcome::Applied)));
    assert!(before == snapshot(&connection, &fixture).await);
    let plan = &second[0].plan;
    connection.cleanup(&fixture).await;
    fixture.cleanup().await;

    let password = plan
        .statements
        .iter()
        .find(|statement| statement.step == "role.password")
        .expect("the applied password step needs a printable statement");
    assert_eq!(password.scope, Scope::Server);
    assert_eq!(password.needs, Needs::CreateRole);
    assert!(password.printable.contains(&quote(&connection.role)));
    assert_clean(
        std::slice::from_ref(&password.printable),
        std::slice::from_ref(&connection.password),
    );
    assert_eq!(second[0].connection, connection.name);
    assert_eq!(plan.database, connection.database);
    assert_eq!(plan.role, connection.role);
}

async fn assert_permissions(fixture: &Fixture, connection: &Connection, session: &Raw) {
    assert!(memberships(fixture, &connection.role).await.is_empty());
    assert!(session.flag(&format!(
        "SELECT pg_get_userbyid(datdba) = {} \
             AND has_database_privilege(oid, 'CONNECT') \
             AND NOT has_database_privilege(oid, 'CONNECT WITH GRANT OPTION') \
             AND NOT has_database_privilege(oid, 'CREATE, TEMP') \
             AND NOT has_database_privilege('public', oid, 'CONNECT, CREATE, TEMP') \
             AND (SELECT pg_get_userbyid(nspowner) = 'pg_database_owner' \
                    FROM pg_namespace WHERE nspname = 'public') \
             AND has_schema_privilege('public', 'USAGE') \
             AND has_schema_privilege('public', 'CREATE') \
             AND NOT has_schema_privilege('public', 'public', 'CREATE') \
             AND NOT has_schema_privilege('public', 'USAGE WITH GRANT OPTION, CREATE WITH GRANT OPTION') \
          FROM pg_database WHERE datname = current_database()",
        quote_literal(&fixture.admin_name())
    )).await);
}

#[tokio::test]
async fn function_role_can_create_tables_and_nothing_else() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let connection = Connection::new(&fixture, "records");
    provision(&fixture, &[&connection]).await;
    let session = connection.session(&fixture).await;
    assert_permissions(&fixture, &connection, &session).await;
    session
        .exec(
            "CREATE TABLE public.records (id integer PRIMARY KEY); \
                      INSERT INTO public.records VALUES (1)",
        )
        .await;
    assert!(
        session
            .flag("SELECT count(*) = 1 FROM public.records WHERE id = 1")
            .await
    );
    assert!(
        session
            .flag(
                "SELECT pg_get_userbyid(relowner) = current_user \
                 FROM pg_class WHERE oid = 'public.records'::regclass"
            )
            .await
    );

    let database = quote(&connection.database);
    for statement in [
        "CREATE SCHEMA other".to_owned(),
        "CREATE TEMP TABLE scratch (id integer)".to_owned(),
        format!("CREATE DATABASE {}", quote(&fixture.database())),
        format!("CREATE ROLE {}", quote(&fixture.runtime_name())),
        format!("ALTER DATABASE {database} CONNECTION LIMIT 1"),
    ] {
        let result = session.client.batch_execute(&statement).await;
        assert!(
            matches!(result, Err(error) if error.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE)),
            "expected insufficient privilege for {statement}"
        );
    }

    // PostgreSQL can report a grant without grant options as a warning.
    // Verify that the recipient still has no access in either case.
    let grant = format!("GRANT CONNECT ON DATABASE {database} TO PUBLIC");
    if let Err(error) = session.client.batch_execute(&grant).await {
        assert!(error.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    }
    assert!(
        session
            .flag(
                "SELECT NOT EXISTS ( \
                     SELECT FROM pg_database d, aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a \
                      WHERE d.datname = current_database() AND a.grantee = 0 \
                  )"
            )
            .await
    );
    drop(session);
    connection.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn function_role_cannot_open_a_product_database_or_another_function_database() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    fixture
        .provision(&Fixture::public_product())
        .await
        .expect("product provision");
    let records = Connection::new(&fixture, "records");
    let sibling = Connection::new(&fixture, "reports");
    provision(&fixture, &[&records, &sibling]).await;
    let session = records.session(&fixture).await;
    drop(sibling.session(&fixture).await);
    let server = &fixture.server;
    for database in [fixture.database(), sibling.database.clone()] {
        assert!(
            session
                .flag(&format!(
                    "SELECT datallowconn AND NOT has_database_privilege(oid, 'CONNECT') \
                      FROM pg_database WHERE datname = {}",
                    quote_literal(&database)
                ))
                .await
        );
        let result = Raw::try_connect(
            &server.url,
            &server.ca,
            &records.role,
            &records.password,
            &database,
        )
        .await;
        let Err(error) = result else {
            panic!("unexpected cross-database login")
        };
        // The recipe rejects non-function databases in pg_hba.conf before
        // PostgreSQL checks CONNECT. The generic TLS fixture checks CONNECT.
        let hba_rejection = database == fixture.database()
            && error.code() == Some(&SqlState::INVALID_AUTHORIZATION_SPECIFICATION);
        assert!(
            hba_rejection || error.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "expected a database access refusal"
        );
    }
    drop(session);
    sibling.cleanup(&fixture).await;
    records.cleanup(&fixture).await;
    fixture.cleanup().await;
}

// The role row version detects even a re-salted password without retrieving
// the verifier. Read as the fixture superuser so NOLOGIN cannot hide a change.
async fn catalog(fixture: &Fixture, connection: &Connection) -> String {
    let server = &fixture.server;
    let session = server
        .session(
            server.url.username(),
            server.url.password().unwrap(),
            &connection.database,
        )
        .await;
    session
        .text(&format!(
            "SELECT json_build_array( \
            r, a.xmin, shobj_description(r.oid, 'pg_authid'), \
            d, d.xmin, shobj_description(d.oid, 'pg_database'), \
            n, n.xmin, \
            (SELECT json_agg(m ORDER BY m.oid) FROM pg_auth_members m \
              WHERE r.oid IN (m.roleid, m.member)), \
            (SELECT json_agg(s ORDER BY s.setdatabase, s.setrole) FROM pg_db_role_setting s \
              WHERE s.setrole = r.oid OR s.setdatabase = d.oid) \
         )::text \
         FROM pg_roles r JOIN pg_authid a ON a.oid = r.oid, pg_database d, pg_namespace n \
         WHERE r.rolname = {} AND d.datname = current_database() AND n.nspname = 'public'",
            quote_literal(&connection.role)
        ))
        .await
}

async fn provision_pair() -> (Fixture, Connection, Connection) {
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let valid = Connection::new(&fixture, "records");
    let refused = Connection::new(&fixture, "reports");
    provision(&fixture, &[&valid, &refused]).await;
    (fixture, valid, refused)
}

async fn assert_refused_unchanged(
    fixture: &Fixture,
    valid: &Connection,
    refused: &Connection,
    code: &str,
) {
    // A one-pass executor would rotate the earlier connection before refusing.
    assert!(valid.name < refused.name);
    let first = catalog(fixture, valid).await;
    let second = catalog(fixture, refused).await;
    let Err(failure) = try_provision(fixture, &[valid, refused]).await else {
        panic!("expected {code}")
    };
    assert_eq!(failure.error.code(), code);
    assert!(!failure.reached.executed);
    assert!(failure.reached.outcomes.is_empty());
    assert!(
        first == catalog(fixture, valid).await,
        "valid connection changed"
    );
    assert!(
        second == catalog(fixture, refused).await,
        "refused connection changed"
    );
}

#[tokio::test]
async fn unmarked_database_with_the_derived_name_is_a_collision_and_changes_nothing() {
    let _serial = lock().await;
    let (fixture, valid, refused) = provision_pair().await;
    fixture
        .server
        .superuser
        .exec(&format!(
            "COMMENT ON DATABASE {} IS NULL",
            quote(&refused.database)
        ))
        .await;
    assert_refused_unchanged(
        &fixture,
        &valid,
        &refused,
        "platform.provision.database-collision",
    )
    .await;
    refused.cleanup(&fixture).await;
    valid.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn unmarked_role_with_the_derived_name_is_a_collision_and_changes_nothing() {
    let _serial = lock().await;
    let (fixture, valid, refused) = provision_pair().await;
    fixture
        .server
        .superuser
        .exec(&format!("COMMENT ON ROLE {} IS NULL", quote(&refused.role)))
        .await;
    assert_refused_unchanged(
        &fixture,
        &valid,
        &refused,
        "platform.provision.role-collision",
    )
    .await;
    refused.cleanup(&fixture).await;
    valid.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn both_connections_report_their_collisions_and_neither_changes() {
    let _serial = lock().await;
    let (fixture, records, reports) = provision_pair().await;
    fixture
        .server
        .superuser
        .exec(&format!(
            "COMMENT ON ROLE {} IS NULL; COMMENT ON DATABASE {} IS NULL",
            quote(&records.role),
            quote(&reports.database)
        ))
        .await;
    let first = catalog(&fixture, &records).await;
    let second = catalog(&fixture, &reports).await;
    let error = try_provision(&fixture, &[&records, &reports])
        .await
        .unwrap_err()
        .error;
    let refusals: Vec<_> = error
        .function_refusals()
        .map(|diagnostic| (diagnostic.path.as_str(), diagnostic.code))
        .collect();
    assert_eq!(
        refusals,
        [
            ("/connections/records", "platform.provision.role-collision"),
            (
                "/connections/reports",
                "platform.provision.database-collision"
            ),
        ]
    );
    assert!(first == catalog(&fixture, &records).await);
    assert!(second == catalog(&fixture, &reports).await);
    reports.cleanup(&fixture).await;
    records.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn marked_role_with_other_attributes_is_refused_and_not_altered() {
    let _serial = lock().await;
    let (fixture, valid, refused) = provision_pair().await;
    let role = quote(&refused.role);
    for (attribute, restore) in [
        ("SUPERUSER", "NOSUPERUSER"),
        ("CREATEDB", "NOCREATEDB"),
        ("CREATEROLE", "NOCREATEROLE"),
        ("REPLICATION", "NOREPLICATION"),
        ("BYPASSRLS", "NOBYPASSRLS"),
        ("NOLOGIN", "LOGIN"),
    ] {
        let su = &fixture.server.superuser;
        su.exec(&format!("ALTER ROLE {role} {attribute}")).await;
        assert_refused_unchanged(
            &fixture,
            &valid,
            &refused,
            "platform.provision.role-attributes-differ",
        )
        .await;
        su.exec(&format!("ALTER ROLE {role} {restore}")).await;
    }
    refused.cleanup(&fixture).await;
    valid.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn marked_role_with_a_membership_is_refused_and_not_altered() {
    let _serial = lock().await;
    let (fixture, valid, refused) = provision_pair().await;
    let su = &fixture.server.superuser;
    let group = quote(&valid.role);
    let member = quote(&refused.role);
    su.exec(&format!("GRANT {group} TO {member}")).await;
    assert_refused_unchanged(
        &fixture,
        &valid,
        &refused,
        "platform.provision.role-membership-differs",
    )
    .await;
    su.exec(&format!("REVOKE {group} FROM {member}")).await;
    refused.cleanup(&fixture).await;
    valid.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn marked_role_with_session_defaults_is_refused_and_not_altered() {
    let _serial = lock().await;
    let (fixture, valid, refused) = provision_pair().await;
    let su = &fixture.server.superuser;
    let role = quote(&refused.role);
    let database = quote(&refused.database);
    for scope in [
        format!("ALTER ROLE {role}"),
        format!("ALTER ROLE {role} IN DATABASE {database}"),
    ] {
        for (setting, value) in [
            ("search_path", "pg_catalog"),
            ("role", role.as_str()),
            ("session_authorization", role.as_str()),
        ] {
            su.exec(&format!("{scope} SET {setting} = {value}")).await;
            assert_refused_unchanged(
                &fixture,
                &valid,
                &refused,
                "platform.provision.role-settings-differ",
            )
            .await;
            su.exec(&format!("{scope} RESET {setting}")).await;
        }
    }
    refused.cleanup(&fixture).await;
    valid.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn changed_password_file_rotates_the_role_and_the_old_password_is_refused() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let mut connection = Connection::new(&fixture, "records");
    provision(&fixture, &[&connection]).await;
    let before = snapshot(&connection, &fixture).await;
    let old = std::mem::replace(&mut connection.password, random_hex(32));
    let rotated = provision(&fixture, &[&connection]).await;
    assert!(created(&rotated[0]).is_empty());
    assert!(rotated[0]
        .reached
        .contains(&("role.password", StatementOutcome::Applied)));
    assert!(before == snapshot(&connection, &fixture).await);
    let server = &fixture.server;
    let result = Raw::try_connect(
        &server.url,
        &server.ca,
        &connection.role,
        &old,
        &connection.database,
    )
    .await;
    assert!(
        matches!(result, Err(error) if error.code() == Some(&SqlState::INVALID_PASSWORD)),
        "expected old password to fail authentication"
    );
    connection.cleanup(&fixture).await;
    fixture.cleanup().await;
}

async fn create_marked_role(fixture: &Fixture, connection: &Connection) -> Raw {
    let admin = fixture
        .server
        .session(&fixture.admin_name(), &fixture.admin_password, "postgres")
        .await;
    let role = quote(&connection.role);
    let marker = format!(
        "registry-functions:{}/{}",
        service(fixture),
        connection.name
    );
    admin
        .exec(&format!(
            "CREATE ROLE {role} LOGIN NOINHERIT CONNECTION LIMIT 20; \
             COMMENT ON ROLE {role} IS {}",
            quote_literal(&marker)
        ))
        .await;
    admin
}

#[tokio::test]
async fn interrupted_after_role_creation_reuses_the_role_and_creates_the_database() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let connection = Connection::new(&fixture, "records");
    let admin = create_marked_role(&fixture, &connection).await;
    let identity = format!(
        "SELECT oid::text FROM pg_roles WHERE rolname = {}",
        quote_literal(&connection.role)
    );
    let before = admin.text(&identity).await;
    let repaired = provision(&fixture, &[&connection]).await;
    assert_eq!(created(&repaired[0]), ["database.create"]);
    assert!(repaired[0]
        .reached
        .contains(&("role.function", StatementOutcome::Present)));
    assert!(repaired[0]
        .reached
        .contains(&("role.password", StatementOutcome::Applied)));
    assert_eq!(before, admin.text(&identity).await);
    drop(admin);
    let session = connection.session(&fixture).await;
    assert_marked(&fixture, &connection, &session).await;
    assert_permissions(&fixture, &connection, &session).await;
    drop(session);
    connection.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn closed_uncommented_database_owned_by_another_role_is_refused_unchanged() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let connection = Connection::new(&fixture, "records");
    drop(create_marked_role(&fixture, &connection).await);
    let su = &fixture.server.superuser;
    su.exec(&format!(
        "CREATE DATABASE {} WITH ALLOW_CONNECTIONS false",
        quote(&connection.database)
    ))
    .await;
    // The closed database cannot accept the session used by catalog().
    let state = format!(
        "SELECT json_build_array(r.oid, r.xmin, shobj_description(r.oid, 'pg_authid'), \
                                 d, d.xmin, shobj_description(d.oid, 'pg_database'))::text \
           FROM pg_authid r, pg_database d WHERE r.rolname = {} AND d.datname = {}",
        quote_literal(&connection.role),
        quote_literal(&connection.database)
    );
    let before = su.text(&state).await;
    let error = try_provision(&fixture, &[&connection])
        .await
        .unwrap_err()
        .error;
    assert_eq!(error.code(), "platform.provision.database-owner-differs");
    assert!(before == su.text(&state).await);
    connection.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn unfinished_database_creation_is_completed_on_the_next_run() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let connection = Connection::new(&fixture, "records");
    let admin = create_marked_role(&fixture, &connection).await;
    admin
        .exec(&format!(
            "CREATE DATABASE {} WITH ALLOW_CONNECTIONS false",
            quote(&connection.database)
        ))
        .await;
    let identities = format!(
        "SELECT concat_ws('|', r.oid, d.oid) FROM pg_roles r, pg_database d \
         WHERE r.rolname = {} AND d.datname = {}",
        quote_literal(&connection.role),
        quote_literal(&connection.database)
    );
    let before = admin.text(&identities).await;
    let repaired = provision(&fixture, &[&connection]).await;
    assert!(created(&repaired[0]).is_empty());
    assert!(repaired[0]
        .reached
        .contains(&("database.create", StatementOutcome::Present)));
    assert!(repaired[0]
        .reached
        .contains(&("database.mark", StatementOutcome::Applied)));
    assert_eq!(before, admin.text(&identities).await);
    drop(admin);
    let session = connection.session(&fixture).await;
    assert_marked(&fixture, &connection, &session).await;
    assert_permissions(&fixture, &connection, &session).await;
    drop(session);
    connection.cleanup(&fixture).await;
    fixture.cleanup().await;
}

fn assert_retained(report: &FunctionOutcome, kept: &[&Connection]) {
    assert_eq!(report.retained.len(), kept.len());
    assert_eq!(report.diagnostics.len(), kept.len());
    #[cfg(feature = "cli")]
    for diagnostic in &report.diagnostics {
        assert!(serde_json::to_value(diagnostic).expect("diagnostic")["severity"] == "warning");
    }
    for connection in kept {
        assert!(report.retained.iter().any(|entry| {
            entry.connection == connection.name
                && entry.database == connection.database
                && entry.role == connection.role
        }));
        let message = format!(
            "connection {} is no longer provided. Its database {} and role {} are kept. \
             Nothing was dropped.",
            connection.name,
            quote(&connection.database),
            quote(&connection.role)
        );
        assert!(report.diagnostics.iter().any(|warning| {
            warning.code == "platform.provision.database-retained"
                && warning.message.starts_with(&message)
        }));
    }
}

#[tokio::test]
async fn later_database_connection_fails_after_the_earlier_connection_is_provisioned() {
    let _serial = lock().await;
    let (fixture, later, kept) = provision_pair().await;
    let first = Connection::new(&fixture, "ledger");
    assert!(first.name < later.name);
    // Only the disposable database refuses the administrator's database
    // session. Catalog reads and server-scope steps still run.
    fixture
        .server
        .superuser
        .exec(&format!(
            "ALTER DATABASE {} CONNECTION LIMIT 0",
            quote(&later.database)
        ))
        .await;
    let result = try_provision(&fixture, &[&later, &first]).await;
    drop(first.session(&fixture).await);
    let secrets = [
        fixture.admin_url(),
        fixture.admin_name(),
        fixture.admin_password.clone(),
        first.password.clone(),
        later.password.clone(),
        kept.password.clone(),
    ];
    for connection in [&first, &later, &kept] {
        connection.cleanup(&fixture).await;
    }
    fixture.cleanup().await;

    let Err(failure) = result else {
        panic!("expected the second database to refuse connections")
    };
    let report = &failure.reached;
    let mut texts = renderings(&failure.error);
    texts.push(format!("{failure:?}"));
    #[cfg(feature = "cli")]
    texts.push(serde_json::to_string(report).expect("partial report"));
    assert_clean(&texts, &secrets);
    assert!(matches!(
        &failure.error,
        ProvisionError::DatabaseConnectFailed { database, sqlstate: Some(state) }
            if database == &later.database && state == "53300"
    ));
    assert!(report.executed);
    assert_retained(report, &[&kept]);
    let [completed, interrupted] = report.outcomes.as_slice() else {
        panic!("expected both connections in the partial report")
    };
    for (entry, connection) in [(completed, &first), (interrupted, &later)] {
        assert_eq!(entry.connection, connection.name);
        assert_eq!(entry.plan.database, connection.database);
        assert_eq!(entry.plan.role, connection.role);
        assert!(entry
            .plan
            .statements
            .iter()
            .take(entry.reached.len())
            .map(|statement| statement.step)
            .eq(entry.reached.iter().map(|(step, _)| *step)));
    }
    use StatementOutcome::{Applied, Created, Present};
    assert_eq!(completed.plan.statements.len(), 7);
    assert_eq!(
        completed.reached,
        [
            ("role.function", Created),
            ("database.create", Created),
            ("database.mark", Applied),
            ("database.revoke-public", Applied),
            ("database.grant-connect", Applied),
            ("database.allow-connections", Applied),
            ("schema.public", Applied),
        ]
    );
    assert_eq!(interrupted.plan.statements.len(), 8);
    assert_eq!(interrupted.plan.statements[7].step, "schema.public");
    assert_eq!(
        interrupted.reached,
        [
            ("role.function", Present),
            ("role.password", Applied),
            ("database.create", Present),
            ("database.mark", Applied),
            ("database.revoke-public", Applied),
            ("database.grant-connect", Applied),
            ("database.allow-connections", Applied),
        ]
    );
}

#[tokio::test]
async fn undeclared_marked_database_is_kept_and_named_in_a_warning() {
    let _serial = lock().await;
    let (fixture, active, kept) = provision_pair().await;
    let session = kept.session(&fixture).await;
    session
        .exec("CREATE TABLE records (id integer); INSERT INTO records VALUES (1)")
        .await;
    drop(session);
    let before = catalog(&fixture, &kept).await;
    for _ in 0..2 {
        let report = try_provision(&fixture, &[&active])
            .await
            .expect("active connection");
        assert_eq!(report.outcomes.len(), 1);
        assert!(report.outcomes[0]
            .reached
            .contains(&("role.password", StatementOutcome::Applied)));
        assert_retained(&report, &[&kept]);
        assert!(before == catalog(&fixture, &kept).await);
        assert!(
            kept.session(&fixture)
                .await
                .flag("SELECT count(*) = 1 FROM records WHERE id = 1")
                .await
        );
    }
    kept.cleanup(&fixture).await;
    active.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn run_without_provided_names_reports_kept_databases_and_sends_no_statement() {
    let _serial = lock().await;
    let (fixture, records, reports) = provision_pair().await;
    let first = catalog(&fixture, &records).await;
    let second = catalog(&fixture, &reports).await;
    let report = try_provision(&fixture, &[])
        .await
        .expect("list kept databases");
    assert!(report.outcomes.is_empty());
    assert!(!report.executed);
    assert_retained(&report, &[&records, &reports]);
    assert!(first == catalog(&fixture, &records).await);
    assert!(second == catalog(&fixture, &reports).await);
    reports.cleanup(&fixture).await;
    records.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn the_store_is_created_once_beside_a_connection_named_store_and_kept_when_undeclared() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let store = Connection::new(&fixture, FunctionPlan::STORE);
    let named = Connection::new(&fixture, "store");
    assert_ne!(store.database, named.database);
    assert_ne!(store.role, named.role);
    let run = |selected: Vec<&Connection>, declared| {
        let admin = fixture.admin();
        let service = service(&fixture);
        let credentials = targets(&selected);
        async move { execute_functions(&admin, &service, &credentials, declared).await }
    };
    let first = run(vec![&store, &named], true)
        .await
        .unwrap_or_else(|_| panic!("store provisioning failed"));
    assert_eq!(first.outcomes.len(), 2);
    for entry in &first.outcomes {
        assert_eq!(created(entry), ["role.function", "database.create"]);
    }
    assert!(first.retained.is_empty() && first.diagnostics.is_empty());
    let shape = snapshot(&store, &fixture).await;
    let second = run(vec![&store, &named], true)
        .await
        .unwrap_or_else(|_| panic!("second store run failed"));
    for entry in &second.outcomes {
        assert!(created(entry).is_empty());
    }
    assert!(shape == snapshot(&store, &fixture).await);
    let before = catalog(&fixture, &store).await;
    let session = store.session(&fixture).await;
    assert_marked(&fixture, &store, &session).await;
    drop(session);

    // A declared store that this run does not select is not reported as kept.
    let listed = run(vec![&named], true)
        .await
        .unwrap_or_else(|_| panic!("declared store listed"));
    assert!(listed.retained.is_empty() && listed.diagnostics.is_empty());

    let kept = run(Vec::new(), false)
        .await
        .unwrap_or_else(|_| panic!("undeclared store listed"));
    assert!(!kept.executed);
    let [retained_store, retained_named] = kept.retained.as_slice() else {
        panic!("expected the store and the connection to be kept")
    };
    assert_eq!(retained_store.connection, FunctionPlan::STORE);
    assert_eq!(retained_store.database, store.database);
    assert_eq!(retained_named.connection, named.name);
    assert!(kept.diagnostics.iter().any(|warning| {
        warning.code == "platform.provision.database-retained"
            && warning.path == "/store"
            && warning.message.starts_with(&format!(
                "the store is no longer declared. Its database {} and role {} are kept. \
                 Nothing was dropped.",
                quote(&store.database),
                quote(&store.role)
            ))
    }));
    assert!(before == catalog(&fixture, &store).await);
    named.cleanup(&fixture).await;
    store.cleanup(&fixture).await;
    fixture.cleanup().await;
}

// Compare the same names under the same administrator across two creations.
// Resolve membership IDs and omit the fresh object IDs and row versions.
async fn script_catalog(fixture: &Fixture, connection: &Connection) -> String {
    let session = connection.session(fixture).await;
    assert_marked(fixture, connection, &session).await;
    assert_permissions(fixture, connection, &session).await;
    session.text(
        "SELECT json_build_array( \
            to_jsonb(r) - 'oid', shobj_description(r.oid, 'pg_authid'), \
            to_jsonb(d) - 'oid' - 'datfrozenxid' - 'datminmxid', shobj_description(d.oid, 'pg_database'), \
            (SELECT json_agg(to_jsonb(n) - 'oid' ORDER BY n.nspname) FROM pg_namespace n \
              WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'), \
            (SELECT json_agg(json_build_array(pg_get_userbyid(m.roleid), pg_get_userbyid(m.member), \
                 pg_get_userbyid(m.grantor), m.admin_option, m.inherit_option, m.set_option) \
                 ORDER BY m.roleid, m.member, m.grantor) FROM pg_auth_members m \
              WHERE r.oid IN (m.roleid, m.member)), \
            (SELECT json_agg(json_build_array(s.setdatabase = d.oid, s.setrole = r.oid, s.setconfig) \
                 ORDER BY s.setdatabase, s.setrole) FROM pg_db_role_setting s \
              WHERE s.setrole = r.oid OR s.setdatabase = d.oid) \
         )::text FROM pg_roles r, pg_database d \
         WHERE r.rolname = current_user AND d.datname = current_database()"
    ).await
}

#[tokio::test]
async fn printed_function_script_gives_the_same_catalog() {
    let _serial = lock().await;
    let (fixture, records, reports) = provision_pair().await;
    let first = script_catalog(&fixture, &records).await;
    let second = script_catalog(&fixture, &reports).await;
    reports.cleanup(&fixture).await;
    records.cleanup(&fixture).await;

    let script = render_function_script(&service(&fixture), &[records.name, reports.name]);
    assert!(script.lines().any(|line| line == "\\set ON_ERROR_STOP on"));
    assert_clean(
        std::slice::from_ref(&script),
        &[records.password.clone(), reports.password.clone()],
    );
    run_script(&fixture, &script, |role| {
        if role == records.role {
            &records.password
        } else {
            assert_eq!(role, reports.role);
            &reports.password
        }
    })
    .await;
    assert!(first == script_catalog(&fixture, &records).await);
    assert!(second == script_catalog(&fixture, &reports).await);
    reports.cleanup(&fixture).await;
    records.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn wrong_ca_stops_before_any_statement() {
    // A well-formed, unrelated test root must reach certificate verification.
    const OTHER_CA: &[u8] = b"-----BEGIN CERTIFICATE-----
MIIBnzCCAUWgAwIBAgIUGSkZVSD93tTafMYk9zXkW+9N+VcwCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwaUmVnaXN0cnkgQWRhcHRlciBUZXN0IFJvb3QwHhcNMjYxMDMw
MDQ1NDIwWhcNMzYxMDI3MDQ1NDIwWjAlMSMwIQYDVQQDDBpSZWdpc3RyeSBBZGFw
dGVyIFRlc3QgUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIDV7zIjqChx
97aw2DaQUGi02tuThFuNl5IKP4RFr+5lxRclqsvlNfhU0Y4JnNLDuxdToqXgVKz6
DnA2hpkMqZyjUzBRMB0GA1UdDgQWBBSPV2C1/cYwPYf/YYcSqJMvbWT8OjAfBgNV
HSMEGDAWgBSPV2C1/cYwPYf/YYcSqJMvbWT8OjAPBgNVHRMBAf8EBTADAQH/MAoG
CCqGSM49BAMCA0gAMEUCIQDE6ceiEQLBfR3wcAbPoXkClwMWZCs+QRHpi9asKR6w
GwIgG/WsmuvsVVNeDynYVj92+B5SNtyVRK2+p3eo97VtmF0=
-----END CERTIFICATE-----
";
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let existing = Connection::new(&fixture, "records");
    let missing = Connection::new(&fixture, "reports");
    provision(&fixture, &[&existing]).await;
    let before = catalog(&fixture, &existing).await;
    let admin = admin_config(&fixture.admin_url(), Some(OTHER_CA)).expect("valid test root");
    let Err(failure) = execute_functions(
        &admin,
        &service(&fixture),
        &targets(&[&existing, &missing]),
        false,
    )
    .await
    else {
        panic!("unrelated CA accepted")
    };
    let error = failure.error;
    assert!(matches!(
        error,
        ProvisionError::AdminConnectFailed { sqlstate: None }
    ));
    assert!(!error.may_have_run_statements());
    assert!(before == catalog(&fixture, &existing).await);
    assert!(!fixture.role_exists(&missing.role).await);
    assert!(
        !fixture
            .server
            .superuser
            .flag(&format!(
                "SELECT EXISTS (SELECT FROM pg_database WHERE datname = {})",
                quote_literal(&missing.database)
            ))
            .await
    );
    existing.cleanup(&fixture).await;
    fixture.cleanup().await;
}

#[tokio::test]
async fn no_report_or_message_holds_the_admin_url_a_password_or_a_verifier() {
    let _serial = lock().await;
    let fixture = Fixture::new(NON_SUPERUSER_ADMIN).await;
    let mut connection = Connection::new(&fixture, "records");
    let mut secrets = vec![
        fixture.admin_url(),
        fixture.admin_name(),
        fixture.admin_password.clone(),
    ];
    let mut texts = vec![render_function_script(
        &service(&fixture),
        &[connection.name],
    )];
    // Exercise both CREATE ROLE and ALTER ROLE with distinct synthetic canaries.
    for step in ["role.function", "role.password"] {
        connection.password = random_hex(32);
        secrets.push(connection.password.clone());
        let credentials = targets(&[&connection]);
        texts.push(format!("{credentials:?}"));
        let report = execute_functions(&fixture.admin(), &service(&fixture), &credentials, false)
            .await
            .unwrap_or_else(|_| panic!("expected successful provisioning"));
        assert!(report.outcomes[0]
            .reached
            .iter()
            .any(|(name, _)| *name == step));
        texts.push(format!("{report:?}"));
        #[cfg(feature = "cli")]
        texts.push(serde_json::to_string(&report).expect("JSON report"));
        let verifier = fixture
            .server
            .superuser
            .text(&format!(
                "SELECT rolpassword FROM pg_authid WHERE rolname = {}",
                quote_literal(&connection.role)
            ))
            .await;
        assert!(verifier.starts_with("SCRAM-SHA-256$"));
        secrets.push(verifier);
    }
    let retained = try_provision(&fixture, &[])
        .await
        .expect("retention report");
    assert_retained(&retained, &[&connection]);
    texts.push(format!("{retained:?}"));
    #[cfg(feature = "cli")]
    texts.push(serde_json::to_string(&retained).expect("JSON report"));

    let wrong = random_hex(32);
    let mut url = super::Url::parse(&fixture.admin_url()).expect("test URL");
    url.set_password(Some(&wrong)).unwrap();
    secrets.extend([wrong, url.to_string()]);
    let admin = admin_config(url.as_str(), Some(&fixture.server.ca)).expect("test admin");
    let Err(failure) =
        execute_functions(&admin, &service(&fixture), &targets(&[&connection]), false).await
    else {
        panic!("wrong administrator password accepted")
    };
    let error = failure.error;
    assert!(
        matches!(&error, ProvisionError::AdminConnectFailed { sqlstate: Some(state) } if state == "28P01")
    );
    texts.extend(renderings(&error));

    let refused = Fixture::new("CREATEDB").await;
    let other = Connection::new(&refused, "records");
    secrets.extend([
        refused.admin_url(),
        refused.admin_name(),
        refused.admin_password.clone(),
        other.password.clone(),
    ]);
    let Err(failure) = try_provision(&refused, &[&other]).await else {
        panic!("expected missing CREATEROLE")
    };
    texts.push(format!("{failure:?}"));
    let error = failure.error;
    assert_eq!(error.code(), "platform.provision.statement-needs-privilege");
    assert_eq!(error.step(), Some("role.function"));
    texts.extend(renderings(&error));
    assert_clean(&texts, &secrets);
    refused.cleanup().await;
    connection.cleanup(&fixture).await;
    fixture.cleanup().await;
}
