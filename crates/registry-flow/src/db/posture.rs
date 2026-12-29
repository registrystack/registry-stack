// SPDX-License-Identifier: Apache-2.0

use super::{Database, Error, Posture, Result};
use tokio_postgres::{GenericClient, Transaction};
use uuid::Uuid;

#[derive(Clone)]
pub(super) struct Production {
    pub runtime_role: String,
    migration: bool,
}

fn ordinary_name(role: &str) -> bool {
    let name = role.to_ascii_lowercase();
    !name.is_empty()
        && name.len() <= 63
        && !name.starts_with("pg_")
        && !matches!(
            name.as_str(),
            "public" | "none" | "current_user" | "current_role" | "session_user"
        )
}

impl Database {
    /// Production uses the owner only to migrate and apply an approved plan.
    /// Workers, adapters and planning always use the runtime connection.
    pub fn with_posture(
        mut self,
        posture: Posture,
        runtime_role: &str,
        migration: bool,
    ) -> Result<Self> {
        self.production = match posture {
            Posture::Development if self.login == runtime_role => None,
            Posture::Production
                if ordinary_name(runtime_role)
                    && !runtime_role.eq_ignore_ascii_case("postgres")
                    && ordinary_name(&self.login)
                    && (self.login != runtime_role) == migration =>
            {
                Some(Production {
                    runtime_role: runtime_role.to_owned(),
                    migration,
                })
            }
            _ => return Err(Error::Denied),
        };
        Ok(self)
    }

    pub fn posture(&self) -> Posture {
        if self.production.is_some() {
            Posture::Production
        } else {
            Posture::Development
        }
    }

    pub(super) fn require_connection(&self, migration: bool) -> Result<()> {
        if self
            .production
            .as_ref()
            .is_some_and(|p| p.migration != migration)
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub(super) fn runtime_role(&self) -> &str {
        self.production
            .as_ref()
            .map_or(&self.login, |p| &p.runtime_role)
    }

    pub(super) async fn ledger(&self, client: &impl GenericClient) -> Result<Uuid> {
        let row = client
            .query_opt(
                "SELECT ledger_id FROM registry_flow.flow_ledger
             WHERE posture=$1 AND runtime_role IS NOT DISTINCT FROM $2::text
               AND current_user=$3 AND current_user=session_user
               AND NOT EXISTS (SELECT 1 FROM registry_flow.flow_activations a
                 WHERE a.posture<>$1 OR a.runtime_role<>$4 OR a.role_mode<>$5)",
                &[
                    &self.posture().as_str(),
                    &self.production.as_ref().map(|p| &p.runtime_role),
                    &self.login,
                    &self.runtime_role(),
                    &self.role_mode().as_str(),
                ],
            )
            .await?
            .ok_or(Error::Incompatible)?;
        Ok(row.get(0))
    }

    pub(super) fn role_mode(&self) -> registry_platform_activation::RoleMode {
        if self.production.is_some() {
            registry_platform_activation::RoleMode::Split
        } else {
            registry_platform_activation::RoleMode::Single
        }
    }

    // Validate ownership before any schema change, including Duroxide's
    // independent migration transaction. Neither driver may use SET ROLE.
    pub(super) async fn check_roles(&self, client: &impl GenericClient) -> Result<()> {
        let Some(production) = &self.production else {
            let owned: bool = client
                .query_one(
                    "SELECT count(*)=2 FROM pg_namespace
                 WHERE nspname IN ('registry_flow','registry_flow_engine')
                   AND pg_has_role(nspowner,'USAGE') AND has_schema_privilege(oid,'USAGE')",
                    &[],
                )
                .await?
                .get(0);
            if !owned {
                return Err(Error::Denied);
            }
            return Ok(());
        };
        let row = client.query_opt(
            "SELECT 1 FROM pg_roles r, pg_roles m
             WHERE r.rolname=$1 AND m.oid=(SELECT nspowner FROM pg_namespace WHERE nspname='registry_flow')
               AND current_user=session_user AND current_user=$2
               AND current_user=CASE WHEN $3 THEN m.rolname ELSE r.rolname END
               AND r.oid<>m.oid AND r.rolcanlogin AND m.rolcanlogin
               AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
                        OR m.rolsuper OR m.rolbypassrls OR m.rolcreaterole OR m.rolcreatedb OR m.rolreplication)
               AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=r.oid)
               AND NOT has_database_privilege(r.oid,current_database(),'CREATE')
               AND (SELECT count(*) FROM pg_namespace n
                    WHERE n.nspname IN ('registry_flow','registry_flow_engine') AND n.nspowner=m.oid
                      AND NOT has_schema_privilege(r.oid,n.oid,'CREATE')
                      AND NOT EXISTS (SELECT 1 FROM pg_class c WHERE c.relnamespace=n.oid AND c.relowner<>m.oid)
                      AND NOT EXISTS (SELECT 1 FROM pg_proc p WHERE p.pronamespace=n.oid
                                      AND (p.proowner<>m.oid OR p.prosecdef)))=2",
            &[&production.runtime_role, &self.login, &production.migration],
        ).await?;
        row.ok_or(Error::Denied)?;
        // Planning and serving must refuse the same indirect authority as
        // activation, including trigger grants on future migration tables.
        let role = production
            .migration
            .then_some(production.runtime_role.as_str());
        if !registry_platform_activation::stray_authority(client, &super::layout(), role)
            .await
            .map_err(super::activation_unavailable)?
            .is_empty()
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub(super) async fn grant_runtime(&self, tx: &Transaction<'_>) -> Result<()> {
        let Some(production) = &self.production else {
            return Ok(());
        };
        let role: String = tx
            .query_one("SELECT quote_ident($1)", &[&production.runtime_role])
            .await?
            .get(0);
        let mut grants = format!(
            "GRANT USAGE ON SCHEMA registry_flow, registry_flow_engine TO {role};
             GRANT USAGE ON ALL SEQUENCES IN SCHEMA registry_flow_engine TO {role};
             REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA registry_flow_engine FROM PUBLIC;
             GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA registry_flow_engine TO {role};
             REVOKE EXECUTE ON FUNCTION registry_flow_engine.cleanup_schema() FROM {role};"
        );
        for row in tx
            .query(include_str!("privileges.sql"), &[&production.runtime_role])
            .await?
        {
            grants.push_str(row.get(0));
        }
        tx.batch_execute(&grants).await?;
        self.check_grants(tx).await
    }

    pub(super) async fn check_grants(&self, client: &impl GenericClient) -> Result<()> {
        let Some(production) = &self.production else {
            return Ok(());
        };
        let role = &production.runtime_role;
        let granted: bool = client.query_one(
            "SELECT has_schema_privilege($1::text,'registry_flow','USAGE')
                AND has_schema_privilege($1::text,'registry_flow_engine','USAGE')
                AND NOT EXISTS (SELECT 1 FROM pg_class WHERE relnamespace='registry_flow_engine'::regnamespace
                    AND relkind='S' AND (NOT has_sequence_privilege($1::text,oid,'USAGE')
                                         OR has_sequence_privilege($1::text,oid,'UPDATE')))
                AND NOT EXISTS (SELECT 1 FROM pg_proc WHERE pronamespace='registry_flow_engine'::regnamespace
                    AND has_function_privilege($1::text,oid,'EXECUTE')=(proname='cleanup_schema'))",
            &[role],
        ).await?.get(0);
        if !granted
            || client
                .query(include_str!("privileges.sql"), &[role])
                .await?
                .iter()
                .any(|row| !row.get::<_, bool>(1))
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn production_requires_separate_named_logins() {
        let db = Database::local("postgres://flow_owner@127.0.0.1/flow")
            .await
            .unwrap();
        for role in [
            "flow_owner",
            "PUBLIC",
            "pg_write_all_data",
            "current_role",
            "postgres",
        ] {
            assert!(matches!(
                db.clone().with_posture(Posture::Production, role, true),
                Err(Error::Denied)
            ));
        }
        assert!(matches!(
            db.with_posture(Posture::Production, "flow_worker", false),
            Err(Error::Denied)
        ));
    }
}
