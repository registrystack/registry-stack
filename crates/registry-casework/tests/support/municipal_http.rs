// SPDX-License-Identifier: Apache-2.0
//! Keep all signed project dependencies, including producer and team identities.
//! The disposable issuer serves its own test keys under the configured claims.
use super::*;

pub(super) const ISSUER: &str = "https://identity.municipal.example.test";
pub(super) const MUNICIPAL: &str = "urn:example:municipal";

pub(super) fn bearer(
    idp: &MockIdp,
    client_id: &str,
    identity: &str,
    kind: &str,
    scope: &str,
    audience: &str,
) -> BearerToken {
    BearerToken::new(idp.mint_token(json!({
        "iss": ISSUER, "azp": client_id, "aud": audience, "sub": identity, "scope": scope,
        "registry_actor_kind": kind
    })))
    .unwrap()
}

pub(super) async fn municipal_router(
    idp: &MockIdp,
    project: &CaseworkProject,
) -> (axum::Router, tokio_postgres::Client) {
    let (_, service, _, _, _, _, db) = app_with_project(idp, project.clone()).await;
    let mut clients = vec![project.trusted_producers[0].subject.clone()];
    for team in &project.teams {
        clients.push(team.id.clone());
        db.execute(
            "INSERT INTO casework_teams(team_id,revision) VALUES($1,1)",
            &[&team.id],
        )
        .await
        .unwrap();
        for queue in &team.serves {
            db.execute(
                "INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES($1,$2,1)",
                &[queue, &team.id],
            )
            .await
            .unwrap();
        }
        db.execute(
            "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
                VALUES($1,$2,'officer','staff'),($1,$2,'initiator','staff')",
            &[&team.id, &ISSUER],
        )
        .await
        .unwrap();
    }
    let mut issuer = issuer_verifier("municipal", idp, false);
    issuer.verifier = oidc_verifier_config(ISSUER.to_owned(), vec![MUNICIPAL.to_owned()])
        .with_allowed_clients(clients);
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service: CaseworkService::new(service.store().clone(), project.clone(), []).unwrap(),
        authenticator: Arc::new(CaseworkAuthenticator::new(project, vec![issuer]).unwrap()),
        project: Arc::new(project.clone()),
    });
    (app, db)
}
