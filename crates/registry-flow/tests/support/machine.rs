// SPDX-License-Identifier: Apache-2.0
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64, Engine};
use registry_platform_crypto::{sign, PrivateJwk};
use reqwest::Client;
use serde_json::{json, Value};
use std::{
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub fn access(key: &PrivateJwk, scope: &str) -> String {
    access_with(key, scope, json!({}))
}

pub fn access_with(key: &PrivateJwk, scope: &str, overrides: Value) -> String {
    let now = chrono::Utc::now().timestamp();
    let part = |v: Value| BASE64.encode(v.to_string());
    let header = part(json!({"alg":"ES256","typ":"at+jwt","kid":key.kid}));
    let mut claims = json!({"iss":"https://issuer.example/flow","aud":"registry-flow","sub":"counter",
        "client_id":"counter","scope":scope,"iat":now,"exp":now+120,"jti":uuid::Uuid::new_v4(),"registry_actor_kind":"service"});
    claims
        .as_object_mut()
        .unwrap()
        .extend(overrides.as_object().unwrap().clone());
    // An override with null leaves the claim out.
    claims.as_object_mut().unwrap().retain(|_, v| !v.is_null());
    let claims = part(claims);
    let input = format!("{header}.{claims}");
    let signature = BASE64.encode(sign(input.as_bytes(), key).unwrap());
    format!("{input}.{signature}")
}
pub struct Service(pub Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub async fn start(mut cmd: Command, url: &str, client: &Client) -> Service {
    let mut child = Service(cmd.arg("serve").stdout(Stdio::null()).spawn().unwrap());
    let now = Instant::now();
    loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "Flow exited during startup"
        );
        if let Ok(resp) = client.get(url).send().await {
            assert_eq!(resp.status(), 401);
            return child;
        }
        assert!(now.elapsed() < Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
