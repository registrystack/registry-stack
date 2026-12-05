// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use registry_platform_ratelimit::token_bucket::{TokenBucketConfig, TokenBucketLimiter};
use tokio::sync::OnceCell;

use super::{digest, PassHolder, PassTable, State};
use crate::{config::RateLimitConfig, public::App};

pub(crate) type ServiceCharge = std::sync::OnceLock<Arc<OnceCell<()>>>;

pub(crate) enum ServiceChargeError {
    Ended,
    Unavailable,
    Limited(u64),
}

impl PassTable {
    pub(crate) fn with_service_rate(mut self, rate: RateLimitConfig) -> Self {
        self.service_rate = Some(
            TokenBucketLimiter::new(TokenBucketConfig {
                requests_per_minute: rate.requests_per_minute.get(),
                burst: rate.burst.get(),
            })
            .expect("the service call limit has a positive rate and burst"),
        );
        self
    }

    /// A page call pays once even if its first swaps arrive concurrently.
    /// A refused charge leaves the pass eligible to try again.
    pub(crate) async fn charge_service_call(&self, pass: &str) -> Result<(), ServiceChargeError> {
        let (principal, charged) = {
            let inner = self.inner();
            let held = inner
                .grants
                .get(&digest(pass))
                .filter(|held| {
                    matches!(held.state, State::Live) && held.grant.deadline > self.now()
                })
                .ok_or(ServiceChargeError::Ended)?;
            let PassHolder::Person { principal, .. } = &held.grant.holder else {
                return Ok(());
            };
            (
                principal.clone(),
                held.service_charge.get_or_init(Arc::default).clone(),
            )
        };
        let limiter = self
            .service_rate
            .as_ref()
            .ok_or(ServiceChargeError::Unavailable)?;
        charged
            .get_or_try_init(|| async {
                App::<()>::admit(limiter, &principal)
                    .await
                    .map_err(|retry| {
                        let seconds = retry.as_secs() + u64::from(retry.subsec_nanos() > 0);
                        ServiceChargeError::Limited(seconds)
                    })
            })
            .await
            .map(|_| ())
    }
}
