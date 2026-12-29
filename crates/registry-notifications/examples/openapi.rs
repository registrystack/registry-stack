// SPDX-License-Identifier: Apache-2.0

//! Write the Notifications OpenAPI document.

#[cfg(feature = "schema")]
fn main() -> std::process::ExitCode {
    registry_notifications::schema::write_documents(
        "openapi",
        registry_notifications::schema::openapi_documents,
    )
}

#[cfg(not(feature = "schema"))]
fn main() -> std::process::ExitCode {
    eprintln!("openapi requires the schema feature");
    std::process::ExitCode::from(2)
}
