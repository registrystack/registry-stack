// SPDX-License-Identifier: Apache-2.0
//! The routes of the one file a review result may name.
use super::*;
use crate::{NewReviewFile, OpenedFile};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::HeaderName;
use registry_casework_core::{
    ContentDigest, ReviewTaskFile, CONTENT_DIGEST_HEADER, MAXIMUM_RESULT_FILE_BYTES,
};

/// The routes of a review task's file. They stand apart because an upload is
/// larger than any other request body, and one path cannot have two limits.
pub(super) fn upload_edge(state: HttpState, recorder: Arc<RefusalRecorder>) -> Router<HttpState> {
    let router = Router::new()
        .route(
            "/v1/review-tasks/{task_id}/file",
            get(get_review_task_file)
                .put(put_review_task_file)
                .delete(delete_review_task_file),
        )
        .route(
            "/v1/review-tasks/{task_id}/file/content",
            get(open_review_task_file),
        )
        .route(
            "/v1/review-tasks/{task_id}/context/file",
            get(open_review_task_context_file),
        );
    bounded_contract_edge(
        router,
        HttpContract::Casework,
        Some(state),
        recorder,
        usize::try_from(MAXIMUM_RESULT_FILE_BYTES).expect("the file limit fits a size"),
    )
}

async fn get_review_task_file(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<Json<ReviewTaskFile>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .review_task_file(&actor, task_id, source_profile_id)
            .await?,
    ))
}

async fn put_review_task_file(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
    content: axum::body::Body,
) -> Result<Json<ReviewTaskFile>, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let new = new_file(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    Ok(Json(
        state
            .service
            .attach_review_file(&actor, task_id, source_profile_id, &new, content)
            .await?,
    ))
}

async fn delete_review_task_file(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<StatusCode, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    state
        .service
        .remove_review_file(&actor, task_id, source_profile_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn open_review_task_file(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<Response, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    let file = state
        .service
        .open_review_task_file(&actor, task_id, source_profile_id)
        .await?;
    Ok(file_response(file))
}

async fn open_review_task_context_file(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(task_id): Path<Uuid>,
) -> Result<Response, HttpError> {
    let source_profile_id = source_profile_optional(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    let file = state
        .service
        .open_review_task_context_file(&actor, task_id, source_profile_id)
        .await?;
    Ok(file_response(file))
}

pub(super) async fn open_review_result_file(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path(request_id): Path<Uuid>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEW_ROLES).await?;
    let file = state
        .service
        .open_review_result_file(&actor, request_id)
        .await?;
    Ok(file_response(file))
}

/// Read what the caller says about the file before any of it is read.
fn new_file(headers: &HeaderMap) -> Result<NewReviewFile, HttpError> {
    let digest = one_header(headers, &HeaderName::from_static(CONTENT_DIGEST_HEADER))?;
    let length = one_header(headers, &CONTENT_LENGTH)?;
    Ok(NewReviewFile {
        media_type: one_header(headers, &CONTENT_TYPE)?.to_owned(),
        length: length
            .parse()
            .ok()
            .filter(|length| *length > 0)
            .ok_or(HttpError::Invalid)?,
        digest: ContentDigest::parse(digest).map_err(|_| HttpError::Invalid)?,
    })
}

fn one_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<&'a str, HttpError> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().map_err(|_| HttpError::Invalid),
        _ => Err(HttpError::Invalid),
    }
}

/// The file as a download. It never names a file name, and a browser saves it
/// instead of rendering what a person uploaded.
fn file_response(file: OpenedFile) -> Response {
    let headers = [
        (CONTENT_TYPE, file.media_type.clone()),
        (CONTENT_LENGTH, file.length().to_string()),
        (CONTENT_DISPOSITION, "attachment".to_owned()),
    ];
    (headers, file.into_body()).into_response()
}
