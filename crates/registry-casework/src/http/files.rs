// SPDX-License-Identifier: Apache-2.0
//! The routes of the files a review result may name.
use super::*;
use crate::{NewReviewFile, OpenedFile};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::HeaderName;
use registry_casework_core::{
    ContentDigest, ReviewFileSlot, ReviewTaskFile, CONTENT_DIGEST_HEADER, FILE_FIELD_HEADER,
    FILE_INDEX_HEADER, FILE_VERSION_HEADER, MAXIMUM_RESULT_FILE_BYTES,
};

/// The routes of a review task's file. They stand apart because an upload is
/// larger than any other request body, and one path cannot have two limits.
pub(super) fn upload_edge(state: HttpState, recorder: Arc<RefusalRecorder>) -> Router<HttpState> {
    let router = Router::new()
        .route(
            "/v1/review-tasks/{task_id}/follow-ups/{followup_id}/file",
            get(open_supplement),
        )
        .route(
            "/v1/review-requests/{request_id}/follow-ups/{followup_id}/file",
            axum::routing::put(put_supplement),
        )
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

async fn put_supplement(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path((request, id)): Path<(Uuid, Uuid)>,
    content: axum::body::Body,
) -> Result<Json<ReviewTaskFile>, HttpError> {
    reject_source_profile(&headers)?;
    if version(&headers)?.is_some() {
        return Err(HttpError::Invalid);
    }
    let new = new_file(&headers)?;
    let (actor, _) = authenticate_with_fit(
        &state,
        &headers,
        profile.as_deref(),
        REVIEW_ROLES,
        crate::auth::RequesterFit::TrustedProducerOrInitiator,
    )
    .await?;
    Ok(Json(
        state
            .service
            .attach_supplement(&actor, request, id, &new, content)
            .await?,
    ))
}
async fn open_supplement(
    RequestState(state): RequestState,
    headers: HeaderMap,
    OptionalAccessProfile(profile): OptionalAccessProfile,
    Path((task, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, HttpError> {
    reject_source_profile(&headers)?;
    let (actor, _) = authenticate(&state, &headers, profile.as_deref(), REVIEWER_ROLES).await?;
    let version = version(&headers)?.ok_or(HttpError::Invalid)?;
    Ok(file_response(
        state
            .service
            .open_supplement(&actor, task, id, version)
            .await?,
    ))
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
            .review_task_file_at(&actor, task_id, source_profile_id, slot(&headers)?.as_ref())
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
            .attach_review_file_at(
                &actor,
                task_id,
                source_profile_id,
                &new,
                content,
                slot(&headers)?.as_ref(),
            )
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
        .remove_review_file_at(&actor, task_id, source_profile_id, slot(&headers)?.as_ref())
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
        .open_review_task_file_at(&actor, task_id, source_profile_id, version(&headers)?)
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
        .open_review_task_context_file_at(&actor, task_id, source_profile_id, version(&headers)?)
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
        .open_review_result_file_at(&actor, request_id, version(&headers)?)
        .await?;
    Ok(file_response(file))
}

fn slot(headers: &HeaderMap) -> Result<Option<ReviewFileSlot>, HttpError> {
    if headers.contains_key(FILE_VERSION_HEADER) {
        return Err(HttpError::Invalid);
    }
    if !headers.contains_key(FILE_FIELD_HEADER) && !headers.contains_key(FILE_INDEX_HEADER) {
        return Ok(None);
    }
    let field = one_header(headers, &HeaderName::from_static(FILE_FIELD_HEADER))?;
    if !registry_casework_core::valid_slot_name(field) {
        return Err(HttpError::Invalid);
    }
    let index = one_header(headers, &HeaderName::from_static(FILE_INDEX_HEADER))?;
    let index = index
        .parse::<u32>()
        .ok()
        .filter(|n| n.to_string() == index)
        .ok_or(HttpError::Invalid)?;
    Ok(Some(ReviewFileSlot {
        field: registry_platform_yaml::ExternalId::new(field)
            .map_err(|_invalid_file_field| HttpError::Invalid)?,
        index: registry_platform_yaml::BoundedU32::new(index)
            .map_err(|_index_out_of_bounds| HttpError::Invalid)?,
    }))
}

fn version(headers: &HeaderMap) -> Result<Option<Uuid>, HttpError> {
    if headers.contains_key(FILE_FIELD_HEADER) || headers.contains_key(FILE_INDEX_HEADER) {
        return Err(HttpError::Invalid);
    }
    if !headers.contains_key(FILE_VERSION_HEADER) {
        return Ok(None);
    }
    let raw = one_header(headers, &HeaderName::from_static(FILE_VERSION_HEADER))?;
    Uuid::parse_str(raw)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == raw)
        .map(Some)
        .ok_or(HttpError::Invalid)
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
