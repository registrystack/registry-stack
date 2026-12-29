//! Golden and determinism acceptance tests for the three coequal example
//! bundles, and the sealed variant of the `sealed-notice` test bundle's
//! notice. The pinned hashes live in `products/document-generation/golden.json`; the
//! two-OS CI job re-runs this file so a byte difference anywhere — Typst
//! pin, lockfile (including the deflate stack), bundle content — is a
//! reviewed diff, never a silent pass.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{TimeZone, Utc};
use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crate sits at crates/registry-document-generation")
        .to_path_buf()
}

fn physical_tempdir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().canonicalize().expect("physical tempdir path");
    (dir, path)
}

struct Case {
    name: &'static str,
    bundle: PathBuf,
    document: &'static str,
    locale: Option<&'static str>,
    asset: Option<(&'static str, PathBuf)>,
}

fn cases() -> Vec<Case> {
    let root = repo_root().join("products/document-generation/bundles");
    vec![
        Case {
            name: "receipt",
            bundle: root.join("receipt"),
            document: "receipt",
            locale: None,
            asset: None,
        },
        Case {
            name: "certificate",
            bundle: root.join("certificate"),
            document: "certificate",
            locale: None,
            asset: None,
        },
        Case {
            name: "card",
            bundle: root.join("card"),
            document: "beneficiary-card",
            locale: Some("ar"),
            asset: Some(("photo", root.join("card/fixtures/photo.b64"))),
        },
    ]
}

fn golden() -> Value {
    let path = repo_root().join("products/document-generation/golden.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("golden.json readable"))
        .expect("golden.json valid")
}

fn issued_at() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 9, 16, 10, 32, 0).unwrap()
}

fn load_package(root: &Path) -> registry_document_generation::Bundle {
    let verified = registry_platform_config::package::verify_package(
        root,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .expect("shared package envelope");
    registry_document_generation::Bundle::load_package(root, &verified)
        .expect("bound package bytes")
}

fn render_case(case: &Case) -> registry_document_generation::Rendered {
    let bundle = load_package(&case.bundle);
    let document = bundle.document(case.document).expect("document");
    let data: Value = serde_json::from_str(
        &std::fs::read_to_string(case.bundle.join("fixtures/data.json")).expect("fixture"),
    )
    .expect("fixture json");
    let mut assets = BTreeMap::new();
    if let Some((name, path)) = &case.asset {
        assets.insert(
            (*name).to_owned(),
            std::fs::read_to_string(path)
                .expect("asset b64")
                .trim()
                .to_owned(),
        );
    }
    let request = registry_document_generation::RenderRequest {
        locale: case.locale.map(str::to_owned),
        data,
        assets,
        issued_at: issued_at(),
    };
    registry_document_generation::render(&bundle, document, &request, false).expect("render")
}

#[test]
fn golden_hashes_match() {
    let golden = golden();
    for case in cases() {
        let rendered = render_case(&case);
        let pinned = &golden["documents"][case.name];
        assert_eq!(
            rendered.pdf_sha256,
            pinned["pdfSha256"].as_str().expect("pinned pdf hash"),
            "golden PDF hash drifted for {} — a byte change happened somewhere; review it",
            case.name
        );
        assert_eq!(
            rendered.data_sha256,
            pinned["dataSha256"].as_str().expect("pinned data hash"),
            "golden envelope hash drifted for {}",
            case.name
        );
        assert_eq!(
            rendered.bundle_hash,
            pinned["bundleHash"].as_str().expect("pinned package hash"),
            "golden package hash drifted for {}",
            case.name
        );
        assert!(
            rendered.warnings.is_empty(),
            "{} rendered with warnings: {:?}",
            case.name,
            rendered.warnings
        );
        // Closure drift gate: the pinned file closure must match exactly,
        // and every file it names must be governed by the package envelope
        // (bundle files by their virtual path, package files by their
        // packages/… spelling).
        let pinned_deps: Option<Vec<String>> = pinned["deps"].as_array().map(|deps| {
            deps.iter()
                .map(|d| d.as_str().expect("dep string").to_owned())
                .collect()
        });
        assert_eq!(
            pinned_deps,
            Some(rendered.deps.clone()),
            "{} file closure drifted from the pinned closure — the template reads a \
             different file set than the reviewed one",
            case.name
        );
        let governed = package_files(&case.bundle);
        for dep in &rendered.deps {
            // Virtual request assets are scoped to the request and covered
            // by dataSha256, not by the bundle's manifest.
            if dep.starts_with("assets/") {
                continue;
            }
            let governed_name = match dep.strip_prefix('@') {
                // '@ns/name:ver/rest' -> 'packages/ns/name/ver/rest'
                Some(package) => {
                    let mut parts = package.splitn(3, '/');
                    let ns = parts.next().expect("package namespace");
                    let name_ver = parts.next().expect("package name:ver");
                    let rest = parts.next().expect("package path");
                    let (name, version) =
                        name_ver.rsplit_once(':').expect("package name and version");
                    format!("packages/{ns}/{name}/{version}/{rest}")
                }
                None => dep.clone(),
            };
            assert!(
                governed.contains(&governed_name),
                "{} closure reads {}, which the package does not govern",
                case.name,
                governed_name
            );
        }
    }
}

/// The paths governed by the shared package envelope.
fn package_files(bundle: &Path) -> std::collections::BTreeSet<String> {
    registry_platform_config::package::verify_package(
        bundle,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .expect("example package verifies")
    .files()
    .map(str::to_owned)
    .collect()
}

/// The sealed variant of a template: the `sealed-notice` fixture's `notice`
/// rendered with the pinned `signing` member, as the seal route's worker
/// renders the first revision it signs and as `compile --preview-seal`
/// renders it with no signature. Returns the pin, the sealed variant and
/// the plain render of the same data.
fn sealed_preview() -> (
    Value,
    registry_document_generation::Rendered,
    registry_document_generation::Rendered,
) {
    let pinned = golden()["sealedPreview"].clone();
    let bundle = registry_document_generation::Bundle::load(
        &repo_root().join(pinned["bundle"].as_str().expect("pinned bundle path")),
    )
    .expect("the sealed-notice fixture loads");
    let (id, _) = pinned["document"]
        .as_str()
        .and_then(|document| document.split_once(" v"))
        .expect("pinned document as `<id> v<version>`");
    let document = bundle.document(id).expect("pinned document type").clone();
    assert_eq!(
        format!("{} v{}", document.spec.id, document.spec.version),
        pinned["document"].as_str().unwrap()
    );
    let request = registry_document_generation::RenderRequest {
        locale: None,
        data: pinned["data"].clone(),
        assets: BTreeMap::new(),
        issued_at: issued_at(),
    };
    let signing: registry_document_generation::envelope::SigningPayload =
        serde_json::from_value(pinned["signing"].clone()).expect("pinned signing member");
    let sealed = registry_document_generation::render::render_for_sealing(
        &bundle,
        &document,
        &request,
        &signing,
        false,
        registry_document_generation::DEFAULT_MAX_OUTPUT_BYTES,
    )
    .expect("the sealed variant renders");
    let plain =
        registry_document_generation::render(&bundle, &document, &request, false).expect("render");
    (pinned, sealed, plain)
}

#[test]
fn the_sealed_variant_golden_matches() {
    let (pinned, sealed, plain) = sealed_preview();
    assert_eq!(
        sealed.pdf_sha256,
        pinned["pdfSha256"].as_str().expect("pinned pdf hash"),
        "golden PDF hash drifted for the sealed variant; review it"
    );
    assert_eq!(
        sealed.data_sha256,
        pinned["dataSha256"].as_str().expect("pinned data hash"),
        "golden envelope hash drifted for the sealed variant"
    );
    assert!(sealed.warnings.is_empty(), "{:?}", sealed.warnings);
    assert_ne!(
        sealed.pdf_sha256, plain.pdf_sha256,
        "the template prints its seal block only in the sealed variant"
    );
}

#[test]
fn rendering_is_deterministic_across_fresh_worlds_and_processes() {
    // Twice in-process (fresh world and library per render by construction),
    // plus the hash equality across separate CLI processes is enforced by
    // the pinned golden hashes, which the render-golden workflow compares on
    // two operating systems.
    for case in cases() {
        let first = render_case(&case);
        let second = render_case(&case);
        assert_eq!(
            first.pdf, second.pdf,
            "{} bytes must be identical",
            case.name
        );
    }
}

#[test]
fn injected_bytes_are_the_hashed_canonical_bytes() {
    for case in cases() {
        let rendered = render_case(&case);
        let envelope: Value =
            serde_json::from_slice(&rendered.envelope_bytes).expect("envelope json");
        let recanonicalized = registry_document_generation::envelope::canonical_bytes(&envelope)
            .expect("recanonicalize");
        assert_eq!(
            rendered.envelope_bytes, recanonicalized,
            "{} envelope must be exactly RFC 8785 canonical",
            case.name
        );
        assert_eq!(
            rendered.data_sha256,
            registry_document_generation::hash::sha256_hex(&rendered.envelope_bytes),
            "{} dataSha256 must hash the injected bytes",
            case.name
        );
        let text = String::from_utf8(rendered.envelope_bytes).unwrap();
        assert!(
            !text.contains("renderer"),
            "no renderer version in envelope"
        );
        assert!(!text.contains("typst"), "no typst version in envelope");
    }
}

#[test]
fn pdf_bytes_carry_no_renderer_version() {
    // The renderer version appears nowhere in the envelope or
    // the PDF bytes. The /Creator and XMP CreatorTool strings are fixed and
    // version-free, so a Typst pin bump changes bytes only when layout
    // changes.
    for case in cases() {
        let rendered = render_case(&case);
        let haystack = String::from_utf8_lossy(&rendered.pdf);
        assert!(
            !haystack.contains("Typst 0"),
            "{}: the Typst version leaked into the PDF bytes",
            case.name
        );
        assert!(
            haystack.contains("registry-render"),
            "{}: the fixed creator string is missing from the PDF metadata",
            case.name
        );
    }
}

#[test]
fn issued_at_changes_bytes_and_is_the_only_knob() {
    let case = cases().into_iter().find(|c| c.name == "receipt").unwrap();
    let bundle = load_package(&case.bundle);
    let document = bundle.document("receipt").unwrap().clone();
    let data: Value = serde_json::from_str(
        &std::fs::read_to_string(case.bundle.join("fixtures/data.json")).unwrap(),
    )
    .unwrap();
    let later = registry_document_generation::RenderRequest {
        locale: None,
        data: data.clone(),
        assets: BTreeMap::new(),
        issued_at: issued_at() + chrono::Duration::seconds(3600),
    };
    let rendered =
        registry_document_generation::render(&bundle, &document, &later, false).expect("render");
    let baseline = render_case(&case);
    assert_ne!(
        rendered.pdf_sha256, baseline.pdf_sha256,
        "a different issuance time must produce different bytes"
    );
}

#[test]
fn tampered_package_is_refused() {
    let case = cases().into_iter().find(|c| c.name == "receipt").unwrap();
    let (_copy, copy) = physical_tempdir();
    copy_bundle(&case.bundle, &copy);
    // Tamper with a governed file after packaging.
    let labels = copy.join("labels/ar.yaml");
    let mut text = std::fs::read_to_string(&labels).unwrap();
    text.push_str("extra: tampered\n");
    std::fs::write(&labels, text).unwrap();
    let problem = registry_platform_config::package::verify_package(
        &copy,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .expect_err("tampered package must be refused");
    assert!(problem.to_string().contains("labels/ar.yaml"), "{problem}");
}

#[test]
fn verified_template_and_typst_package_bytes_are_bound_to_the_loaded_snapshot() {
    let (_dir, root) = physical_tempdir();
    let bundle_dir = root.join("source");
    std::fs::create_dir(&bundle_dir).unwrap();
    for sub in ["templates", "packages/preview/notice/0.1.0/src"] {
        std::fs::create_dir_all(bundle_dir.join(sub)).unwrap();
    }
    std::fs::write(
        bundle_dir.join("document-generation.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: notice\n    version: 1\n    entryFile: templates/notice.typ\n",
    )
    .unwrap();
    let template = "#import \"@preview/notice:0.1.0\": message\n#message #read(\"value.txt\")\n";
    let package = "#let message = [verified content]\n";
    std::fs::write(bundle_dir.join("templates/notice.typ"), template).unwrap();
    let file_path = bundle_dir.join("templates/value.txt");
    std::fs::write(&file_path, "verified file content\n").unwrap();
    std::fs::write(
        bundle_dir.join("packages/preview/notice/0.1.0/typst.toml"),
        "[package]\nname = \"notice\"\nversion = \"0.1.0\"\nentrypoint = \"src/lib.typ\"\n",
    )
    .unwrap();
    let package_path = bundle_dir.join("packages/preview/notice/0.1.0/src/lib.typ");
    std::fs::write(&package_path, package).unwrap();

    registry_document_generation::Bundle::load(&bundle_dir).expect("authored bundle");
    let package_dir = root.join("package");
    copy_bundle(&bundle_dir, &package_dir);
    registry_platform_config::package::write_sum_file(
        &package_dir,
        None,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .expect("package writes");
    let bundle = load_package(&package_dir);
    let document = bundle.document("notice").unwrap().clone();
    let request = registry_document_generation::RenderRequest {
        locale: None,
        data: serde_json::json!({}),
        assets: BTreeMap::new(),
        issued_at: issued_at(),
    };
    let baseline =
        registry_document_generation::render(&bundle, &document, &request, false).unwrap();

    // After the package has been verified, replace the exact template path
    // before Typst asks the world for it. The already loaded bundle must
    // still render only its verified snapshot bytes.
    std::fs::write(
        package_dir.join("templates/notice.typ"),
        "tampered template content\n",
    )
    .unwrap();
    let after_template_replace =
        registry_document_generation::render(&bundle, &document, &request, false).unwrap();
    assert_eq!(after_template_replace.pdf, baseline.pdf);
    assert_eq!(after_template_replace.bundle_hash, baseline.bundle_hash);

    // Package source is resolved through a different Typst virtual root and
    // must be bound to the same immutable snapshot too.
    std::fs::write(package_dir.join("templates/notice.typ"), template).unwrap();
    let deployed_package_path = package_dir.join("packages/preview/notice/0.1.0/src/lib.typ");
    std::fs::write(
        &deployed_package_path,
        "#let message = [tampered package content]\n",
    )
    .unwrap();
    let after_package_replace =
        registry_document_generation::render(&bundle, &document, &request, false).unwrap();
    assert_eq!(after_package_replace.pdf, baseline.pdf);
    assert_eq!(after_package_replace.bundle_hash, baseline.bundle_hash);

    // Non-source reads use `World::file`; those bytes must not be reopened
    // either. Restore the package path so this assertion isolates that path.
    std::fs::write(&deployed_package_path, package).unwrap();
    std::fs::write(
        package_dir.join("templates/value.txt"),
        "tampered file content\n",
    )
    .unwrap();
    let after_file_replace =
        registry_document_generation::render(&bundle, &document, &request, false).unwrap();
    assert_eq!(after_file_replace.pdf, baseline.pdf);
    assert_eq!(after_file_replace.bundle_hash, baseline.bundle_hash);
}

#[test]
fn directory_without_sum_file_is_not_a_package_but_remains_authoring_source() {
    let case = cases()
        .into_iter()
        .find(|c| c.name == "certificate")
        .unwrap();
    let (_copy, copy) = physical_tempdir();
    copy_bundle(&case.bundle, &copy);
    std::fs::remove_file(copy.join("SHA256SUMS")).unwrap();
    let problem = registry_platform_config::package::verify_package(
        &copy,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .expect_err("source directory is not a package");
    assert!(problem.to_string().contains("has no SHA256SUMS"));
    registry_document_generation::Bundle::load(&copy)
        .expect("compile accepts raw authoring source");
}

#[test]
fn schema_violations_carry_json_pointers() {
    let case = cases().into_iter().find(|c| c.name == "receipt").unwrap();
    let bundle = load_package(&case.bundle);
    let document = bundle.document("receipt").unwrap().clone();
    let mut data: Value = serde_json::from_str(
        &std::fs::read_to_string(case.bundle.join("fixtures/data.json")).unwrap(),
    )
    .unwrap();
    // The value is caller data: it may name a person, so the problem must
    // point at the field and the failed schema rule without echoing it.
    let sentinel = "SENTINEL-not-ten-digits";
    data["payer-id"] = Value::String(sentinel.into());
    data.as_object_mut().unwrap().remove("reference");
    let request = registry_document_generation::RenderRequest {
        locale: None,
        data,
        assets: BTreeMap::new(),
        issued_at: issued_at(),
    };
    let problem = registry_document_generation::validate_data(&document, &request)
        .expect_err("schema violation must be refused");
    assert_eq!(
        problem.kind,
        registry_document_generation::ProblemKind::DataInvalid
    );
    assert!(
        problem.pointers.iter().any(|p| p == "/data/payer-id"),
        "pointers name the offending field: {:?}",
        problem.pointers
    );
    assert!(
        !problem.detail.contains(sentinel),
        "problems never carry request data values: {}",
        problem.detail
    );
    assert!(
        problem.detail.contains("/properties/payer-id/pattern")
            && problem.detail.contains("/required"),
        "the detail names the failed schema rules: {}",
        problem.detail
    );
}

#[test]
fn bad_locale_is_refused_with_a_pointer() {
    let case = cases().into_iter().find(|c| c.name == "card").unwrap();
    let bundle = load_package(&case.bundle);
    let document = bundle.document("beneficiary-card").unwrap().clone();
    let data: Value = serde_json::from_str(
        &std::fs::read_to_string(case.bundle.join("fixtures/data.json")).unwrap(),
    )
    .unwrap();
    let request = registry_document_generation::RenderRequest {
        locale: Some("zz".into()),
        data,
        assets: BTreeMap::new(),
        issued_at: issued_at(),
    };
    let problem = registry_document_generation::validate_data(&document, &request)
        .expect_err("undeclared locale must be refused");
    assert_eq!(
        problem.kind,
        registry_document_generation::ProblemKind::DataInvalid
    );
    assert!(
        problem.pointers.contains(&"/locale".to_owned()),
        "{problem}"
    );
}

#[test]
fn wrong_media_type_and_oversize_assets_are_refused() {
    let request = |b64: &str| registry_document_generation::RenderRequest {
        locale: None,
        data: serde_json::json!({}),
        assets: BTreeMap::from([("photo".to_owned(), b64.to_owned())]),
        issued_at: issued_at(),
    };
    let text = base64_of(b"plain text, not an image");
    let problem = registry_document_generation::decode_assets(
        &request(&text),
        registry_document_generation::bundle::DEFAULT_MAX_ASSET_BYTES,
        registry_document_generation::bundle::DEFAULT_MAX_TOTAL_ASSET_BYTES,
    )
    .expect_err("non-image assets must be refused");
    assert_eq!(
        problem.kind,
        registry_document_generation::ProblemKind::AssetInvalid
    );

    let big = [0xFFu8, 0xD8]; // JPEG magic
    let big = big.repeat(2 * 1024 * 1024); // > 2 MiB after decode
    let big = base64_of(&big);
    let problem = registry_document_generation::decode_assets(
        &request(&big),
        registry_document_generation::bundle::DEFAULT_MAX_ASSET_BYTES,
        registry_document_generation::bundle::DEFAULT_MAX_TOTAL_ASSET_BYTES,
    )
    .expect_err("oversize assets must be refused");
    assert_eq!(
        problem.kind,
        registry_document_generation::ProblemKind::AssetInvalid
    );
}

#[test]
fn data_paths_cannot_escape_the_bundle() {
    // A reviewed template that passes a data-controlled path to image()
    // must still be contained: path safety is world-enforced.
    let (_dir, bundle) = physical_tempdir();
    std::fs::write(
        bundle.join("document-generation.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: leak\n    version: 1\n    entryFile: templates/leak.typ\n",
    )
    .unwrap();
    std::fs::create_dir_all(bundle.join("templates")).unwrap();
    std::fs::create_dir_all(bundle.join("fonts")).unwrap();
    std::fs::create_dir_all(bundle.join("labels")).unwrap();
    std::fs::create_dir_all(bundle.join("packages/preview")).unwrap();
    let secrets = tempfile::tempdir().unwrap();
    std::fs::write(secrets.path().join("secret.txt"), "classified").unwrap();
    std::fs::write(
        bundle.join("templates/leak.typ"),
        "#let payload = json(bytes(sys.inputs.data))\n#image(payload.data.path, width: 5mm)\n",
    )
    .unwrap();
    let loaded = registry_document_generation::Bundle::load(&bundle).expect("bundle loads");
    let document = loaded.document("leak").unwrap().clone();
    let request = registry_document_generation::RenderRequest {
        locale: None,
        data: serde_json::json!({
            "path": format!("{}", secrets.path().join("secret.txt").display())
        }),
        assets: BTreeMap::new(),
        issued_at: issued_at(),
    };
    let problem = registry_document_generation::render(&loaded, &document, &request, false)
        .expect_err("absolute data path must not load");
    assert_eq!(
        problem.kind,
        registry_document_generation::ProblemKind::CompileFailed
    );
    // Typst virtualizes absolute paths as root-relative before the world
    // sees them; both refusal spellings mean the same thing: contained.
    assert!(
        problem.detail.contains("access denied") || problem.detail.contains("not found"),
        "{problem}"
    );
    // No bytes of the target may appear anywhere in the failure.
    assert!(!problem.detail.contains("classified"));
}

#[test]
fn unvendored_package_import_fails_without_network() {
    let (_dir, bundle) = physical_tempdir();
    std::fs::write(
        bundle.join("document-generation.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: x\n    version: 1\n    entryFile: templates/x.typ\n",
    )
    .unwrap();
    std::fs::create_dir_all(bundle.join("templates")).unwrap();
    std::fs::create_dir_all(bundle.join("fonts")).unwrap();
    std::fs::create_dir_all(bundle.join("labels")).unwrap();
    std::fs::create_dir_all(bundle.join("packages/preview")).unwrap();
    std::fs::write(
        bundle.join("templates/x.typ"),
        "#import \"@preview/never-vendored:9.9.9\": does-not-exist\nHello",
    )
    .unwrap();
    let loaded = registry_document_generation::Bundle::load(&bundle).unwrap();
    let document = loaded.document("x").unwrap().clone();
    let request = registry_document_generation::RenderRequest {
        locale: None,
        data: serde_json::json!({}),
        assets: BTreeMap::new(),
        issued_at: issued_at(),
    };
    let problem = registry_document_generation::render(&loaded, &document, &request, false)
        .expect_err("unvendored import must fail closed");
    assert_eq!(
        problem.kind,
        registry_document_generation::ProblemKind::CompileFailed
    );
    assert!(problem.detail.contains("not found"), "{problem}");
}

#[test]
fn compile_diagnostics_report_virtual_paths_only() {
    // `image("missing.png")` on a nonexistent file must fail naming the
    // VIRTUAL path; the host location of the bundle is deployment detail
    // that never belongs in a caller-visible problem document.
    let (_dir, bundle) = physical_tempdir();
    std::fs::write(
        bundle.join("document-generation.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: missing\n    version: 1\n    entryFile: templates/missing.typ\n",
    )
    .unwrap();
    for sub in ["templates", "fonts", "labels", "packages/preview"] {
        std::fs::create_dir_all(bundle.join(sub)).unwrap();
    }
    std::fs::write(
        bundle.join("templates/missing.typ"),
        "#image(\"missing.png\", width: 5mm)\n",
    )
    .unwrap();
    let loaded = registry_document_generation::Bundle::load(&bundle).unwrap();
    let document = loaded.document("missing").unwrap().clone();
    let request = registry_document_generation::RenderRequest {
        locale: None,
        data: serde_json::json!({}),
        assets: BTreeMap::new(),
        issued_at: issued_at(),
    };
    let problem = registry_document_generation::render(&loaded, &document, &request, false)
        .expect_err("missing image must fail the compile");
    assert_eq!(
        problem.kind,
        registry_document_generation::ProblemKind::CompileFailed
    );
    let host_root = format!("{}", bundle.display());
    assert!(
        !problem.detail.contains(&host_root),
        "host paths must not leak into the problem detail: {problem}"
    );
    assert!(
        !problem.locations.iter().any(|l| l.contains(&host_root)),
        "host paths must not leak into locations: {problem}"
    );
    assert!(
        problem.detail.contains("missing.png"),
        "the virtual path names the missing file: {problem}"
    );
}

fn copy_bundle(from: &Path, to: &Path) {
    for entry in walkdir(from) {
        let rel = entry.strip_prefix(from).unwrap();
        let target = to.join(rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&target).unwrap();
        } else {
            std::fs::copy(&entry, &target).unwrap();
        }
    }
}

fn walkdir(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![dir.to_path_buf()];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current).unwrap() {
            let entry = entry.unwrap().path();
            if entry.is_dir() {
                stack.push(entry.clone());
            }
            out.push(entry);
        }
    }
    out
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
