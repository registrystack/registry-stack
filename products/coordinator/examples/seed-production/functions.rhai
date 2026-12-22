// These pure checks verify recorded source facts. They grant no recording or certification authority.
fn provenance_matches(record, provenance) {
    record.recordId != "" && record.revisionId != ""
        && provenance.recordId == record.recordId
        && provenance.revisionId == record.revisionId
        && provenance.observedAt != ""
}

fn tuple_matches(data, prefix, authority, registry, scheme, value) {
    data[prefix + "Authority"] == authority && data[prefix + "Registry"] == registry
        && data[prefix + "Scheme"] == scheme && data[prefix + "Value"] == value
}

fn revision_matches(data, prefix, record) {
    data[prefix + "SourceRevision"] == record.revisionId
}

fn snapshot_matches(data, prefix, authority, registry, scheme, value, record) {
    tuple_matches(data, prefix, authority, registry, scheme, value)
        && revision_matches(data, prefix, record)
        && data[prefix + "ObservedAt"] != ""
}

fn source_matches(args) {
    let i = args.input;
    let f = args.grower.domainData;
    let cf = args.contract.domainData;
    let l = args.land.domainData;
    let c = args.crop.domainData;
    let v = args.variety.domainData;
    let h = args.handler.domainData;
    let farm = args.farm.domainData;
    let ctx = args.context.domainData;
    provenance_matches(args.grower, args.grower.provenance)
        && provenance_matches(args.contract, args.contract.provenance)
        && provenance_matches(args.land, args.land.provenance)
        && provenance_matches(args.crop, args.crop.provenance)
        && provenance_matches(args.variety, args.variety.provenance)
        && provenance_matches(args.handler, args.handler.provenance)
        && provenance_matches(args.farm, args.farm.provenance)
        && provenance_matches(args.context, args.context.provenance)
        && f.farmerId == i.seedGrowerId && cf.farmerId == i.contractFarmerId
        && l.paddyLandId == i.paddyLandId && c.cropId == i.cropId
        && v.cropVarietyId == i.cropVarietyId && h.seedHandlerId == i.seedHandlerId
        && farm.seedFarmId == i.seedFarmId && ctx.establishmentId == i.productionContextId
        && tuple_matches(l, "cultivator", "DAD", "farmer", "dad-farmer-id", f.farmerId)
        && v.cropId == args.crop.recordId
        && tuple_matches(farm, "farmer", "DAD", "farmer", "dad-farmer-id", f.farmerId)
        && tuple_matches(farm, "land", "DAD", "paddy-land", "dad-plr-number", l.paddyLandId)
        && ctx.seedFarmId == args.farm.recordId
        && ctx.agricultureSeason == i.agricultureSeason
        && ctx.effectiveFrom <= i.queryDate && i.queryDate <= ctx.effectiveThrough
        && snapshot_matches(ctx, "seedGrower", "DAD", "farmer", "dad-farmer-id", f.farmerId, args.grower)
        && snapshot_matches(ctx, "contractFarmer", "DAD", "farmer", "dad-farmer-id", cf.farmerId, args.contract)
        && snapshot_matches(ctx, "land", "DAD", "paddy-land", "dad-plr-number", l.paddyLandId, args.land)
        && snapshot_matches(ctx, "crop", "DOA", "crop", "doa-crop-id", c.cropId, args.crop)
        && snapshot_matches(ctx, "cropVariety", "DOA", "crop", "doa-crop-variety-id", v.cropVarietyId, args.variety)
}

fn prepare_route(args) {
    if source_matches(args) { "valid" } else { "invalid" }
}

// An unrelated report cannot establish a finding about this production context.
fn inspection_route(args) {
    let report = args.inspection.domainData;
    if report.productionContextValue != args.context.domainData.establishmentId
        || report.productionContextSourceRevision != args.context.revisionId {
        throw "inspection-context-mismatch";
    }
    if report.inspectionResult == "passed" { "matched" } else { "unmatched" }
}

// Assignment may occur on the inspection date or later.
fn lot_dates_route(args) {
    let ffir = args.inspection.domainData;
    let lot = args.lot.domainData;
    if lot.productionContextId != args.context.recordId
        || lot.fieldInspectionValue != ffir.ffirId
        || lot.fieldInspectionSourceRevision != args.inspection.revisionId
        || lot.fieldInspectionResult != ffir.inspectionResult {
        throw "lot-inspection-mismatch";
    }
    if lot.fieldInspectionDate == ffir.inspectionDate && lot.assignedOn >= ffir.inspectionDate { "consistent" } else { "inconsistent" }
}

// The decision follows the completed review
// and takes effect on the day it was decided.
fn decision_dates_route(args) {
    let r = args.review.domainData;
    let d = args.decision.domainData;
    if d.decidedOn >= r.completedOn && d.effectiveFrom == d.decidedOn { "consistent" } else { "inconsistent" }
}
