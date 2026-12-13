"""Exposure management API: inventory, vulnerability findings, scans, reports.

Roles (security/rbac.py): every role reads; ADMIN and ANALYST classify
findings and describe assets; only ADMIN starts, schedules or cancels scans,
excludes assets and refreshes the feeds. Active scans are recorded in the
security audit.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from database import SessionLocal, engine
from exposure_engine import (
    ANALYST_STATUSES,
    asset_public,
    build_summary,
    dumps,
    env_list,
    finding_public,
    loads,
    recompute_risk,
    scan_public,
    service_public,
    validate_criticality,
)
from exposure_feeds import feed_states, mark_feed
from exposure_models import (
    ExposureAsset,
    ExposureFinding,
    ExposureScan,
    ExposureSchedule,
    ExposureService,
)
from exposure_report import build_csv, build_markdown, build_pdf
from exposure_risk import CRITICALITY_VALUES
from exposure_scanner import PROFILES, TargetError, allowed_networks, parse_targets
from exposure_schedule import next_run, validate_schedule
from security.audit import write_security_audit
from security.auth import get_current_user
from security.rbac import ROLE_ADMIN, current_user_role

router = APIRouter(prefix="/exposure", tags=["exposure"])

BANDS = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
FEEDS = {"kev", "epss", "nvd"}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _username(user: dict) -> str:
    return str(user.get("username") or user.get("id") or "unknown")


def _targets(values, *, allow_empty: bool = False) -> list[str]:
    try:
        return parse_targets(values, allow_empty=allow_empty)
    except TargetError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- read ------------------------------------------------------------------------

@router.get("/summary")
def exposure_summary():
    with SessionLocal() as session:
        return build_summary(session, feed_states(engine))


@router.get("/settings")
def exposure_settings():
    return {
        "default_targets": env_list("EXPOSURE_DEFAULT_TARGETS"),
        "default_exclusions": env_list("EXPOSURE_DEFAULT_EXCLUSIONS"),
        "allowed_networks": [str(n) for n in allowed_networks()],
        "profiles": list(PROFILES),
        "criticality_values": list(CRITICALITY_VALUES),
        "finding_statuses": list(ANALYST_STATUSES),
    }


@router.get("/assets")
def list_assets(
    q: str | None = Query(None, max_length=120),
    band: str | None = None,
    source: str | None = None,
    with_findings: bool = False,
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    with SessionLocal() as session:
        query = select(ExposureAsset)
        if q:
            like = f"%{q.strip()}%"
            query = query.where(or_(
                ExposureAsset.ip.ilike(like), ExposureAsset.hostname.ilike(like), ExposureAsset.label.ilike(like),
                ExposureAsset.vendor.ilike(like), ExposureAsset.os_name.ilike(like),
            ))
        if band and band.upper() in BANDS:
            query = query.where(ExposureAsset.risk_band == band.upper(), ExposureAsset.open_findings > 0)
        if source:
            query = query.where(ExposureAsset.sources.like(f'%"{source}"%'))
        if with_findings:
            query = query.where(ExposureAsset.open_findings > 0)
        total = session.execute(select(func.count()).select_from(query.subquery())).scalar() or 0
        rows = session.execute(
            query.order_by(ExposureAsset.risk_score.desc(), ExposureAsset.ip).limit(limit).offset(offset)
        ).scalars()
        return {"total": total, "items": [asset_public(a) for a in rows]}


@router.get("/assets/{asset_id}")
def get_asset(asset_id: int):
    with SessionLocal() as session:
        asset = session.get(ExposureAsset, asset_id)
        if asset is None:
            raise HTTPException(status_code=404, detail="Asset not found.")
        services = session.execute(
            select(ExposureService).where(ExposureService.asset_id == asset_id)
            .order_by(ExposureService.is_open.desc(), ExposureService.protocol, ExposureService.port)
        ).scalars()
        findings = session.execute(
            select(ExposureFinding).where(ExposureFinding.asset_id == asset_id)
            .order_by(ExposureFinding.status, ExposureFinding.risk_score.desc())
        ).scalars()
        return {
            "asset": asset_public(asset),
            "services": [service_public(s) for s in services],
            "findings": [finding_public(f) for f in findings],
        }


@router.get("/findings")
def list_findings(
    status: str | None = "OPEN",
    band: str | None = None,
    kev: bool | None = None,
    source: Literal["wazuh", "scan", "check"] | None = None,
    asset_id: int | None = None,
    q: str | None = Query(None, max_length=120),
    limit: int = Query(200, ge=1, le=2000),
    offset: int = Query(0, ge=0),
):
    with SessionLocal() as session:
        query = select(ExposureFinding, ExposureAsset).join(ExposureAsset, ExposureAsset.id == ExposureFinding.asset_id)
        if status and status.upper() != "ALL":
            query = query.where(ExposureFinding.status == status.upper())
        if band and band.upper() in BANDS:
            query = query.where(ExposureFinding.risk_band == band.upper())
        if kev is not None:
            query = query.where(ExposureFinding.kev.is_(kev))
        if source:
            query = query.where(ExposureFinding.source == source)
        if asset_id:
            query = query.where(ExposureFinding.asset_id == asset_id)
        if q:
            like = f"%{q.strip()}%"
            query = query.where(or_(
                ExposureFinding.cve_id.ilike(like), ExposureFinding.package_name.ilike(like),
                ExposureFinding.title.ilike(like), ExposureAsset.ip.ilike(like),
                ExposureAsset.hostname.ilike(like), ExposureAsset.label.ilike(like),
            ))
        total = session.execute(select(func.count()).select_from(query.subquery())).scalar() or 0
        rows = session.execute(
            query.order_by(ExposureFinding.risk_score.desc(), ExposureFinding.epss_score.desc().nullslast(),
                           ExposureFinding.id).limit(limit).offset(offset)
        ).all()
        return {"total": total, "items": [finding_public(f, a) for f, a in rows]}


@router.get("/scans")
def list_scans(limit: int = Query(50, ge=1, le=500)):
    with SessionLocal() as session:
        rows = session.execute(select(ExposureScan).order_by(ExposureScan.id.desc()).limit(limit)).scalars()
        return {"items": [scan_public(s) for s in rows]}


@router.get("/schedules")
def list_schedules():
    with SessionLocal() as session:
        rows = session.execute(select(ExposureSchedule).order_by(ExposureSchedule.id)).scalars()
        return {"items": [_schedule_public(s) for s in rows]}


@router.get("/feeds")
def list_feeds():
    return {"items": feed_states(engine)}


@router.get("/report")
def exposure_report(format: Literal["markdown", "csv", "pdf"] = "markdown"):
    with SessionLocal() as session:
        summary = build_summary(session, feed_states(engine))
        rows = session.execute(
            select(ExposureFinding, ExposureAsset).join(ExposureAsset, ExposureAsset.id == ExposureFinding.asset_id)
            .where(ExposureFinding.status == "OPEN")
            .order_by(ExposureFinding.risk_score.desc(), ExposureFinding.id)
        ).all()
        findings = [finding_public(f, a) for f, a in rows]
        assets = [asset_public(a) for a in session.execute(
            select(ExposureAsset).order_by(ExposureAsset.risk_score.desc(), ExposureAsset.ip)
        ).scalars()]
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    if format == "csv":
        return Response(build_csv(findings), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="exposure-findings-{stamp}.csv"'})
    if format == "pdf":
        return Response(build_pdf(summary, findings, assets), media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="exposure-report-{stamp}.pdf"'})
    return Response(build_markdown(summary, findings, assets), media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="exposure-report-{stamp}.md"'})


# --- write -----------------------------------------------------------------------

class AssetUpdate(BaseModel):
    label: str | None = Field(None, max_length=120)
    criticality: str | None = None
    notes: str | None = Field(None, max_length=2000)
    excluded: bool | None = None


@router.patch("/assets/{asset_id}")
def update_asset(asset_id: int, payload: AssetUpdate, request: Request, current_user: dict = Depends(get_current_user)):
    changes = payload.model_dump(exclude_unset=True)
    if "excluded" in changes and current_user_role(current_user) != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only an administrator can exclude an asset from scans.")
    with SessionLocal() as session:
        asset = session.get(ExposureAsset, asset_id)
        if asset is None:
            raise HTTPException(status_code=404, detail="Asset not found.")
        if "criticality" in changes:
            try:
                changes["criticality"] = validate_criticality(changes["criticality"])
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        for key, value in changes.items():
            setattr(asset, key, value.strip() if isinstance(value, str) else value)
        asset.updated_at = utc_now()
        if "criticality" in changes:
            recompute_risk(session)
        session.commit()
        result = asset_public(asset)
    write_security_audit(
        event_type="EXPOSURE_ASSET_UPDATED", outcome="SUCCESS", current_user=current_user,
        target_type="EXPOSURE_ASSET", target_id=asset_id, request=request,
        details={"changes": sorted(changes)},
    )
    return result


class FindingUpdate(BaseModel):
    status: Literal["OPEN", "ACCEPTED", "FALSE_POSITIVE"]
    reason: str | None = Field(None, max_length=1000)


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: int, payload: FindingUpdate, request: Request, current_user: dict = Depends(get_current_user)):
    if payload.status != "OPEN" and not (payload.reason or "").strip():
        raise HTTPException(status_code=400, detail="A reason is required to accept a risk or mark a false positive.")
    with SessionLocal() as session:
        finding = session.get(ExposureFinding, finding_id)
        if finding is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        if finding.status == "FIXED":
            raise HTTPException(status_code=409, detail="The finding is no longer detected.")
        previous = finding.status
        finding.status = payload.status
        finding.status_reason = (payload.reason or "").strip() or None
        finding.status_changed_by = _username(current_user)
        finding.status_changed_at = utc_now()
        recompute_risk(session)
        session.commit()
        result = finding_public(finding)
    write_security_audit(
        event_type="EXPOSURE_FINDING_STATUS", outcome="SUCCESS", current_user=current_user,
        target_type="EXPOSURE_FINDING", target_id=finding_id, request=request,
        details={"cve": result["cve_id"], "from": previous, "to": payload.status},
    )
    return result


class ScanRequest(BaseModel):
    profile: Literal["discovery", "standard", "full_tcp", "config_audit", "udp"] = "standard"
    targets: list[str] | None = None
    exclusions: list[str] | None = None


@router.post("/scans", status_code=202)
def request_scan(payload: ScanRequest, request: Request, current_user: dict = Depends(get_current_user)):
    targets = _targets(payload.targets or env_list("EXPOSURE_DEFAULT_TARGETS"))
    exclusions = _targets(
        payload.exclusions if payload.exclusions is not None else env_list("EXPOSURE_DEFAULT_EXCLUSIONS"),
        allow_empty=True,
    )
    with SessionLocal() as session:
        active = session.execute(
            select(func.count()).select_from(ExposureScan)
            .where(ExposureScan.status.in_(["QUEUED", "RUNNING", "CANCEL_REQUESTED"]))
        ).scalar()
        if active and active >= 3:
            raise HTTPException(status_code=409, detail="Three scans are already queued or running.")
        scan = ExposureScan(
            trigger="manual", profile=payload.profile, targets=dumps(targets), exclusions=dumps(exclusions),
            status="QUEUED", requested_by=_username(current_user), summary="{}",
        )
        session.add(scan)
        session.commit()
        result = scan_public(scan)
    write_security_audit(
        event_type="EXPOSURE_SCAN_REQUESTED", outcome="SUCCESS", current_user=current_user,
        target_type="EXPOSURE_SCAN", target_id=result["id"], request=request,
        details={"profile": payload.profile, "targets": targets, "exclusions": exclusions},
    )
    return result


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: int, request: Request, current_user: dict = Depends(get_current_user)):
    with SessionLocal() as session:
        scan = session.get(ExposureScan, scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found.")
        if scan.status == "QUEUED":
            scan.status = "CANCELLED"
            scan.finished_at = utc_now()
        elif scan.status == "RUNNING":
            scan.status = "CANCEL_REQUESTED"
        else:
            raise HTTPException(status_code=409, detail=f"The scan is {scan.status.lower()}.")
        session.commit()
        result = scan_public(scan)
    write_security_audit(
        event_type="EXPOSURE_SCAN_CANCELLED", outcome="SUCCESS", current_user=current_user,
        target_type="EXPOSURE_SCAN", target_id=scan_id, request=request, details={},
    )
    return result


class ScheduleBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    profile: Literal["discovery", "standard", "full_tcp", "config_audit", "udp"] = "standard"
    targets: list[str] | None = None
    exclusions: list[str] | None = None
    frequency: Literal["daily", "weekly"] = "weekly"
    weekday: int | None = Field(None, ge=0, le=6)
    time_of_day: str = Field("02:30", max_length=5)
    enabled: bool = True


def _schedule_public(schedule: ExposureSchedule) -> dict:
    return {
        "id": schedule.id, "name": schedule.name, "profile": schedule.profile,
        "targets": loads(schedule.targets, []), "exclusions": loads(schedule.exclusions, []),
        "frequency": schedule.frequency, "weekday": schedule.weekday, "time_of_day": schedule.time_of_day,
        "enabled": schedule.enabled, "last_run_at": schedule.last_run_at, "next_run_at": schedule.next_run_at,
        "created_by": schedule.created_by, "created_at": schedule.created_at, "updated_at": schedule.updated_at,
    }


def _apply_schedule(schedule: ExposureSchedule, body: ScheduleBody) -> None:
    try:
        frequency, time_of_day, weekday = validate_schedule(body.frequency, body.time_of_day, body.weekday)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    schedule.name = body.name.strip()
    schedule.profile = body.profile
    schedule.targets = dumps(_targets(body.targets or env_list("EXPOSURE_DEFAULT_TARGETS")))
    schedule.exclusions = dumps(_targets(
        body.exclusions if body.exclusions is not None else env_list("EXPOSURE_DEFAULT_EXCLUSIONS"),
        allow_empty=True,
    ))
    schedule.frequency, schedule.time_of_day, schedule.weekday = frequency, time_of_day, weekday
    schedule.enabled = body.enabled
    schedule.next_run_at = next_run(frequency, time_of_day, weekday) if body.enabled else None
    schedule.updated_at = utc_now()


@router.post("/schedules", status_code=201)
def create_schedule(body: ScheduleBody, request: Request, current_user: dict = Depends(get_current_user)):
    with SessionLocal() as session:
        schedule = ExposureSchedule(created_by=_username(current_user))
        _apply_schedule(schedule, body)
        session.add(schedule)
        session.commit()
        result = _schedule_public(schedule)
    write_security_audit(
        event_type="EXPOSURE_SCHEDULE_CREATED", outcome="SUCCESS", current_user=current_user,
        target_type="EXPOSURE_SCHEDULE", target_id=result["id"], request=request,
        details={"name": result["name"], "frequency": result["frequency"], "targets": result["targets"]},
    )
    return result


@router.put("/schedules/{schedule_id}")
def update_schedule(schedule_id: int, body: ScheduleBody, request: Request, current_user: dict = Depends(get_current_user)):
    with SessionLocal() as session:
        schedule = session.get(ExposureSchedule, schedule_id)
        if schedule is None:
            raise HTTPException(status_code=404, detail="Schedule not found.")
        _apply_schedule(schedule, body)
        session.commit()
        result = _schedule_public(schedule)
    write_security_audit(
        event_type="EXPOSURE_SCHEDULE_UPDATED", outcome="SUCCESS", current_user=current_user,
        target_type="EXPOSURE_SCHEDULE", target_id=schedule_id, request=request,
        details={"name": result["name"], "enabled": result["enabled"]},
    )
    return result


@router.delete("/schedules/{schedule_id}", status_code=204)
def delete_schedule(schedule_id: int, request: Request, current_user: dict = Depends(get_current_user)):
    with SessionLocal() as session:
        schedule = session.get(ExposureSchedule, schedule_id)
        if schedule is None:
            raise HTTPException(status_code=404, detail="Schedule not found.")
        name = schedule.name
        session.delete(schedule)
        session.commit()
    write_security_audit(
        event_type="EXPOSURE_SCHEDULE_DELETED", outcome="SUCCESS", current_user=current_user,
        target_type="EXPOSURE_SCHEDULE", target_id=schedule_id, request=request, details={"name": name},
    )
    return Response(status_code=204)


class FeedSyncRequest(BaseModel):
    feeds: list[Literal["kev", "epss", "nvd"]] = Field(default_factory=lambda: ["kev", "epss", "nvd"])


@router.post("/feeds/sync", status_code=202)
def request_feed_sync(payload: FeedSyncRequest, request: Request, current_user: dict = Depends(get_current_user)):
    for feed in sorted(set(payload.feeds) & FEEDS):
        mark_feed(engine, feed, sync_requested_at=utc_now())
    write_security_audit(
        event_type="EXPOSURE_FEED_SYNC_REQUESTED", outcome="SUCCESS", current_user=current_user,
        target_type="EXPOSURE_FEED", request=request, details={"feeds": sorted(payload.feeds)},
    )
    return {"items": feed_states(engine)}
