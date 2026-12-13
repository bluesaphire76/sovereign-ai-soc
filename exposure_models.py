"""Exposure management: asset inventory, network services, vulnerability
findings, scans and the local copies of the public vulnerability feeds.

Tables are created by scripts/create_exposure_tables.py. JSON values are stored
as text, like the rest of the schema, so the models also run on SQLite in tests.
"""

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)

from models import Base, utc_now


class ExposureAsset(Base):
    __tablename__ = "exposure_assets"

    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, unique=True, index=True, nullable=False)
    mac = Column(String)
    vendor = Column(String)
    hostname = Column(String, index=True)
    os_name = Column(String)
    os_accuracy = Column(Integer)
    wazuh_agent_id = Column(String, index=True)
    wazuh_agent_name = Column(String)

    label = Column(String)
    criticality = Column(String, default="MEDIUM", nullable=False)
    notes = Column(Text)
    # Excluded assets are discovered but never port- or service-scanned.
    excluded = Column(Boolean, default=False, nullable=False)
    sources = Column(Text, default="[]", nullable=False)

    first_seen = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_scanned_at = Column(DateTime(timezone=True))
    last_passive_at = Column(DateTime(timezone=True))

    risk_score = Column(Integer, default=0, nullable=False)
    risk_band = Column(String, default="LOW", nullable=False)
    open_findings = Column(Integer, default=0, nullable=False)
    kev_findings = Column(Integer, default=0, nullable=False)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class ExposureService(Base):
    __tablename__ = "exposure_services"
    __table_args__ = (
        UniqueConstraint("asset_id", "protocol", "port", name="uq_exposure_service_port"),
    )

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("exposure_assets.id", ondelete="CASCADE"), index=True, nullable=False)
    protocol = Column(String, nullable=False)
    port = Column(Integer, nullable=False)
    state = Column(String)
    service_name = Column(String)
    product = Column(String)
    version = Column(String)
    extra_info = Column(String)
    cpes = Column(Text, default="[]", nullable=False)
    # Results of the nmap scripts of the last scan that ran them on this port:
    # {script id: {"output": text, "data": structured output}}.
    script_results = Column(Text, default="{}", nullable=False)
    is_open = Column(Boolean, default=True, nullable=False)
    first_seen = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_scan_id = Column(Integer)


class ExposureFinding(Base):
    __tablename__ = "exposure_findings"

    id = Column(Integer, primary_key=True, index=True)
    fingerprint = Column(String, unique=True, index=True, nullable=False)
    asset_id = Column(Integer, ForeignKey("exposure_assets.id", ondelete="CASCADE"), index=True, nullable=False)
    service_id = Column(Integer, ForeignKey("exposure_services.id", ondelete="SET NULL"), index=True)

    # wazuh: package found by the Wazuh agent (confirmed);
    # scan: product/version seen on the network (version match, unconfirmed);
    # check: exposure or configuration check (exposure_checks.py), observed
    # on the network; cve_id holds the check id, or the CVE the check proves.
    source = Column(String, index=True, nullable=False)
    confidence = Column(String, nullable=False)
    cve_id = Column(String, index=True, nullable=False)
    title = Column(Text)
    package_name = Column(String)
    package_version = Column(String)

    cvss_score = Column(Float)
    cvss_version = Column(String)
    cvss_vector = Column(String)
    cvss_severity = Column(String)
    epss_score = Column(Float)
    epss_percentile = Column(Float)
    kev = Column(Boolean, default=False, nullable=False)
    kev_date_added = Column(String)
    kev_due_date = Column(String)
    kev_ransomware = Column(String)

    risk_score = Column(Integer, default=0, nullable=False)
    risk_band = Column(String, default="LOW", index=True, nullable=False)

    # OPEN, FIXED (no longer detected), ACCEPTED, FALSE_POSITIVE.
    status = Column(String, default="OPEN", index=True, nullable=False)
    status_reason = Column(Text)
    status_changed_by = Column(String)
    status_changed_at = Column(DateTime(timezone=True))

    first_seen = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    fixed_at = Column(DateTime(timezone=True))
    details = Column(Text, default="{}", nullable=False)


class ExposureScan(Base):
    __tablename__ = "exposure_scans"

    id = Column(Integer, primary_key=True, index=True)
    trigger = Column(String, default="manual", nullable=False)
    schedule_id = Column(Integer, index=True)
    profile = Column(String, default="standard", nullable=False)
    targets = Column(Text, nullable=False)
    exclusions = Column(Text, default="[]", nullable=False)
    # QUEUED, RUNNING, DONE, FAILED, CANCEL_REQUESTED, CANCELLED.
    status = Column(String, default="QUEUED", index=True, nullable=False)
    requested_by = Column(String)
    requested_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))
    hosts_up = Column(Integer, default=0, nullable=False)
    services_found = Column(Integer, default=0, nullable=False)
    findings_new = Column(Integer, default=0, nullable=False)
    error = Column(Text)
    summary = Column(Text, default="{}", nullable=False)


class ExposureSchedule(Base):
    __tablename__ = "exposure_schedules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    profile = Column(String, default="standard", nullable=False)
    targets = Column(Text, nullable=False)
    exclusions = Column(Text, default="[]", nullable=False)
    # daily or weekly (weekday 0 = Monday), at time_of_day in the SOC time zone.
    frequency = Column(String, default="weekly", nullable=False)
    weekday = Column(Integer)
    time_of_day = Column(String, default="02:30", nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    last_run_at = Column(DateTime(timezone=True))
    next_run_at = Column(DateTime(timezone=True), index=True)
    created_by = Column(String)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class ExposureFeedState(Base):
    __tablename__ = "exposure_feed_state"

    id = Column(Integer, primary_key=True, index=True)
    feed = Column(String, unique=True, index=True, nullable=False)
    last_attempt_at = Column(DateTime(timezone=True))
    last_success_at = Column(DateTime(timezone=True))
    sync_requested_at = Column(DateTime(timezone=True))
    records = Column(Integer, default=0, nullable=False)
    version = Column(String)
    error = Column(Text)
    details = Column(Text, default="{}", nullable=False)


class ExposureCve(Base):
    """CVE records from the NVD JSON 2.0 feeds (score, vector, summary)."""

    __tablename__ = "exposure_cves"

    cve_id = Column(String, primary_key=True)
    published = Column(String)
    last_modified = Column(String)
    cvss_score = Column(Float)
    cvss_version = Column(String)
    cvss_vector = Column(String)
    cvss_severity = Column(String)
    description = Column(Text)


class ExposureCveCpe(Base):
    """Vulnerable product/version criteria of each CVE (NVD configurations)."""

    __tablename__ = "exposure_cve_cpe"
    __table_args__ = (Index("ix_exposure_cve_cpe_vendor_product", "vendor", "product"),)

    id = Column(Integer, primary_key=True)
    cve_id = Column(String, index=True, nullable=False)
    part = Column(String)
    vendor = Column(String, nullable=False)
    product = Column(String, nullable=False)
    version = Column(String)
    version_update = Column(String)
    start_including = Column(String)
    start_excluding = Column(String)
    end_including = Column(String)
    end_excluding = Column(String)


class ExposureKev(Base):
    """CISA Known Exploited Vulnerabilities catalog."""

    __tablename__ = "exposure_kev"

    cve_id = Column(String, primary_key=True)
    vendor = Column(String)
    product = Column(String)
    name = Column(Text)
    date_added = Column(String)
    due_date = Column(String)
    ransomware = Column(String)
    short_description = Column(Text)


class ExposureEpss(Base):
    """FIRST EPSS: probability of exploitation in the next 30 days."""

    __tablename__ = "exposure_epss"

    cve_id = Column(String, primary_key=True)
    epss = Column(Float, nullable=False)
    percentile = Column(Float, nullable=False)
