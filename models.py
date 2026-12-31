from datetime import datetime, timezone
from sqlalchemy import Column, Index, Integer, String, Text, Boolean, DateTime, ForeignKey, UniqueConstraint, text
from sqlalchemy.orm import declarative_base

Base = declarative_base()


def utc_now():
    return datetime.now(timezone.utc)



class RawEvent(Base):
    __tablename__ = "raw_events"
    __table_args__ = (
        UniqueConstraint("source", "source_event_id", name="uq_raw_event_source_event_id"),
    )

    id = Column(Integer, primary_key=True, index=True)

    source = Column(String, default="wazuh", index=True, nullable=False)
    source_event_id = Column(String, index=True, nullable=False)
    source_index = Column(String)

    event_timestamp = Column(String, index=True)
    ingested_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    agent = Column(String, index=True)
    rule_id = Column(String, index=True)
    rule_description = Column(Text)
    level = Column(Integer)

    payload_hash = Column(String, index=True, nullable=False)
    payload_json = Column(Text, nullable=False)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    __table_args__ = (
        UniqueConstraint("source", "source_event_id", name="uq_security_alert_source_event_id"),
        UniqueConstraint("raw_event_id", name="uq_security_alert_raw_event_id"),
    )

    id = Column(Integer, primary_key=True, index=True)

    raw_event_id = Column(Integer, ForeignKey("raw_events.id"), index=True, nullable=False)

    source = Column(String, default="wazuh", index=True, nullable=False)
    source_event_id = Column(String, index=True, nullable=False)

    fingerprint = Column(String, index=True)
    status = Column(String, default="OBSERVED", index=True)

    agent = Column(String, index=True)
    rule_id = Column(String, index=True)
    rule_description = Column(Text)
    level = Column(Integer)
    severity_bucket = Column(String, index=True)

    event_timestamp = Column(String, index=True)

    incident_id = Column(Integer, index=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    wazuh_doc_id = Column(String, unique=True, index=True)
    raw_event_id = Column(Integer, ForeignKey("raw_events.id"), index=True)
    security_alert_id = Column(Integer, ForeignKey("security_alerts.id"), index=True)

    status = Column(String, default="NEW")

    timestamp = Column(String)
    agent = Column(String)
    rule = Column(String)
    level = Column(Integer)
    mitre = Column(String)
    risk_score = Column(Integer)
    ai_analysis = Column(Text)
    raw_alert = Column(Text)

    correlated = Column(Boolean, default=False)
    correlation_summary = Column(Text)
    correlation_score = Column(Integer, default=0)

    attack_chain = Column(Text)
    correlation_type = Column(String)
    escalation_reason = Column(Text)
    recommended_priority = Column(String)

class IncidentAudit(Base):
    __tablename__ = "incident_audit"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), index=True, nullable=False)

    event_type = Column(String, nullable=False)
    old_value = Column(String)
    new_value = Column(String)
    comment = Column(Text)

    created_by = Column(String, default="local_analyst")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), index=True, nullable=False)

    note = Column(Text, nullable=False)
    created_by = Column(String, default="local_analyst")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

class IncidentCase(Base):
    __tablename__ = "incident_cases"

    id = Column(Integer, primary_key=True, index=True)
    group_key = Column(String, unique=True, index=True, nullable=False)

    title = Column(String, nullable=False)
    status = Column(String, default="OPEN")
    severity = Column(String, default="LOW")

    agent = Column(String, index=True)
    correlation_type = Column(String, index=True)
    risk_score = Column(Integer, default=0)
    summary = Column(Text)

    owner = Column(String)
    assignee = Column(String)
    sla_due_at = Column(DateTime(timezone=True))
    severity_review = Column(String)
    status_reason = Column(Text)
    last_reviewed_by = Column(String)
    last_reviewed_at = Column(DateTime(timezone=True))


    created_by = Column(String, default="system")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class CaseIncident(Base):
    __tablename__ = "case_incidents"
    __table_args__ = (
        UniqueConstraint("case_id", "incident_id", name="uq_case_incident"),
    )

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("incident_cases.id"), index=True, nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), index=True, nullable=False)

    relationship_type = Column(String, default="CORRELATED")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

class CaseAudit(Base):
    __tablename__ = "case_audit"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("incident_cases.id"), index=True, nullable=False)

    event_type = Column(String, nullable=False)
    old_value = Column(Text)
    new_value = Column(Text)
    comment = Column(Text)

    created_by = Column(String, default="local_analyst")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class CaseAction(Base):
    __tablename__ = "case_actions"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("incident_cases.id"), index=True, nullable=False)

    title = Column(String, nullable=False)
    description = Column(Text)
    category = Column(String, default="INVESTIGATION")
    priority = Column(String, default="MEDIUM")
    status = Column(String, default="OPEN")

    due_at = Column(DateTime(timezone=True))
    completed_at = Column(DateTime(timezone=True))

    created_by = Column(String, default="local_analyst")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

class CaseClosureChecklist(Base):
    __tablename__ = "case_closure_checklists"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("incident_cases.id"), unique=True, index=True, nullable=False)

    root_cause = Column(Text)
    evidence_reviewed = Column(Text)
    actions_summary = Column(Text)
    closure_reason = Column(Text)
    closure_decision = Column(String)
    final_severity = Column(String)
    residual_risk = Column(Text)
    closure_approved = Column(Boolean, default=False)
    closure_approved_by = Column(String)
    closure_approved_at = Column(DateTime(timezone=True))

    reviewed_by = Column(String, default="local_analyst")
    reviewed_at = Column(DateTime(timezone=True))

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class CaseAIAnalysis(Base):
    __tablename__ = "case_ai_analyses"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("incident_cases.id"), index=True, nullable=False)

    model = Column(String)
    analysis = Column(Text, nullable=False)
    recommended_status = Column(String)
    recommended_severity = Column(String)
    created_by = Column(String, default="llm")
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class CaseAiGenerationJob(Base):
    __tablename__ = "case_ai_generation_jobs"

    id = Column(Integer, primary_key=True, index=True)
    job_id = Column(String, unique=True, index=True, nullable=False)
    case_id = Column(Integer, ForeignKey("incident_cases.id"), index=True, nullable=False)

    job_type = Column(String, index=True, nullable=False)
    status = Column(String, index=True, nullable=False)

    requested_by_user_id = Column(Integer, index=True)
    requested_by_username = Column(String, index=True)

    result_reference_id = Column(Integer, index=True)
    result_json = Column(Text)
    error = Column(Text)

    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class EventAggregate(Base):
    __tablename__ = "event_aggregates"

    id = Column(Integer, primary_key=True, index=True)
    fingerprint = Column(String, unique=True, index=True, nullable=False)

    source = Column(String, default="wazuh", index=True, nullable=False)
    rule_id = Column(String, index=True)
    rule_description = Column(Text)
    agent = Column(String, index=True)
    location = Column(String, index=True)
    decoder = Column(String, index=True)
    level = Column(Integer)
    severity_bucket = Column(String, index=True)

    first_seen = Column(String, index=True)
    last_seen = Column(String, index=True)
    count = Column(Integer, default=1, nullable=False)

    first_wazuh_doc_id = Column(String)
    last_wazuh_doc_id = Column(String)
    last_incident_id = Column(Integer, index=True)

    sample_event_json = Column(Text)
    last_event_json = Column(Text)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class WorkerHeartbeat(Base):
    __tablename__ = "worker_heartbeats"

    id = Column(Integer, primary_key=True, index=True)
    component = Column(String, unique=True, index=True, nullable=False)

    status = Column(String, default="UNKNOWN")
    last_seen_at = Column(DateTime(timezone=True))
    last_success_at = Column(DateTime(timezone=True))
    last_error_at = Column(DateTime(timezone=True))
    last_error = Column(Text)
    details = Column(Text)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)



class AppUser(Base):
    __tablename__ = "app_users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    display_name = Column(String)
    role = Column(String, default="ANALYST", nullable=False)
    password_hash = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)

    last_login_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class SecurityAuditEvent(Base):
    __tablename__ = "security_audit_events"

    id = Column(Integer, primary_key=True, index=True)

    event_type = Column(String, index=True, nullable=False)
    outcome = Column(String, index=True, nullable=False)

    actor_user_id = Column(Integer, index=True)
    actor_username = Column(String, index=True)
    actor_role = Column(String, index=True)

    target_type = Column(String, index=True)
    target_id = Column(String, index=True)
    target_username = Column(String, index=True)

    method = Column(String)
    path = Column(String)
    client_ip = Column(String)
    user_agent = Column(Text)

    details_json = Column(Text)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class DetectionControlRule(Base):
    __tablename__ = "detection_control_rules"

    id = Column(String, primary_key=True, index=True)

    rule_type = Column(String, index=True, nullable=False)
    name = Column(String, index=True, nullable=False)
    description = Column(Text)
    scope = Column(String, index=True, nullable=False)
    matcher_kind = Column(String, nullable=False)
    matcher_value = Column(Text, nullable=False)
    reason = Column(Text, nullable=False)
    owner = Column(String, index=True, nullable=False)

    enabled = Column(Boolean, default=True, nullable=False)
    status = Column(String, default="ACTIVE", index=True, nullable=False)

    created_by = Column(String)
    updated_by = Column(String)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    deleted_at = Column(DateTime(timezone=True), index=True)

    last_validation_status = Column(String, default="OK", index=True)
    last_validation_message = Column(Text)
    metadata_json = Column(Text)


class DetectionConfigVersion(Base):
    __tablename__ = "detection_config_versions"
    __table_args__ = (
        UniqueConstraint(
            "config_domain",
            "version_number",
            name="uq_detection_config_domain_version",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)

    config_domain = Column(String, index=True, nullable=False)
    version_number = Column(Integer, nullable=False)
    status = Column(String, index=True, nullable=False)

    config_payload = Column(Text, nullable=False)
    config_checksum = Column(String, index=True, nullable=False)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    created_by = Column(String)
    created_reason = Column(Text)

    activated_at = Column(DateTime(timezone=True))
    activated_by = Column(String)

    validation_status = Column(String, index=True)
    validation_errors = Column(Text)
    validation_warnings = Column(Text)
    diff_summary = Column(Text)

    rollback_of_version_id = Column(Integer, index=True)
    source_identifier = Column(String)


class DetectionRuleLifecycleItem(Base):
    __tablename__ = "detection_rule_lifecycle_items"

    id = Column(Integer, primary_key=True, index=True)

    policy_type = Column(String, index=True, nullable=False)
    rule_key = Column(String, index=True, nullable=False)
    version_number = Column(Integer, nullable=False)

    title = Column(String, index=True, nullable=False)
    description = Column(Text)
    content_json = Column(Text, nullable=False)
    state = Column(String, index=True, nullable=False)

    created_by_user_id = Column(Integer, index=True)
    created_by_username = Column(String, index=True)
    updated_by_user_id = Column(Integer, index=True)
    updated_by_username = Column(String, index=True)

    submitted_by_user_id = Column(Integer, index=True)
    submitted_at = Column(DateTime(timezone=True))
    approved_by_user_id = Column(Integer, index=True)
    approved_at = Column(DateTime(timezone=True))
    rejected_by_user_id = Column(Integer, index=True)
    rejected_at = Column(DateTime(timezone=True))
    rejection_reason = Column(Text)
    applied_by_user_id = Column(Integer, index=True)
    applied_at = Column(DateTime(timezone=True))
    disabled_by_user_id = Column(Integer, index=True)
    disabled_at = Column(DateTime(timezone=True))
    disable_reason = Column(Text)

    superseded_by_item_id = Column(Integer, index=True)
    cloned_from_item_id = Column(Integer, index=True)
    related_config_version_id = Column(Integer, index=True)

    validation_status = Column(String, default="not_validated", index=True)
    validation_errors_json = Column(Text)
    validation_warnings_json = Column(Text)

    expires_at = Column(DateTime(timezone=True), index=True)
    owner = Column(String, index=True)
    business_reason = Column(Text)
    risk_note = Column(Text)
    last_hit_at = Column(DateTime(timezone=True))
    hit_count = Column(Integer, default=0, nullable=False)
    source_system = Column(String, index=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class DetectionRuleLifecycleEvent(Base):
    __tablename__ = "detection_rule_lifecycle_events"

    id = Column(Integer, primary_key=True, index=True)

    item_id = Column(Integer, index=True, nullable=False)
    action = Column(String, index=True, nullable=False)
    from_state = Column(String, index=True)
    to_state = Column(String, index=True)
    actor_user_id = Column(Integer, index=True)
    actor_username = Column(String, index=True)
    actor_role = Column(String, index=True)
    comment = Column(Text)
    details_json = Column(Text)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class ServiceOperation(Base):
    __tablename__ = "service_operations"

    id = Column(Integer, primary_key=True, index=True)

    service_key = Column(String, index=True, nullable=False)
    display_name = Column(String)
    operation_type = Column(String, index=True, nullable=False)
    status = Column(String, index=True, nullable=False)

    reason = Column(Text)
    requested_by_user_id = Column(Integer, index=True)
    requested_by_username = Column(String, index=True)
    related_config_version_id = Column(Integer, index=True)

    pre_status = Column(String)
    post_status = Column(String)
    safe_message = Column(Text)
    safe_error = Column(Text)

    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class RemediationProposal(Base):
    __tablename__ = "remediation_proposals"

    id = Column(Integer, primary_key=True, index=True)
    proposal_key = Column(String, unique=True, index=True, nullable=False)

    title = Column(String, nullable=False)
    description = Column(Text)
    action_type = Column(String, index=True, nullable=False)
    status = Column(String, index=True, nullable=False)
    risk_level = Column(String, index=True, nullable=False)
    execution_mode = Column(String, index=True, nullable=False)
    connector_key = Column(String, index=True, nullable=False)

    source_type = Column(String, index=True)
    source_reference_id = Column(String, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), index=True)
    case_id = Column(Integer, ForeignKey("incident_cases.id"), index=True)

    related_alert_ids_json = Column(Text)
    related_event_ids_json = Column(Text)
    related_timeline_event_ids_json = Column(Text)
    related_graph_node_ids_json = Column(Text)

    recommended_by_ai = Column(Boolean, default=False, nullable=False)
    ai_feature_key = Column(String, index=True)
    ai_decision_id = Column(String, index=True)
    ai_data_policy_decision_id = Column(String, index=True)

    reason = Column(Text)
    business_justification = Column(Text)
    expected_impact = Column(Text)
    safety_notes = Column(Text)
    required_approval_role = Column(String)

    created_by_user_id = Column(Integer, index=True)
    created_by_username = Column(String, index=True)
    submitted_by_user_id = Column(Integer, index=True)
    submitted_at = Column(DateTime(timezone=True))
    approved_by_user_id = Column(Integer, index=True)
    approved_by_username = Column(String, index=True)
    approved_at = Column(DateTime(timezone=True))
    rejected_by_user_id = Column(Integer, index=True)
    rejected_by_username = Column(String, index=True)
    rejected_at = Column(DateTime(timezone=True))
    rejection_reason = Column(Text)
    converted_by_user_id = Column(Integer, index=True)
    converted_at = Column(DateTime(timezone=True))
    converted_target_type = Column(String, index=True)
    converted_target_id = Column(String, index=True)

    payload_json = Column(Text)
    safe_summary = Column(Text)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class RemediationProposalEvent(Base):
    __tablename__ = "remediation_proposal_events"

    id = Column(Integer, primary_key=True, index=True)
    proposal_id = Column(Integer, ForeignKey("remediation_proposals.id"), index=True, nullable=False)

    event_type = Column(String, index=True, nullable=False)
    from_status = Column(String, index=True)
    to_status = Column(String, index=True)
    actor_user_id = Column(Integer, index=True)
    actor_username = Column(String, index=True)
    comment = Column(Text)
    metadata_json = Column(Text)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class SoarAlert(Base):
    """A platform alert sent by Alertmanager, open until an administrator validates it.

    Each fingerprint has at most one open row: an alert that keeps coming back
    raises its counter instead of adding a line to the queue.
    """

    __tablename__ = "soar_alerts"
    __table_args__ = (
        Index(
            "uq_soar_alerts_open_fingerprint",
            "fingerprint",
            unique=True,
            postgresql_where=text("validated_at IS NULL"),
            sqlite_where=text("validated_at IS NULL"),
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    fingerprint = Column(String, index=True, nullable=False)

    alert_name = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    service = Column(String)
    status = Column(String, nullable=False)
    summary = Column(Text)
    description = Column(Text)

    occurrences = Column(Integer, default=1, nullable=False)
    first_started_at = Column(DateTime(timezone=True), nullable=False)
    last_started_at = Column(DateTime(timezone=True), nullable=False)
    resolved_at = Column(DateTime(timezone=True))

    validated_by_user_id = Column(Integer)
    validated_by_username = Column(String)
    validated_at = Column(DateTime(timezone=True), index=True)
    validation_note = Column(Text)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class SoarDevice(Base):
    """A router, switch or firewall that the SOC may read and, if enabled, act on."""

    __tablename__ = "soar_devices"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, nullable=False)
    skill = Column(String, nullable=False)
    address = Column(String, unique=True, nullable=False)
    port = Column(Integer, nullable=False)
    username = Column(String)
    enabled = Column(Boolean, default=True, nullable=False)
    # Reading a device does not give the right to change it.
    actions_enabled = Column(Boolean, default=False, nullable=False)

    # The key or certificate of the device. The SOC logs in only after an
    # administrator confirmed it, and stops if the device shows another one.
    identity = Column(String)
    identity_seen = Column(String)
    identity_confirmed_by_username = Column(String)
    identity_confirmed_at = Column(DateTime(timezone=True))

    status = Column(String, default="NEW", nullable=False)
    status_detail = Column(Text)
    facts_json = Column(Text)
    check_requested_at = Column(DateTime(timezone=True))
    last_checked_at = Column(DateTime(timezone=True))
    last_ok_at = Column(DateTime(timezone=True))

    # Devices that download the block list identify themselves with a token.
    list_token_hash = Column(String)
    # The token of a new setup. The one before works until the device uses this.
    new_list_token_hash = Column(String)
    list_read_at = Column(DateTime(timezone=True))

    created_by_username = Column(String)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class SoarAction(Base):
    """One change on one device: asked for, tried without effect, approved, in force, ended."""

    __tablename__ = "soar_actions"
    __table_args__ = (
        Index(
            "uq_soar_actions_open_target",
            "device_id",
            "action",
            "target",
            unique=True,
            postgresql_where=text("closed_at IS NULL"),
            sqlite_where=text("closed_at IS NULL"),
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    # The name stays readable after the device is deleted.
    device_id = Column(Integer, ForeignKey("soar_devices.id", ondelete="SET NULL"), index=True)
    device_name = Column(String, nullable=False)
    skill = Column(String, nullable=False)
    action = Column(String, nullable=False)
    target = Column(String, index=True, nullable=False)
    minutes = Column(Integer, nullable=False)
    reason = Column(Text, nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), index=True)
    requested_via = Column(String, default="WEB", nullable=False)

    state = Column(String, index=True, nullable=False)
    # Something an administrator should look at while the action is open.
    problem = Column(Text)
    # Why it ended, or why it failed.
    outcome = Column(Text)

    # What the dry run found: {"ok", "steps", "problems", "warnings", "place"}.
    dry_run_json = Column(Text)
    dry_run_ok = Column(Boolean)
    dry_run_at = Column(DateTime(timezone=True))

    requested_by_user_id = Column(Integer, index=True)
    requested_by_username = Column(String)
    decided_by_username = Column(String)
    decided_at = Column(DateTime(timezone=True))
    decision_note = Column(Text)
    approval_expires_at = Column(DateTime(timezone=True))
    removed_by_username = Column(String)

    applied_at = Column(DateTime(timezone=True))
    expires_at = Column(DateTime(timezone=True))
    verified_at = Column(DateTime(timezone=True))
    next_check_at = Column(DateTime(timezone=True))
    closed_at = Column(DateTime(timezone=True), index=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class SoarLookup(Base):
    """A question to the devices: where is this address connected?"""

    __tablename__ = "soar_lookups"

    id = Column(Integer, primary_key=True, index=True)
    address = Column(String, nullable=False)
    status = Column(String, default="PENDING", index=True, nullable=False)
    result_json = Column(Text)
    requested_by_user_id = Column(Integer, index=True)
    requested_by_username = Column(String)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    finished_at = Column(DateTime(timezone=True))


class InvestigationSessionRecord(Base):
    __tablename__ = "investigation_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String, unique=True, index=True, nullable=False)
    incident_id = Column(Integer, index=True, nullable=False)

    status = Column(String, index=True, nullable=False)
    generated_by = Column(String, default="system")
    model_name = Column(String)
    parent_session_id = Column(String, index=True)

    investigation_version = Column(Integer, default=1, nullable=False)
    enrichment_pass_count = Column(Integer, default=0, nullable=False)
    fallback_used = Column(Boolean, default=False, nullable=False)

    confidence_score = Column(Integer)
    confidence_level = Column(String, index=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class InvestigationSnapshotRecord(Base):
    __tablename__ = "investigation_snapshots"

    id = Column(Integer, primary_key=True, index=True)
    snapshot_id = Column(String, unique=True, index=True, nullable=False)
    session_id = Column(String, ForeignKey("investigation_sessions.session_id"), index=True, nullable=False)

    snapshot_type = Column(String, default="BRIEF", index=True, nullable=False)
    investigation_version = Column(Integer, default=1, nullable=False)
    investigation_payload = Column(Text, nullable=False)

    evidence_count = Column(Integer, default=0, nullable=False)
    hypothesis_count = Column(Integer, default=0, nullable=False)
    recommended_check_count = Column(Integer, default=0, nullable=False)
    recommended_action_count = Column(Integer, default=0, nullable=False)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class InvestigationHypothesisHistoryRecord(Base):
    __tablename__ = "investigation_hypothesis_history"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String, ForeignKey("investigation_sessions.session_id"), index=True, nullable=False)
    hypothesis_id = Column(String, index=True, nullable=False)

    investigation_version = Column(Integer, default=1, nullable=False)
    hypothesis_status = Column(String, index=True)
    confidence_score = Column(Integer)
    claim_classification = Column(String, index=True)

    supporting_evidence_count = Column(Integer, default=0, nullable=False)
    contradictory_evidence_count = Column(Integer, default=0, nullable=False)
    missing_evidence_count = Column(Integer, default=0, nullable=False)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class InvestigationConfidenceHistoryRecord(Base):
    __tablename__ = "investigation_confidence_history"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String, ForeignKey("investigation_sessions.session_id"), index=True, nullable=False)
    snapshot_id = Column(String, index=True)

    investigation_version = Column(Integer, default=1, nullable=False)
    previous_score = Column(Integer)
    new_score = Column(Integer)
    previous_level = Column(String)
    new_level = Column(String, index=True)
    reason = Column(Text)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class InvestigationRetrievalHistoryRecord(Base):
    __tablename__ = "investigation_retrieval_history"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String, ForeignKey("investigation_sessions.session_id"), index=True, nullable=False)

    investigation_version = Column(Integer, default=1, nullable=False)
    enrichment_pass = Column(Integer, default=0, nullable=False)
    request_id = Column(String, index=True)
    retrieval_type = Column(String, index=True)
    retrieval_status = Column(String, index=True)
    duration_ms = Column(Integer, default=0, nullable=False)
    evidence_count = Column(Integer, default=0, nullable=False)
    limits_applied_json = Column(Text)
    failures_json = Column(Text)
    audit_summary = Column(Text)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class InvestigationSimilarityHistoryRecord(Base):
    __tablename__ = "investigation_similarity_history"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String, ForeignKey("investigation_sessions.session_id"), index=True, nullable=False)

    investigation_version = Column(Integer, default=1, nullable=False)
    incident_id = Column(Integer, index=True, nullable=False)
    related_incident_id = Column(Integer, index=True, nullable=False)
    similarity_score = Column(Integer, default=0, nullable=False)
    similarity_strength = Column(String, index=True)
    signals_json = Column(Text)
    recurring_entities_json = Column(Text)
    recurring_patterns_json = Column(Text)
    rationale = Column(Text)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class InvestigationFeedbackRecord(Base):
    __tablename__ = "investigation_feedback"

    id = Column(Integer, primary_key=True, index=True)
    feedback_id = Column(String, unique=True, index=True, nullable=False)
    session_id = Column(String, ForeignKey("investigation_sessions.session_id"), index=True, nullable=False)

    analyst = Column(String, index=True)
    feedback_type = Column(String, index=True, nullable=False)
    feedback_text = Column(Text)
    confidence_override = Column(Integer)
    hypothesis_reference = Column(String, index=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

class WazuhIngestWatermark(Base):
    __tablename__ = "wazuh_ingest_watermarks"

    id = Column(Integer, primary_key=True, index=True)
    component = Column(String, unique=True, index=True, nullable=False)

    last_timestamp = Column(String, index=True)
    last_doc_id = Column(String)

    last_poll_at = Column(DateTime(timezone=True))
    last_success_at = Column(DateTime(timezone=True))
    last_error_at = Column(DateTime(timezone=True))
    last_error = Column(Text)

    alerts_seen = Column(Integer, default=0)
    alerts_processed = Column(Integer, default=0)
    alerts_skipped = Column(Integer, default=0)
    total_processed = Column(Integer, default=0)

    details = Column(Text)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
