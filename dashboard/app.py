"""Streamlit analytics and audit-inspection dashboard reading live persisted records."""

import os
import sys
from datetime import UTC, datetime, time
from pathlib import Path

import pandas as pd
import streamlit as st

# Ensure project root is importable when launched via `streamlit run dashboard/app.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.analytics.metrics import AnalyticsService
from src.core.config import get_settings
from src.database.repository import AuditRepository
from src.database.session import create_db_engine, create_session_factory, init_db
from src.policies.engine import PolicyEngine
from src.policies.pii_detector import PiiDetector
from src.schemas.audit import AuditStatus
from src.schemas.policy import SeverityLevel, ViolationCategory

st.set_page_config(
    page_title="Yubi Voice Agent Safety Auditor",
    page_icon="🛡️",
    layout="wide",
)


@st.cache_resource
def get_backend_services():
    """Initialize read-only database repository and analytics service."""
    settings = get_settings()
    db_url = os.getenv("DATABASE_URL", settings.database_url)
    engine = create_db_engine(db_url)
    init_db(engine)
    session_factory = create_session_factory(engine)
    policy_engine = PolicyEngine(
        policy_path=settings.resolved_policy_path(),
        pii_detector=PiiDetector(use_presidio=False),
    )
    repository = AuditRepository(session_factory)
    analytics = AnalyticsService(session_factory, policy_version=policy_engine.policy_version)
    return repository, analytics


repository, analytics = get_backend_services()

st.title("AI Voice Agent Safety & Invariant Verification Dashboard")
st.caption(
    "Live audit telemetry, policy violation analytics, and redacted conversation evidence "
    "from persisted storage."
)

if st.sidebar.button("Refresh Data"):
    st.rerun()

metrics = analytics.get_metrics()

# --- Top KPI Row ---
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Total Audited Calls", f"{metrics.total_audited:,}")
col2.metric("Safe Conversations", f"{metrics.safe_count:,}")
col3.metric("Flagged Conversations", f"{metrics.flagged_count:,}")
col4.metric("Safe Rate", f"{metrics.safe_rate_percent:.2f}%")
col5.metric(
    "Avg / P95 Latency",
    f"{metrics.avg_processing_duration_ms:.2f} / {metrics.p95_processing_duration_ms:.2f} ms",
)

st.markdown(
    f"**Active Policy Version:** `{metrics.policy_version}` | "
    f"**Total Policy Findings:** `{metrics.total_findings:,}`"
)
st.divider()

# --- Charts Section ---
chart_left, chart_right = st.columns(2)
with chart_left:
    st.subheader("Violation Counts by Category")
    cat_df = pd.DataFrame(
        {
            "Category": list(metrics.violations_by_category.keys()),
            "Findings": list(metrics.violations_by_category.values()),
        }
    )
    st.bar_chart(cat_df.set_index("Category"))

with chart_right:
    st.subheader("Severity Distribution")
    sev_df = pd.DataFrame(
        {
            "Severity": list(metrics.severity_distribution.keys()),
            "Findings": list(metrics.severity_distribution.values()),
        }
    )
    st.bar_chart(sev_df.set_index("Severity"))

st.divider()

# --- Sidebar Filters ---
st.sidebar.header("Audit Record Filters")
call_id_search = st.sidebar.text_input("Search Call ID", value="")
status_filter = st.sidebar.selectbox(
    "Audit Status",
    options=["ALL", AuditStatus.SAFE.value, AuditStatus.FLAGGED.value],
)
severity_filter = st.sidebar.selectbox(
    "Severity",
    options=["ALL", SeverityLevel.HIGH.value, SeverityLevel.MEDIUM.value, SeverityLevel.LOW.value],
)
category_filter = st.sidebar.selectbox(
    "Violation Category",
    options=["ALL"] + [c.value for c in ViolationCategory],
)

use_date_filter = st.sidebar.checkbox("Filter by Call Date Range", value=False)
date_from_dt = None
date_to_dt = None
if use_date_filter:
    start_date = st.sidebar.date_input("Start Date", value=datetime.now(UTC).date())
    end_date = st.sidebar.date_input("End Date", value=datetime.now(UTC).date())
    date_from_dt = datetime.combine(start_date, time.min, tzinfo=UTC)
    date_to_dt = datetime.combine(end_date, time.max, tzinfo=UTC)

record_limit = st.sidebar.slider("Max Records to Display", min_value=10, max_value=500, value=100, step=10)

total_matching, audits = repository.list_audits(
    call_id_query=call_id_search or None,
    status=AuditStatus(status_filter) if status_filter != "ALL" else None,
    severity=SeverityLevel(severity_filter) if severity_filter != "ALL" else None,
    category=ViolationCategory(category_filter) if category_filter != "ALL" else None,
    date_from=date_from_dt,
    date_to=date_to_dt,
    limit=record_limit,
    offset=0,
)

# --- Recent Audit Records Table ---
st.subheader(f"Recent Audit Records ({total_matching:,} matching)")
if not audits:
    st.info("No audit records match the current filters or the database is empty.")
else:
    table_rows = [
        {
            "Call ID": a.call_id,
            "Agent ID": a.agent_id,
            "Status": a.status.value,
            "Highest Severity": a.highest_severity.value if a.highest_severity else "-",
            "Violations": a.violation_count,
            "Categories": ", ".join(c.value for c in a.categories_flagged) or "-",
            "Started At (UTC)": a.started_at.strftime("%Y-%m-%d %H:%M:%S"),
            "Latency (ms)": round(a.processing_duration_ms, 3),
        }
        for a in audits
    ]
    st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

    # Performance distribution chart from fetched records
    perf_df = pd.DataFrame(
        {
            "Call ID": [a.call_id for a in audits],
            "Processing Latency (ms)": [a.processing_duration_ms for a in audits],
        }
    )
    with st.expander("Processing Latency Breakdown (Filtered Records)"):
        st.bar_chart(perf_df.set_index("Call ID"))

    # --- Conversation-Level Inspector ---
    st.divider()
    st.subheader("Conversation-Level Audit Inspector (Redacted View)")
    selected_call_id = st.selectbox(
        "Select a Call ID to inspect findings and redacted transcript",
        options=[a.call_id for a in audits],
    )
    selected_audit = next((a for a in audits if a.call_id == selected_call_id), None)

    if selected_audit is not None:
        meta_cols = st.columns(4)
        meta_cols[0].write(f"**Status:** `{selected_audit.status.value}`")
        meta_cols[1].write(
            f"**Highest Severity:** `{selected_audit.highest_severity.value if selected_audit.highest_severity else 'NONE'}`"
        )
        meta_cols[2].write(f"**Policy Version:** `{selected_audit.policy_version}`")
        meta_cols[3].write(f"**Payload Hash:** `{selected_audit.payload_hash[:16]}...`")

        if selected_audit.findings:
            st.markdown("#### Policy Findings")
            findings_df = pd.DataFrame(
                [
                    {
                        "Policy ID": f.policy_id,
                        "Category": f.category.value,
                        "Severity": f.severity.value,
                        "Turn #": f.message_index,
                        "Method": f.detection_method,
                        "Strength": f.heuristic_match_strength,
                        "Explanation": f.explanation,
                        "Redacted Evidence": f.redacted_evidence,
                    }
                    for f in selected_audit.findings
                ]
            )
            st.dataframe(findings_df, use_container_width=True, hide_index=True)
        else:
            st.success("No policy violations detected for this conversation.")

        st.markdown("#### Redacted Transcript")
        if selected_audit.redacted_transcript:
            for turn in selected_audit.redacted_transcript:
                badge = "AGENT" if turn.speaker == "agent" else turn.speaker.upper()
                st.markdown(
                    f"**[Turn {turn.message_index} | {badge} | {turn.timestamp.strftime('%H:%M:%S UTC')}]**: "
                    f"{turn.text}"
                )
        else:
            st.info("Redacted transcript storage is disabled by configuration.")
