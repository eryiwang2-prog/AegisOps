from typing import Literal

from pydantic import BaseModel, Field

from secops_soar.adapters.im.base import IMPlatform


class RenderResponse(BaseModel):
    platform: IMPlatform
    content_type: str
    supports_in_place_update: bool
    payload: dict


class DemoEventRequest(BaseModel):
    category: str = Field(default="remediation", max_length=32)
    action_type: str = Field(default="work_order.updated", max_length=64)
    level: Literal["info", "warning", "error", "critical"] = "info"
    title: str = Field(min_length=1, max_length=500)
    summary: str | None = None
    actor_name: str = Field(default="安全运维", max_length=128)


class CreateIncidentRequest(BaseModel):
    cve_id: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=500)
    summary: str | None = None
    severity: Literal["critical", "high", "medium", "low"] | None = None
    commander: str = Field(default="admin", max_length=128)
    trigger_source: str = Field(default="manual", max_length=64)
    sla_hours: int | None = Field(default=None, ge=1, le=720)
    playbook_id: str | None = Field(default=None, max_length=64)


class UpdateIncidentStatusRequest(BaseModel):
    status: Literal["triage", "remediating", "verifying", "closed"]
    note: str = Field(default="", max_length=500)
    actor_name: str = Field(default="admin", max_length=128)


class LinkRuleRequest(BaseModel):
    rule_id: str = Field(min_length=1, max_length=128)
    rule_title: str = Field(min_length=1, max_length=300)
    rule_type: str = Field(min_length=1, max_length=64)
    apply_waf_patch: bool = False
    actor_name: str = Field(default="admin", max_length=128)


class UpdateWorkOrderRequest(BaseModel):
    status: Literal["unclaimed", "claimed", "waf_patched", "upgraded", "verified", "exempted"]
    note: str = Field(default="", max_length=500)
    actor_name: str = Field(default="admin", max_length=128)


class CreateAssetRequest(BaseModel):
    hostname: str = Field(min_length=2, max_length=128)
    ip_address: str = Field(min_length=3, max_length=64)
    business_unit: str = Field(min_length=1, max_length=128)
    owner: str = Field(min_length=1, max_length=128)
    vendor: str = Field(min_length=1, max_length=128)
    product: str = Field(min_length=1, max_length=128)
    version: str = Field(default="", max_length=64)
    ecosystem: str = Field(default="General / CNA", max_length=64)
    edr_status: Literal["online", "offline"] = "online"
    waf_protected: bool = False


class DispatchBattleReportRequest(BaseModel):
    platforms: list[IMPlatform] = Field(default_factory=lambda: [IMPlatform.DINGTALK, IMPlatform.FEISHU, IMPlatform.WECOM])
    actor_name: str = Field(default="admin", max_length=128)


class ResponderRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    role: str = Field(default="安全运维", max_length=64)
    business_unit: str = Field(default="安全运营中心", max_length=128)
    phone: str = Field(default="", max_length=64)
    email: str = Field(default="", max_length=160)
    im_user_id: str = Field(default="", max_length=128)
    on_call: bool = True


class PlaybookRequest(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=1000)
    enabled: bool = True
    is_default: bool = False
    trigger_severities: list[str] = Field(default_factory=lambda: ["critical", "high"])
    commander_name: str = Field(default="admin", max_length=128)
    sla_hours: int = Field(default=4, ge=1, le=720)
    steps_json: list[dict] = Field(default_factory=list)


class RunPlaybookRequest(BaseModel):
    playbook_id: str = Field(min_length=1, max_length=64)
    actor_name: str = Field(default="admin", max_length=128)


class TicketConnectorRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    platform: Literal["jira", "servicenow", "feishu_approval", "dingtalk_oa", "zentao", "custom_rest"] = "jira"
    base_url: str = Field(min_length=1, max_length=500)
    auth_type: Literal["none", "bearer", "basic", "api_key"] = "bearer"
    auth_username: str = Field(default="", max_length=160)
    auth_secret: str = Field(default="", max_length=400)
    auth_header: str = Field(default="X-API-Key", max_length=64)
    project_key: str = Field(default="", max_length=64)
    issue_type: str = Field(default="Task", max_length=64)
    custom_headers_json: dict = Field(default_factory=dict)
    payload_template: str = Field(default="", max_length=8000)
    enabled: bool = True
    is_default: bool = False


class DispatchExternalTicketRequest(BaseModel):
    connector_id: str | None = Field(default=None, max_length=64)
    priority_override: str = Field(default="", max_length=64)
    extra_note: str = Field(default="", max_length=500)
    actor_name: str = Field(default="admin", max_length=128)


class ExternalTicketCallbackRequest(BaseModel):
    work_order_no: str | None = Field(default=None, max_length=64)
    external_ticket_id: str | None = Field(default=None, max_length=128)
    status: str = Field(min_length=1, max_length=64)
    note: str = Field(default="", max_length=500)
    actor_name: str = Field(default="ITSM Webhook", max_length=128)
