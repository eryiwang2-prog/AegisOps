from collections.abc import AsyncIterator
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, String, Text, UniqueConstraint, func, select, text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PGUUID
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from secops_soar.config import get_settings

DEFAULT_TENANT_ID = UUID("019ab3fe-3fe8-71cb-a1dd-2e0bd9df2190")


class Base(DeclarativeBase):
    pass


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), index=True, default=DEFAULT_TENANT_ID)
    incident_no: Mapped[str] = mapped_column(String(64), index=True)
    cve_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(500))
    summary: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(32), default="high")
    status: Mapped[str] = mapped_column(String(32), default="remediating", index=True)
    commander: Mapped[str] = mapped_column(String(128), default="admin")
    trigger_source: Mapped[str] = mapped_column(String(64), default="manual")
    sla_deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    linked_rule_ids: Mapped[list] = mapped_column(JSONB, default=list)
    battle_report_snapshot: Mapped[dict] = mapped_column(JSONB, default=dict)
    battle_report_revision: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (UniqueConstraint("tenant_id", "incident_no"),)


class IncidentTimeline(Base):
    __tablename__ = "incident_timelines"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), index=True, default=DEFAULT_TENANT_ID)
    incident_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    sequence_no: Mapped[int] = mapped_column(BigInteger)
    category: Mapped[str] = mapped_column(String(32), index=True)
    action_type: Mapped[str] = mapped_column(String(64), index=True)
    level: Mapped[str] = mapped_column(String(16), default="info")
    title: Mapped[str] = mapped_column(String(500))
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor_snapshot: Mapped[dict] = mapped_column(JSONB, default=dict)
    detail_snapshot: Mapped[dict] = mapped_column(JSONB, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (UniqueConstraint("incident_id", "sequence_no"),)


class EnterpriseAsset(Base):
    __tablename__ = "enterprise_assets"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    hostname: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    ip_address: Mapped[str] = mapped_column(String(64))
    business_unit: Mapped[str] = mapped_column(String(128), index=True)
    owner: Mapped[str] = mapped_column(String(128))
    vendor: Mapped[str] = mapped_column(String(128), index=True)
    product: Mapped[str] = mapped_column(String(128), index=True)
    version: Mapped[str] = mapped_column(String(64), default="")
    ecosystem: Mapped[str] = mapped_column(String(64), default="General / CNA")
    edr_status: Mapped[str] = mapped_column(String(32), default="online")
    waf_protected: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class IncidentWorkOrder(Base):
    __tablename__ = "incident_work_orders"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    work_order_no: Mapped[str] = mapped_column(String(64), index=True)
    asset_id: Mapped[UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("enterprise_assets.id", ondelete="SET NULL"), nullable=True
    )
    hostname: Mapped[str] = mapped_column(String(128))
    ip_address: Mapped[str] = mapped_column(String(64), default="-")
    business_unit: Mapped[str] = mapped_column(String(128), index=True)
    owner: Mapped[str] = mapped_column(String(128))
    component: Mapped[str] = mapped_column(String(200), default="")
    status: Mapped[str] = mapped_column(String(32), default="unclaimed", index=True)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")
    external_ticket_system: Mapped[str] = mapped_column(String(64), default="")
    external_ticket_id: Mapped[str] = mapped_column(String(128), default="", index=True)
    external_ticket_url: Mapped[str] = mapped_column(String(500), default="")
    external_sync_status: Mapped[str] = mapped_column(String(32), default="unsynced")
    external_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SoarResponder(Base):
    __tablename__ = "soar_responders"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(128), index=True)
    role: Mapped[str] = mapped_column(String(64), default="安全运维")
    business_unit: Mapped[str] = mapped_column(String(128), default="安全运营中心", index=True)
    phone: Mapped[str] = mapped_column(String(64), default="")
    email: Mapped[str] = mapped_column(String(160), default="")
    im_user_id: Mapped[str] = mapped_column(String(128), default="")
    on_call: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SoarPlaybook(Base):
    __tablename__ = "soar_playbooks"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    trigger_severities: Mapped[list] = mapped_column(JSONB, default=lambda: ["critical", "high"])
    commander_name: Mapped[str] = mapped_column(String(128), default="admin")
    sla_hours: Mapped[int] = mapped_column(BigInteger, default=4)
    steps_json: Mapped[list] = mapped_column(JSONB, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SoarPlaybookRun(Base):
    __tablename__ = "soar_playbook_runs"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    playbook_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    playbook_name: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(32), default="SUCCESS")
    step_results_json: Mapped[list] = mapped_column(JSONB, default=list)
    executed_by: Mapped[str] = mapped_column(String(128), default="admin")
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SoarImApp(Base):
    __tablename__ = "soar_im_apps"

    platform: Mapped[str] = mapped_column(String(32), primary_key=True)  # feishu | dingtalk | wecom
    app_id: Mapped[str] = mapped_column(String(200), default="")
    app_secret: Mapped[str] = mapped_column(String(300), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SoarChatGroup(Base):
    __tablename__ = "soar_chat_groups"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    platform: Mapped[str] = mapped_column(String(32))
    chat_id: Mapped[str] = mapped_column(String(200))
    chat_name: Mapped[str] = mapped_column(String(255))
    members_json: Mapped[list] = mapped_column(JSONB, default=list)
    created_by: Mapped[str] = mapped_column(String(128), default="admin")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SoarTicketConnector(Base):
    __tablename__ = "soar_ticket_connectors"

    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(160), unique=True)
    platform: Mapped[str] = mapped_column(String(32), default="jira")
    base_url: Mapped[str] = mapped_column(String(500))
    auth_type: Mapped[str] = mapped_column(String(32), default="bearer")
    auth_username: Mapped[str] = mapped_column(String(160), default="")
    auth_secret: Mapped[str] = mapped_column(String(400), default="")
    auth_header: Mapped[str] = mapped_column(String(64), default="X-API-Key")
    project_key: Mapped[str] = mapped_column(String(64), default="")
    issue_type: Mapped[str] = mapped_column(String(64), default="Task")
    custom_headers_json: Mapped[dict] = mapped_column(JSONB, default=dict)
    payload_template: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    last_test_status: Mapped[str] = mapped_column(String(32), default="")
    last_test_message: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


settings = get_settings()
engine = create_async_engine(settings.database_url, pool_pre_ping=True)
session_factory = async_sessionmaker(engine, expire_on_commit=False)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        yield session


INITIAL_ASSETS = [
    ("edge-nginx-prod-01", "10.21.8.31", "互联网接入区", "张伟", "Nginx", "NGINX", "1.26.2", "General / CNA", True),
    ("api-gateway-prod-02", "10.18.4.16", "API网关", "李明", "Apache Software Foundation", "Tomcat", "10.1.34", "Maven", True),
    ("pay-core-linux-01", "10.18.9.28", "支付业务线", "王芳", "Linux", "Linux", "6.1.82", "General / CNA", False),
    ("order-win-ad-01", "10.35.2.19", "订单业务线", "赵强", "Microsoft", "Windows Server", "2022", "General / CNA", False),
    ("member-java-prod-03", "10.35.7.47", "会员业务线", "刘洋", "Oracle Corporation", "Java SE", "17.0.11", "Maven", True),
    ("k8s-ctrl-prod-01", "10.60.12.10", "云原生平台", "陈晨", "Linux", "Kubernetes", "1.30.4", "Go", False),
    ("cache-redis-prod-01", "10.42.7.18", "缓存平台", "周杰", "Redis", "Redis", "7.2.4", "General / CNA", False),
    ("sec-fortigate-gw-01", "10.10.1.1", "边界安全域", "吴敏", "Fortinet", "FortiOS", "7.4.3", "General / CNA", True),
    ("office-chrome-mac-01", "10.88.3.42", "办公终端域", "孙丽", "Google", "Chrome", "131.0", "General / CNA", False),
    ("web-next-portal-01", "10.22.5.14", "门户业务线", "郑涛", "Vercel", "Next.js", "15.2.0", "npm", True),
]


INITIAL_RESPONDERS = [
    ("张伟", "一线值班", "互联网接入区", "13800001001", "zhangwei@corp.local", "ou_zhangwei", True),
    ("李明", "二线安全", "API网关", "13800001002", "liming@corp.local", "ou_liming", True),
    ("王芳", "业务运维", "支付业务线", "13800001003", "wangfang@corp.local", "ou_wangfang", True),
    ("赵强", "业务开发", "订单业务线", "13800001004", "zhaoqiang@corp.local", "ou_zhaoqiang", True),
    ("陈晨", "产研", "云原生平台", "13800001005", "chenchen@corp.local", "ou_chenchen", True),
    ("周磊", "安全负责人", "安全中心", "13800001006", "zhoulei@corp.local", "ou_zhoulei", True),
]

DEFAULT_PLAYBOOK_STEPS = [
    {
        "id": "step_l1_triage",
        "name": "一线值班初判与受影响资产核查",
        "type": "role_assign",
        "target_role": "一线值班",
        "assignees": [],
        "enabled": True,
        "config": {"task_note": "请在15分钟内确认告警真实性、核对暴露面并同步二线安全"},
    },
    {
        "id": "step_asset",
        "name": "企业资产台账自动碰撞与业务运维派单",
        "type": "asset_match",
        "target_role": "业务运维",
        "assignees": [],
        "enabled": True,
        "config": {"auto_assign_on_call": True},
    },
    {
        "id": "step_ai_rules",
        "name": "二线安全关联检测/防护/监控AI规则",
        "type": "ai_rule_bind",
        "target_role": "二线安全",
        "assignees": [],
        "enabled": True,
        "config": {"apply_waf_patch": True},
    },
    {
        "id": "step_dev_fix",
        "name": "业务开发与产研漏洞补丁修复派单",
        "type": "role_assign",
        "target_role": "业务开发",
        "assignees": [],
        "enabled": True,
        "config": {"task_note": "请评估受影响组件版本并安排补丁升级或配置加固"},
    },
    {
        "id": "step_im_push",
        "name": "推送应急通知至IM群Webhook并@相关人员",
        "type": "im_webhook",
        "target_role": "安全负责人",
        "assignees": [],
        "enabled": True,
        "config": {
            "platform": "feishu",
            "webhook_url": "",
            "secret": "",
            "mention_all": False,
        },
    },
    {
        "id": "step_http_api",
        "name": "回调外部工单/WAF自动化接口",
        "type": "http_callback",
        "target_role": "",
        "assignees": [],
        "enabled": False,
        "config": {
            "method": "POST",
            "url": "",
            "headers": {"Content-Type": "application/json"},
            "body_template": "{\"incident_no\":\"{{incident_no}}\",\"cve_id\":\"{{cve_id}}\",\"severity\":\"{{severity}}\",\"title\":\"{{title}}\",\"commander\":\"{{commander}}\",\"target_role\":\"{{target_role}}\",\"assignees\":\"{{assignees}}\"}",
        },
    },
]


async def create_schema() -> None:
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        for ddl in (
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_ticket_system VARCHAR(64) DEFAULT ''",
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_ticket_id VARCHAR(128) DEFAULT ''",
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_ticket_url VARCHAR(500) DEFAULT ''",
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_sync_status VARCHAR(32) DEFAULT 'unsynced'",
            "ALTER TABLE incident_work_orders ADD COLUMN IF NOT EXISTS external_synced_at TIMESTAMPTZ NULL",
            "CREATE INDEX IF NOT EXISTS ix_incident_work_orders_external_ticket_id ON incident_work_orders (external_ticket_id)",
        ):
            await connection.execute(text(ddl))
    async with session_factory() as session:
        existing_asset = await session.scalar(select(func.count()).select_from(EnterpriseAsset))
        if not existing_asset:
            for h, ip, bu, owner, vendor, prod, ver, eco, waf in INITIAL_ASSETS:
                session.add(
                    EnterpriseAsset(
                        hostname=h,
                        ip_address=ip,
                        business_unit=bu,
                        owner=owner,
                        vendor=vendor,
                        product=prod,
                        version=ver,
                        ecosystem=eco,
                        edr_status="online",
                        waf_protected=waf,
                    )
                )
        existing_resp = await session.scalar(select(func.count()).select_from(SoarResponder))
        if not existing_resp:
            for name, role, bu, phone, email, im_uid, on_call in INITIAL_RESPONDERS:
                session.add(
                    SoarResponder(
                        name=name,
                        role=role,
                        business_unit=bu,
                        phone=phone,
                        email=email,
                        im_user_id=im_uid,
                        on_call=on_call,
                    )
                )
        else:
            await session.execute(
                text(
                    "UPDATE soar_responders SET role = CASE name "
                    "WHEN '张伟' THEN '一线值班' "
                    "WHEN '李明' THEN '二线安全' "
                    "WHEN '王芳' THEN '业务运维' "
                    "WHEN '赵强' THEN '业务开发' "
                    "WHEN '陈晨' THEN '产研' "
                    "ELSE role END "
                    "WHERE role IN ('应急总指挥', '安全负责人', '网关/中间件负责人', '核心系统运维', '系统运维', '基础设施安全', '云原生安全专家', '容器/K8s运维')"
                )
            )
            has_lead = await session.scalar(
                select(func.count()).select_from(SoarResponder).where(SoarResponder.role == "安全负责人")
            )
            if not has_lead:
                session.add(
                    SoarResponder(
                        name="周磊",
                        role="安全负责人",
                        business_unit="安全中心",
                        phone="13800001006",
                        email="zhoulei@corp.local",
                        im_user_id="ou_zhoulei",
                        on_call=True,
                    )
                )
        existing_pb = await session.scalar(select(func.count()).select_from(SoarPlaybook))
        if not existing_pb:
            session.add(
                SoarPlaybook(
                    name="P0/高危漏洞标准应急编排流程",
                    description="自动碰撞企业资产并指派值班负责人 → 关联AI检测/防护/监控规则 → 实时推送IM作战群Webhook → 可选回调外部工单/WAF接口",
                    enabled=True,
                    is_default=True,
                    trigger_severities=["critical", "high"],
                    commander_name="张伟",
                    sla_hours=4,
                    steps_json=DEFAULT_PLAYBOOK_STEPS,
                )
            )
        await session.commit()


async def dispose_database() -> None:
    await engine.dispose()
