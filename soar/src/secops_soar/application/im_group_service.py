from typing import Any

import httpx


async def create_real_im_group(
    *,
    platform: str,
    app_id: str,
    app_secret: str,
    group_name: str,
    description: str,
    owner_im_id: str,
    member_im_ids: list[str],
) -> dict[str, Any]:
    """Call real Feishu / DingTalk / WeCom OpenAPI to create an incident chat group."""
    plat = (platform or "").lower().strip()
    if not app_id.strip() or not app_secret.strip():
        raise ValueError(f"尚未配置 {plat} 企业自建应用 AppID / AppSecret，请先点击「配置应用凭证」填入真实凭证")
    clean_members = [m.strip() for m in member_im_ids if m and m.strip()]
    if not clean_members:
        raise ValueError("所选人员均未填写 IM UserID，请先在「人员与值班」中补充飞书/钉钉/企微 UserID")

    async with httpx.AsyncClient(timeout=15.0) as client:
        if plat == "feishu":
            tok_resp = await client.post(
                "https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal",
                json={"app_id": app_id.strip(), "app_secret": app_secret.strip()},
            )
            tok_data = tok_resp.json()
            if tok_resp.status_code >= 400 or tok_data.get("code", -1) != 0:
                raise ValueError(f"飞书鉴权失败：{tok_data.get('msg') or tok_resp.text[:180]}")
            token = tok_data["tenant_access_token"]
            id_type = "open_id" if any(m.startswith("ou_") for m in clean_members) else "user_id"
            create_resp = await client.post(
                f"https://open.feishu.cn/open-apis/im/v1/chats?user_id_type={id_type}",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "name": group_name[:80],
                    "description": description[:200],
                    "user_id_list": clean_members,
                    "owner_id": owner_im_id.strip() if owner_im_id.strip() in clean_members else clean_members[0],
                    "chat_mode": "group",
                    "chat_type": "private",
                },
            )
            cdata = create_resp.json()
            if create_resp.status_code >= 400 or cdata.get("code", -1) != 0:
                raise ValueError(f"飞书拉群失败：{cdata.get('msg') or create_resp.text[:180]}")
            chat_id = (cdata.get("data") or {}).get("chat_id") or ""
            return {"platform": "feishu", "chat_id": chat_id, "raw": cdata}

        if plat == "dingtalk":
            tok_resp = await client.get(
                "https://oapi.dingtalk.com/gettoken",
                params={"appkey": app_id.strip(), "appsecret": app_secret.strip()},
            )
            tok_data = tok_resp.json()
            if tok_resp.status_code >= 400 or tok_data.get("errcode", -1) != 0:
                raise ValueError(f"钉钉鉴权失败：{tok_data.get('errmsg') or tok_resp.text[:180]}")
            token = tok_data["access_token"]
            owner = owner_im_id.strip() if owner_im_id.strip() in clean_members else clean_members[0]
            create_resp = await client.post(
                "https://oapi.dingtalk.com/chat/create",
                params={"access_token": token},
                json={"name": group_name[:60], "owner": owner, "useridlist": clean_members},
            )
            cdata = create_resp.json()
            if create_resp.status_code >= 400 or cdata.get("errcode", -1) != 0:
                raise ValueError(f"钉钉拉群失败：{cdata.get('errmsg') or create_resp.text[:180]}")
            return {"platform": "dingtalk", "chat_id": cdata.get("chatid") or "", "raw": cdata}

        if plat == "wecom":
            tok_resp = await client.get(
                "https://qyapi.weixin.qq.com/cgi-bin/gettoken",
                params={"corpid": app_id.strip(), "corpsecret": app_secret.strip()},
            )
            tok_data = tok_resp.json()
            if tok_resp.status_code >= 400 or tok_data.get("errcode", -1) != 0:
                raise ValueError(f"企业微信鉴权失败：{tok_data.get('errmsg') or tok_resp.text[:180]}")
            token = tok_data["access_token"]
            owner = owner_im_id.strip() if owner_im_id.strip() in clean_members else clean_members[0]
            create_resp = await client.post(
                "https://qyapi.weixin.qq.com/cgi-bin/appchat/create",
                params={"access_token": token},
                json={"name": group_name[:50], "owner": owner, "userlist": clean_members},
            )
            cdata = create_resp.json()
            if create_resp.status_code >= 400 or cdata.get("errcode", -1) != 0:
                raise ValueError(f"企业微信拉群失败：{cdata.get('errmsg') or create_resp.text[:180]}")
            return {"platform": "wecom", "chat_id": cdata.get("chatid") or "", "raw": cdata}

        raise ValueError(f"不支持的 IM 平台：{plat}")


async def invite_members_to_im_group(
    *,
    platform: str,
    app_id: str,
    app_secret: str,
    chat_id: str,
    member_im_ids: list[str],
) -> dict[str, Any]:
    """Call real Feishu / DingTalk / WeCom OpenAPI to invite members into an existing incident chat group."""
    plat = (platform or "").lower().strip()
    if not app_id.strip() or not app_secret.strip():
        raise ValueError(f"尚未配置 {plat} 企业自建应用 AppID / AppSecret")
    clean_members = [m.strip() for m in member_im_ids if m and m.strip()]
    if not clean_members:
        raise ValueError("请选择至少一位已配置 IM UserID 的人员")

    async with httpx.AsyncClient(timeout=15.0) as client:
        if plat == "feishu":
            tok_resp = await client.post(
                "https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal",
                json={"app_id": app_id.strip(), "app_secret": app_secret.strip()},
            )
            tok_data = tok_resp.json()
            if tok_resp.status_code >= 400 or tok_data.get("code", -1) != 0:
                raise ValueError(f"飞书鉴权失败：{tok_data.get('msg') or tok_resp.text[:180]}")
            token = tok_data["tenant_access_token"]
            id_type = "open_id" if any(m.startswith("ou_") for m in clean_members) else "user_id"
            resp = await client.post(
                f"https://open.feishu.cn/open-apis/im/v1/chats/{chat_id}/members?member_id_type={id_type}",
                headers={"Authorization": f"Bearer {token}"},
                json={"id_list": clean_members},
            )
            data = resp.json()
            if resp.status_code >= 400 or data.get("code", -1) != 0:
                raise ValueError(f"飞书拉人进群失败：{data.get('msg') or resp.text[:180]}")
            return {"ok": True, "raw": data}

        if plat == "dingtalk":
            tok_resp = await client.get(
                "https://oapi.dingtalk.com/gettoken",
                params={"appkey": app_id.strip(), "appsecret": app_secret.strip()},
            )
            tok_data = tok_resp.json()
            if tok_resp.status_code >= 400 or tok_data.get("errcode", -1) != 0:
                raise ValueError(f"钉钉鉴权失败：{tok_data.get('errmsg') or tok_resp.text[:180]}")
            token = tok_data["access_token"]
            resp = await client.post(
                "https://oapi.dingtalk.com/chat/update",
                params={"access_token": token},
                json={"chatid": chat_id, "add_useridlist": clean_members},
            )
            data = resp.json()
            if resp.status_code >= 400 or data.get("errcode", -1) != 0:
                raise ValueError(f"钉钉拉人进群失败：{data.get('errmsg') or resp.text[:180]}")
            return {"ok": True, "raw": data}

        if plat == "wecom":
            tok_resp = await client.get(
                "https://qyapi.weixin.qq.com/cgi-bin/gettoken",
                params={"corpid": app_id.strip(), "corpsecret": app_secret.strip()},
            )
            tok_data = tok_resp.json()
            if tok_resp.status_code >= 400 or tok_data.get("errcode", -1) != 0:
                raise ValueError(f"企业微信鉴权失败：{tok_data.get('errmsg') or tok_resp.text[:180]}")
            token = tok_data["access_token"]
            resp = await client.post(
                "https://qyapi.weixin.qq.com/cgi-bin/appchat/update",
                params={"access_token": token},
                json={"chatid": chat_id, "add_user_list": clean_members},
            )
            data = resp.json()
            if resp.status_code >= 400 or data.get("errcode", -1) != 0:
                raise ValueError(f"企业微信拉人进群失败：{data.get('errmsg') or resp.text[:180]}")
            return {"ok": True, "raw": data}

        raise ValueError(f"不支持的 IM 平台：{plat}")
