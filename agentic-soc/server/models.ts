import type { FastifyInstance } from "fastify";
import { pool } from "./db.js";
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { modelProviders } from "../src/modelProviders.js";
import { requestIdentity, requireRole } from "./auth.js";

type Config = { endpoint: string; model: string; encrypted_key?: string };
function encryptionKey() {
  const secret = process.env.SOC_MODEL_MASTER_KEY || process.env.DB_PASSWORD;
  if (!secret) throw new Error("请设置 SOC_MODEL_MASTER_KEY");
  return scryptSync(secret,"omnibrain-model-credentials-v1",32);
}
function encrypt(token:string, endpoint:string) {
  const iv=randomBytes(12), cipher=createCipheriv("aes-256-gcm",encryptionKey(),iv);
  cipher.setAAD(Buffer.from(endpoint));
  const data=Buffer.concat([cipher.update(token,"utf8"),cipher.final()]);
  return Buffer.concat([iv,cipher.getAuthTag(),data]).toString("base64");
}
function decrypt(encoded:string,endpoint:string) {
  const data=Buffer.from(encoded,"base64"), cipher=createDecipheriv("aes-256-gcm",encryptionKey(),data.subarray(0,12));
  cipher.setAAD(Buffer.from(endpoint)); cipher.setAuthTag(data.subarray(12,28));
  return Buffer.concat([cipher.update(data.subarray(28)),cipher.final()]).toString("utf8");
}
const ids = new Set(["qwen3.5-35b-a3b","qwen3.5-9b","jev"]);
function target(endpoint: string) {
  const configured = JSON.parse(process.env.SOC_MODEL_ENDPOINTS || "{}");
  const clean=endpoint.replace(/\/$/,"");
  const base=clean.replace(/\/chat\/completions$/,"");
  const key=Object.hasOwn(configured,endpoint)?endpoint:base;
  if (!Object.values<string>(modelProviders).includes(base) && (!Object.hasOwn(configured, key) || typeof configured[key] !== "string"))
    throw Object.assign(new Error("地址未列入服务端 SOC_MODEL_ENDPOINTS"), {statusCode:400});
  const url = new URL(endpoint);
  if (!["https:","http:"].includes(url.protocol) || url.username || url.password || url.search || url.hash)
    throw Object.assign(new Error("请输入兼容服务的基础地址"),{statusCode:400});
  return { url:base+"/chat/completions", token:configured[key] };
}
export async function infer(config:Config, system:string, input:string, limit:number) {
  const destination=target(config.endpoint);
  const url=destination.url, token=config.encrypted_key?decrypt(config.encrypted_key,config.endpoint):destination.token;
  const res=await fetch(url,{method:"POST",redirect:"error",signal:AbortSignal.timeout(30000),
    headers:{"content-type":"application/json",...(token?{authorization:"Bearer "+token}:{})},
    body:JSON.stringify({model:config.model,max_tokens:limit,messages:[{role:"system",content:system},{role:"user",content:input}]})});
  if (!res.ok) throw new Error("模型服务返回 HTTP "+res.status);
  const message=(await res.json()).choices?.[0]?.message?.content;
  if(typeof message!=="string" || !message.trim()) throw new Error("模型未返回文本");
  return message;
}
export function registerModels(app:FastifyInstance) {
  app.get("/api/v1/models",async req=>{
    const {tenantId}=requestIdentity(req);
    return (await pool.query("SELECT id,endpoint,model,checked_at,ok,encrypted_key IS NOT NULL AS has_key FROM model_connections WHERE tenant=$1",[tenantId])).rows;
  });
  app.put<{Params:{id:string};Body:Config & {apiKey?:string;clearKey?:boolean}}>("/api/v1/models/:id",async(req,reply)=>{
    const identity=requestIdentity(req); requireRole(identity,"soc.analyst","soc.lead");
    const {id}=req.params;
    if(!ids.has(id)||typeof req.body?.model!=="string"||!req.body.model.trim()||req.body.model.length>256) return reply.code(400).send({error:"模型标识无效"});
    target(req.body.endpoint);
    const key=req.body.apiKey;
    if(key!==undefined && (typeof key!=="string" || key.length>8192 || /[\r\n]/.test(key))) return reply.code(400).send({error:"API Key 格式无效"});
    await pool.query(`INSERT INTO model_connections(tenant,id,endpoint,model,encrypted_key) VALUES($1,$2,$3,$4,$5)
      ON CONFLICT(tenant,id) DO UPDATE SET encrypted_key=CASE WHEN $6 OR model_connections.endpoint<>excluded.endpoint THEN excluded.encrypted_key ELSE COALESCE(excluded.encrypted_key,model_connections.encrypted_key) END,
      endpoint=excluded.endpoint,model=excluded.model,checked_at=NULL,ok=NULL`,[identity.tenantId,id,req.body.endpoint,req.body.model.trim(),key?.trim()?encrypt(key.trim(),req.body.endpoint):null,req.body.clearKey===true]);
    return {ok:true};
  });
  app.post<{Params:{id:string}}>("/api/v1/models/:id/test",async(req,reply)=>{
    const identity=requestIdentity(req); requireRole(identity,"soc.analyst","soc.lead");
    const key=[identity.tenantId,req.params.id];
    const config=(await pool.query("SELECT endpoint,model,encrypted_key FROM model_connections WHERE tenant=$1 AND id=$2",key)).rows[0];
    if(!config) return reply.code(404).send({error:"请先保存配置"});
    let error="";
    try { await infer(config,"Reply briefly.","ping",32); } catch(e){error=e instanceof Error?e.message:"连接失败";}
    await pool.query("UPDATE model_connections SET checked_at=now(),ok=$3 WHERE tenant=$1 AND id=$2 AND endpoint=$4 AND model=$5",[...key,!error,config.endpoint,config.model]);
    return {ok:!error,error};
  });
}
