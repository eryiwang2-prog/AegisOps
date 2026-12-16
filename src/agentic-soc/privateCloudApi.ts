import {
  SSH_BRUTE_RULE_ID,
  SSH_BRUTE_SOURCE_ID,
  SSH_REPLAY_WINDOW,
  type SshReplayRequest,
  type SshReplayResult,
} from "./sshReplay";
import { inspectSshBaseline, type SshBaseline } from "./controlPlane";

export type SshReplayBundle = { result: SshReplayResult; baseline?: SshBaseline };

export async function replaySshBruteForce(signal?: AbortSignal): Promise<SshReplayBundle> {
  const request: SshReplayRequest = {
    ruleId: SSH_BRUTE_RULE_ID,
    sourceId: SSH_BRUTE_SOURCE_ID,
    from: SSH_REPLAY_WINDOW.from,
    to: SSH_REPLAY_WINDOW.to,
    maxRows: 500,
  };
  const response = await fetch("/agentic-soc/api/private-cloud/ssh-replay", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
    signal,
  });
  const payload = (await response.json().catch(() => null)) as (SshReplayResult & { error?: string }) | null;
  if (!response.ok || !payload) {
    throw new Error(payload?.error || `内网查询失败（HTTP ${response.status}）`);
  }
  const baseline = payload.findings.length > 0 ? await inspectSshBaseline(payload) : undefined;
  return { result: payload, baseline };
}

