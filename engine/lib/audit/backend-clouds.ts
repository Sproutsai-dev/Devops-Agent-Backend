/** AWS and Google Cloud. The backend holds their logins, so it does the reading (app/connectors/aws_audit.py and gcp_audit.py). */
import { merge, type CloudAudit } from "./azure";
import { ALLOW, emptyArea, finding, type Covered, type Draft, type FixStep, type Service } from "./types";

export type AwsRule = { group: string; region: string; protocol: string; from: number; to: number; cidrs: string[]; cidrs6: string[] };
type Exposed = { machine: string; ip: string; names?: string[]; shared: string[]; rules: AwsRule[] | string[]; open?: [number, number][]; udp?: [number, number][]; commands?: string[] };
export type CloudAnswer = { connected?: boolean; findings?: Omit<Draft, "source">[]; checked?: string[]; missing?: string[]; exposures?: Exposed[]; ips?: string[]; ips_complete?: boolean; zones?: CloudAudit["zones"]; services?: Service[]; coverage?: Omit<Covered, "source">[] };

const permission = (rule: AwsRule, from: number, to: number, ranges?: string[]) => ({
  IpProtocol: "tcp",
  FromPort: from,
  ToPort: to,
  ...(ranges ? { IpRanges: ranges.map((CidrIp) => ({ CidrIp })) } : { ...(rule.cidrs.length ? { IpRanges: rule.cidrs.map((CidrIp) => ({ CidrIp })) } : {}), ...(rule.cidrs6.length ? { Ipv6Ranges: rule.cidrs6.map((CidrIpv6) => ({ CidrIpv6 })) } : {}) }),
});

function call(rule: AwsRule, open: boolean, list: unknown[]): FixStep {
  const params = JSON.stringify({ GroupId: rule.group, IpPermissions: list });
  const name = (way: boolean) => `${way ? "authorize" : "revoke"}_security_group_ingress`;
  return { tool: "aws.call", args: { service: "ec2", operation: name(open), params, region: rule.region, undo: JSON.stringify({ service: "ec2", operation: name(!open), params: JSON.parse(params) }) } };
}

/**
 * A security group has no deny. So the rule that opens the ports is taken away, and what it opened besides them is put
 * back first. A rule for every protocol is left to a person: nobody can tell what else depends on it.
 */
export function closeAws(rules: AwsRule[], ports: number[], keepSome: boolean): FixStep[] | null {
  const hit = rules.filter((rule) => ports.some((port) => port >= rule.from && port <= rule.to));
  if (!hit.length || hit.some((rule) => rule.protocol !== "tcp")) return null;
  const steps: FixStep[] = [];
  for (const rule of hit) {
    const mine = [...ports].filter((port) => port >= rule.from && port <= rule.to).sort((a, b) => a - b);
    const rest: [number, number][] = [];
    let at = rule.from;
    for (const port of mine) {
      if (port > at) rest.push([at, port - 1]);
      at = port + 1;
    }
    if (at <= rule.to) rest.push([at, rule.to]);
    if (rest.length) steps.push(call(rule, true, rest.map(([from, to]) => permission(rule, from, to))));
    if (keepSome) steps.push(call(rule, true, mine.map((port) => permission(rule, port, port, [ALLOW]))));
    steps.push(call(rule, false, [permission(rule, rule.from, rule.to)]));
  }
  return steps.length <= 6 ? steps : null;
}

export function readCloud(source: "aws" | "gcp", answer: CloudAnswer): CloudAudit {
  const area = emptyArea();
  const name = source === "aws" ? "AWS" : "Google Cloud";
  const known = { ips: new Set(answer.ips || []), complete: Boolean(answer.connected) && answer.ips_complete !== false };
  if (!answer.connected) {
    area.missing.push(`${name} was not checked: no account is connected. Connect it under Settings, Accounts.`);
    // An account nobody connected is unknown, so a record that points outside is only a question.
    area.coverage.push({ source, part: `${name} account`, count: 0, state: "not checked", note: "no account is connected" });
    return { area, exposures: [], known, zones: [], inner: [], services: [] };
  }
  area.findings.push(...(answer.findings || []).map((item) => finding({ ...item, source })));
  area.checked.push(...(answer.checked || []));
  area.missing.push(...(answer.missing || []));
  area.coverage.push(...(answer.coverage || []).map((row) => ({ ...row, source })));
  const exposures = (answer.exposures || []).map((item) => {
    const aws = source === "aws" ? (item.rules as AwsRule[]) : [];
    return {
      source,
      machine: item.machine,
      ip: item.ip,
      open: item.open || merge(aws.map((rule) => [rule.from, rule.to] as [number, number])),
      udp: merge(item.udp || []),
      rules: item.names || (item.rules as string[]),
      shared: item.shared,
      close: (ports: number[], keepSome: boolean) => (source === "aws" ? closeAws(aws, ports, keepSome) : null),
      byHand: (ports: number[]) =>
        item.commands ||
        aws
          .filter((rule) => !ports.length || ports.some((port) => port >= rule.from && port <= rule.to))
          .map((rule) => `aws ec2 revoke-security-group-ingress --region ${rule.region} --group-id ${rule.group} --protocol ${rule.protocol === "-1" ? "all" : "tcp"}${rule.protocol === "-1" ? "" : ` --port ${rule.from === rule.to ? rule.from : `${rule.from}-${rule.to}`}`} --cidr ${rule.cidrs[0] || rule.cidrs6[0]}`),
    };
  });
  return { area, exposures, known, zones: answer.zones || [], inner: [], services: answer.services || [] };
}
