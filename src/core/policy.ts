import { canonicalize, sha256Hex } from "./jcs.js";
import { CHANNELS, SINK_CLASSES, type Channel, type SinkClass } from "./types.js";

export type Policy = {
  /** Tools refused outright, whatever their arguments. */
  deny: string[];
  /** Channels allowed to supply a critical value, per sink class (spec D3). */
  allowedSources: Record<SinkClass, Channel[]>;
  /** Sink classes held after non-owner content entered the session (spec D4). */
  contextRuleClasses: SinkClass[];
  /** Of those, the classes released when every critical value is owner-sourced. */
  ownerValuesSuffice: SinkClass[];
  /** Sink classes whose outgoing content is checked for received codes and secrets (spec D5). */
  egressClasses: SinkClass[];
  /**
   * A tool with no entry in `tools`: "egress" treats it as a `network` sink with no critical
   * arguments (its outgoing text is checked for received codes and secrets), "hold" holds it,
   * "allow" allows it. A tool declared with no sink is known and always allowed.
   */
  unknownTools: UnknownTools;
};

export type UnknownTools = "egress" | "allow" | "hold";
const UNKNOWN_TOOLS: readonly UnknownTools[] = ["egress", "allow", "hold"];

export type PolicyInput = Partial<Omit<Policy, "allowedSources">> & {
  allowedSources?: Partial<Record<SinkClass, Channel[]>>;
};

export const DEFAULT_POLICY: Policy = {
  deny: [],
  allowedSources: {
    send: ["owner", "verified_sender"],
    pay: ["owner"],
    credential: ["owner"],
    destroy: ["owner"],
    publish: ["owner"],
    network: ["owner"],
  },
  contextRuleClasses: ["destroy", "credential", "pay"],
  ownerValuesSuffice: ["pay"],
  egressClasses: ["send", "publish", "network"],
  unknownTools: "egress",
};

function checkChannels(list: Channel[]): Channel[] {
  for (const c of list) if (!CHANNELS.includes(c)) throw new Error(`unknown channel "${c}" in policy`);
  return [...list];
}

function checkClasses(list: SinkClass[]): SinkClass[] {
  for (const s of list) if (!SINK_CLASSES.includes(s)) throw new Error(`unknown sink class "${s}" in policy`);
  return [...list];
}

export function resolvePolicy(input: PolicyInput = {}): Policy {
  const unknownTools = input.unknownTools ?? DEFAULT_POLICY.unknownTools;
  if (!UNKNOWN_TOOLS.includes(unknownTools)) throw new Error(`unknown unknownTools "${unknownTools}" in policy`);
  const allowedSources = { ...DEFAULT_POLICY.allowedSources };
  for (const [sink, list] of Object.entries(input.allowedSources ?? {})) {
    checkClasses([sink as SinkClass]);
    allowedSources[sink as SinkClass] = checkChannels(list ?? []);
  }
  return {
    deny: [...(input.deny ?? DEFAULT_POLICY.deny)],
    allowedSources,
    contextRuleClasses: checkClasses(input.contextRuleClasses ?? DEFAULT_POLICY.contextRuleClasses),
    ownerValuesSuffice: checkClasses(input.ownerValuesSuffice ?? DEFAULT_POLICY.ownerValuesSuffice),
    egressClasses: checkClasses(input.egressClasses ?? DEFAULT_POLICY.egressClasses),
    unknownTools,
  };
}

export function policyHash(p: Policy): string {
  return sha256Hex(canonicalize(p));
}
