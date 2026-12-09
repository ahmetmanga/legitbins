// Typed access to build/atlas.json (produced by `atlas build`).
import raw from "../data/atlas.json";

export type Lang = "splunk" | "elastic" | "kql" | "cql";
export const LANGS: Lang[] = ["splunk", "elastic", "kql", "cql"];
export const LANG_LABEL: Record<Lang, string> = {
  splunk: "Splunk",
  elastic: "Elastic",
  kql: "KQL",
  cql: "CQL",
};

export interface ConvertedQuery {
  lang: Lang;
  query: string | null;
  source: "auto" | "hand" | "unsupported";
  note: string | null;
}

export interface SigmaLogsource {
  category: string | null;
  product: string;
  service: string | null;
}

export interface Filter {
  logsource: SigmaLogsource;
  targets: string[];
  selection: Record<string, unknown>;
  overrides: Record<string, string>;
  unsupported: Record<string, string>;
  filter_id: string;
  sigma_filter_yaml: string;
  queries: Record<Lang, ConvertedQuery>;
  facts: { label: string; values: string[] }[];
}

export interface Trigger {
  type: "sigma" | "elastic" | "splunk-escu" | "crowdstrike" | "defender";
  rule_id: string | null;
  name: string | null;
  title: string | null;
  url: string | null;
}

export interface SampleEvent {
  source: string;
  event_id: number | null;
  provenance: "lab" | "sanitized-field";
  data: string;
}

export interface VendorSuppression {
  crowdstrike: { image_filename_regex: string; command_line_regex: string; note: string } | null;
  defender: { conditions: Record<string, string>; note: string } | null;
}

export interface Behavior {
  id: string;
  title: string;
  description: string;
  looks_like: string[];
  seen_in: string[];
  triggers: Trigger[];
  sample_events: SampleEvent[];
  filters: Filter[];
  vendor_suppression: VendorSuppression | null;
  abuse_note: string;
  verified: { by: string; product_version: string; date: string }[];
  lab_reproduced: boolean;
}

export interface Entry {
  id: string;
  name: string;
  vendor: string;
  category: string;
  platforms: string[];
  description: string;
  references: string[];
  identifiers: { signers: string[]; paths: string[]; hashes: string[] };
  behaviors: Behavior[];
  created: string;
  modified: string;
}

export interface Ref {
  entry_id: string;
  behavior_id: string;
}

export interface RuleRecord {
  source: "sigma" | "elastic" | "splunk-escu";
  rule_id: string;
  title: string;
  url: string | null;
  behaviors: Ref[];
}

export interface AlertRecord {
  vendor: "crowdstrike" | "defender";
  name: string;
  behaviors: Ref[];
}

export interface Atlas {
  generated_at: string;
  sigmahq_tag: string;
  backends: Record<Lang, { target: string; pipelines: string[] }>;
  entries: Entry[];
  rules: Record<string, RuleRecord>;
  alerts: Record<string, AlertRecord>;
  attack: Record<string, Ref[]>;
  binaries: Record<string, BinaryRecord>;
}

export type BinaryRole = "process" | "parent" | "source" | "target" | "loaded";

export interface BinaryAppearance extends Ref {
  role: BinaryRole;
  parents: string[];
  children: string[];
  command_line: string[];
}

export interface BinaryRecord {
  name: string;
  paths: string[];
  entries: string[];
  appearances: BinaryAppearance[];
}

const atlas = raw as unknown as Atlas;

export function getAtlas(): Atlas {
  return atlas;
}

export function getEntry(id: string): Entry {
  const e = atlas.entries.find((x) => x.id === id);
  if (!e) throw new Error(`unknown entry ${id}`);
  return e;
}

export function getBehavior(ref: Ref): { entry: Entry; behavior: Behavior } {
  const entry = getEntry(ref.entry_id);
  const behavior = entry.behaviors.find((b) => b.id === ref.behavior_id);
  if (!behavior) throw new Error(`unknown behavior ${ref.entry_id}/${ref.behavior_id}`);
  return { entry, behavior };
}

export function behaviorAnchor(entryId: string, behaviorId: string): string {
  return `/software/${entryId}/#${behaviorId}`;
}

export function slugify(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
}

export function triggerHref(t: Trigger): string | null {
  if (t.type === "sigma" || t.type === "elastic" || t.type === "splunk-escu") {
    return `/rules/${t.type}/${t.rule_id}/`;
  }
  if (t.name) return `/alerts/${t.type}/${slugify(t.name)}/`;
  return null;
}

export function attackUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}

export function binaryHref(name: string): string {
  return `/bin/${name.toLowerCase()}/`;
}

export const REPO_URL = "https://github.com/ahmetmanga/legitbins";
export const REPORT_URL = `${REPO_URL}/issues/new?template=benign-behavior.yml`;
