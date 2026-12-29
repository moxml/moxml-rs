// The wasm-face conformance smoke (moxml-rs): drives every row of the
// vendored dataset through the wasm-bindgen face — the same runner
// contract as tests/, pointed at the bundle wasm-pack emits. Missing
// row coverage or a wrong answer fails the build.
import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import {
  initSync,
  valid_lexical,
  translate_regex_js,
  WildcardFace,
  RegistryFace,
  DocumentFace,
  canonicalize_xml,
  canonical_digest_xml,
} from "../pkg/moxml.js";

const pkgDir = new URL("../pkg/", import.meta.url);
initSync({ module: await readFile(new URL("moxml_bg.wasm", pkgDir)) });
const data = JSON.parse(
  await readFile(new URL("../tests/data/moxml-conformance.json", pkgDir), "utf8"),
);
let fail = 0;
let total = 0;

for (const row of data.cases.builtin_lexical) {
  total++;
  const got = valid_lexical(row.type, row.lexical);
  if (got !== row.valid) {
    fail++;
    console.log("lexical", row.type, JSON.stringify(row.lexical), "got", got, "want", row.valid);
  }
}

for (const row of data.cases.xsd_regex_translation) {
  total++;
  const js = translate_regex_js(row.pattern);
  if (row.translatable) {
    if (js === undefined) {
      fail++;
      console.log("regex", row.pattern, "dataset says translatable, got undefined");
      continue;
    }
    let answer;
    try {
      answer = new RegExp(js, "u").test(row.value);
    } catch (e) {
      fail++;
      console.log("regex", row.pattern, "JS rejects the translation:", String(e).slice(0, 80));
      continue;
    }
    if (answer !== row.matches) {
      fail++;
      console.log("regex", row.pattern, "on", JSON.stringify(row.value), "got", answer, "want", row.matches);
    }
  } else if (js !== undefined) {
    fail++;
    console.log("regex", row.pattern, "dataset says NOT translatable, got", js);
  }
}

for (const row of data.cases.schema_wildcards) {
  total++;
  const w = new WildcardFace(row.constraint, row.process, row.not_namespace, row.not_qname);
  if (w.covers(row.item_namespace) !== row.covers) {
    fail++;
    console.log("covers", row.constraint, row.item_namespace);
  }
  const ex = w.negative_exclusion(row.item_qname, row.item_namespace, row.defined, row.sibling_names);
  if ((ex ?? null) !== row.exclusion) {
    fail++;
    console.log("exclusion", row.constraint, row.item_qname, "got", ex, "want", row.exclusion);
  }
  w.free();
}

for (const row of data.cases.entity_registry) {
  total++;
  const names = Object.keys(row.seed);
  const lexicals = names.map((n) => row.seed[n]);
  const r = new RegistryFace(names, lexicals);
  const answers = [
    r.declared(row.qname) === row.declared,
    (r.codepoint_for_name(row.qname) ?? null) === row.codepoint,
    JSON.stringify(r.names_for_codepoint(row.qcp)) === JSON.stringify(row.names),
    (r.primary_name_for_codepoint(row.qcp) ?? null) === row.primary,
    RegistryFace.standard_entity(row.qcp) === row.standard,
    r.should_restore(row.qcp, row.restore_entities, row.mode) === row.restore,
  ];
  if (answers.some((a) => !a)) {
    fail++;
    console.log("entity", JSON.stringify(row.seed), row.qname, row.qcp, answers);
  }
  r.free();
}

for (const row of data.cases.c14n) {
  total++;
  const bytes = new TextEncoder().encode(row.input);
  const got = canonicalize_xml(bytes, false);
  if (got !== row.canonical) {
    fail++;
    console.log("c14n", row.id, "got", JSON.stringify(got), "want", JSON.stringify(row.canonical));
    continue;
  }
  const wantDigest = createHash("sha256").update(row.canonical).digest("hex");
  const digest = canonical_digest_xml(bytes, false);
  if (digest !== wantDigest) {
    fail++;
    console.log("c14n digest", row.id, "got", digest, "want", wantDigest);
  }
}

// The parser-policy face: DocumentFace.parse_with_options carries the
// three knobs (allow_doctype, max_entity_expansion, max_depth) to the
// engine. Omitted options keep ParserPolicy::default() — DOCTYPE
// rejected, 1 MiB entity-expansion cap, 256 nesting levels.
const encoder = new TextEncoder();
function policyParse(xml, allowDoctype, maxEntityExpansion, maxDepth) {
  return DocumentFace.parse_with_options(
    encoder.encode(xml),
    allowDoctype,
    maxEntityExpansion,
    maxDepth,
  );
}
function policyError(xml, allowDoctype, maxEntityExpansion, maxDepth) {
  try {
    policyParse(xml, allowDoctype, maxEntityExpansion, maxDepth).free();
    return null;
  } catch (e) {
    return String(e instanceof Error ? e.message : e);
  }
}
function policyCheck(label, ok, detail) {
  total++;
  if (!ok) {
    fail++;
    console.log("policy", label, detail ?? "");
  }
}

{
  // Backward compatibility: the constructor and the all-omitted
  // policy call answer the same rows.
  const xml = encoder.encode("<r><a x=\"1\">t</a></r>");
  const plain = new DocumentFace(xml);
  const omitted = DocumentFace.parse_with_options(xml, undefined, undefined, undefined);
  policyCheck(
    "omitted options equal the default constructor",
    JSON.stringify(plain.element_rows()) === JSON.stringify(omitted.element_rows()),
    JSON.stringify(omitted.element_rows()),
  );
  plain.free();
  omitted.free();
}

policyCheck(
  "default rejects DOCTYPE",
  /DOCTYPE is forbidden/.test(
    policyError("<!DOCTYPE a><a/>", undefined, undefined, undefined) ?? "",
  ),
  policyError("<!DOCTYPE a><a/>", undefined, undefined, undefined),
);
policyCheck(
  "allow_doctype accepts a DOCTYPE",
  policyError("<!DOCTYPE a><a/>", true, undefined, undefined) === null,
  policyError("<!DOCTYPE a><a/>", true, undefined, undefined),
);
policyCheck(
  "external entities are rejected even with allow_doctype",
  /external entities are never resolved/.test(
    policyError(
      '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>',
      true,
      undefined,
      undefined,
    ) ?? "",
  ),
);

{
  // Billion laughs: six levels of tenfold expansion (~10 MB if expanded
  // in full) — over the default 1 MiB cap and the tight 10 KB cap.
  const laughs =
    '<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa">' +
    '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">' +
    '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">' +
    '<!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">' +
    '<!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;">' +
    '<!ENTITY f "&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;">' +
    "]><l>&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;</l>";
  policyCheck(
    "entity bomb exceeds the default cap",
    /entity expansion limit exceeded/.test(
      policyError(laughs, true, undefined, undefined) ?? "",
    ),
  );
  policyCheck(
    "entity bomb exceeds a custom cap",
    /entity expansion limit exceeded/.test(policyError(laughs, true, 10_000, undefined) ?? ""),
  );

  const small = policyParse('<!DOCTYPE r [<!ENTITY e "hi">]><r>&e;</r>', true, 1024, undefined);
  const rows = small.element_rows();
  policyCheck(
    "internal entity expands within the cap",
    rows.length === 1 && rows[0][6] === "hi",
    JSON.stringify(rows),
  );
  small.free();
}

{
  const deep = "<a>".repeat(4) + "</a>".repeat(4);
  policyCheck(
    "max_depth rejects deeper nesting",
    /element nesting depth limit exceeded/.test(policyError(deep, undefined, undefined, 2) ?? ""),
    policyError(deep, undefined, undefined, 2),
  );
  policyCheck(
    "max_depth admits nesting at the limit",
    policyError(deep, undefined, undefined, 4) === null,
    policyError(deep, undefined, undefined, 4),
  );
  const atLimit = policyParse(deep, undefined, undefined, 4);
  policyCheck("max_depth rows", atLimit.element_rows().length === 4);
  atLimit.free();
}

console.log(`wasm smoke: ${total} rows, ${fail} divergences`);
process.exit(fail === 0 ? 0 : 1);
