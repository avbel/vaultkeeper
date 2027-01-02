import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite-plus";
import {
  compileLocale,
  compileLocaleToMessages,
  EN_FTL_PATH,
  listLocales,
  LOCALES_DIR,
} from "./gen-locales.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ALL_TARGETS = ["chrome", "firefox", "safari"];
const DEFAULT_TARGETS = ["chrome", "firefox"];
// RELEASE=1 minifies the Chrome bundles for the packages in release/. Firefox is never minified:
// AMO reviewers read the shipped code, and a readable bundle shortens the human review.
const MINIFY = process.env.RELEASE === "1";
const MINIFIED_TARGETS = new Set(["chrome"]);

// Content scripts are classic scripts (IIFE); the background and popup are ES modules.
const ENTRIES = [
  { entry: "src/background/index.ts", file: "background.js", format: "es" },
  { entry: "src/content/index.ts", file: "content.js", format: "iife", optional: true },
  {
    entry: "src/passkey/page.ts",
    file: "passkey-page.js",
    format: "iife",
    excludeTargets: ["safari"],
  },
  {
    entry: "src/passkey/relay.ts",
    file: "passkey-relay.js",
    format: "iife",
    excludeTargets: ["safari"],
  },
  { entry: "src/ui/popup.ts", file: "popup.js", format: "es" },
];

const STATIC_FILES = ["popup.html", "popup.css", "theme.css"];

function readJson(name) {
  return JSON.parse(readFileSync(resolve(root, name), "utf8"));
}

// The version lives only in [workspace.package] of the repository's Cargo.toml (see scripts/version.sh).
export function workspaceVersion(cargoToml) {
  const section = /^\[workspace\.package\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(cargoToml);
  const version = section && /^version\s*=\s*"([^"]+)"/m.exec(section[1]);
  if (!version) {
    throw new Error("no version in [workspace.package] of Cargo.toml");
  }
  return version[1];
}

export function entriesFor(target) {
  return ENTRIES.filter((spec) => !spec.excludeTargets?.includes(target));
}

export function selectTargets(names) {
  const unknown = names.filter((name) => !ALL_TARGETS.includes(name));
  if (unknown.length > 0) {
    throw new Error(`unknown target ${unknown.join(", ")}; expected ${ALL_TARGETS.join(", ")}`);
  }
  return names.length > 0 ? names : DEFAULT_TARGETS;
}

export function mergeManifest(base, target, version) {
  return { ...base, ...target, version };
}

async function bundle(outDir, spec, minify) {
  await build({
    root,
    configFile: false,
    publicDir: false,
    logLevel: "warn",
    build: {
      outDir,
      emptyOutDir: false,
      minify,
      sourcemap: false,
      target: "es2023",
      lib: {
        entry: resolve(root, spec.entry),
        formats: [spec.format],
        name: "vaultkeeper",
        fileName: () => spec.file,
      },
    },
  });
}

async function buildTarget(target) {
  const outDir = resolve(root, "dist", target);
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });

  const manifest = mergeManifest(
    readJson("manifest.base.json"),
    readJson(`manifest.${target}.json`),
    workspaceVersion(readFileSync(resolve(root, "../Cargo.toml"), "utf8")),
  );
  for (const spec of entriesFor(target)) {
    if (spec.optional && !existsSync(resolve(root, spec.entry))) {
      console.warn(`skipping ${spec.entry}: not found, dropping content_scripts from the manifest`);
      delete manifest.content_scripts;
      continue;
    }
    await bundle(outDir, spec, MINIFY && MINIFIED_TARGETS.has(target));
  }
  for (const file of STATIC_FILES) {
    cpSync(resolve(root, "src/ui", file), resolve(outDir, file));
  }
  cpSync(resolve(root, "src/ui/icons"), resolve(outDir, "icons"), { recursive: true });
  const canonicalOrders = compileLocale(readFileSync(EN_FTL_PATH, "utf8")).placeholderOrders;
  for (const lang of listLocales()) {
    const ftl = readFileSync(resolve(LOCALES_DIR, lang, "extension.ftl"), "utf8");
    const messages = compileLocaleToMessages(ftl, canonicalOrders);
    const localeDir = resolve(outDir, "_locales", lang);
    mkdirSync(localeDir, { recursive: true });
    writeFileSync(resolve(localeDir, "messages.json"), `${JSON.stringify(messages, null, 2)}\n`);
  }
  writeFileSync(resolve(outDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`built dist/${target}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const target of selectTargets(process.argv.slice(2))) {
    await buildTarget(target);
  }
}
