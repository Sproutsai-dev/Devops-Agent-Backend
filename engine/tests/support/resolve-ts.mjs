/** Lets node load the console's TypeScript modules in tests: extensionless and "@/" imports resolve to .ts/.tsx/.js files. */
import { register } from "node:module";

register(
  "data:text/javascript," +
    encodeURIComponent(`
import { existsSync, statSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { resolve as join } from "node:path";
const ROOT = ${JSON.stringify(process.cwd())};
const EXT = [".ts", ".tsx", ".js", ".mjs", "/index.ts", "/index.js"];
export async function resolve(spec, context, next) {
  let target = spec;
  if (spec.startsWith("@/")) target = pathToFileURL(join(ROOT, spec.slice(2))).href;
  if ((target.startsWith(".") || target.startsWith("file:")) && context.parentURL) {
    const base = target.startsWith("file:") ? fileURLToPath(target) : join(fileURLToPath(new URL(".", context.parentURL)), target);
    if (!(existsSync(base) && statSync(base).isFile())) {
      for (const ext of EXT) if (existsSync(base + ext)) return next(pathToFileURL(base + ext).href, context);
    }
  }
  return next(target, context);
}
`),
);
