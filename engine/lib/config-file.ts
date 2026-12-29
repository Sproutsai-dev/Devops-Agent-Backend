import { existsSync } from "node:fs";
import { resolve } from "node:path";

/**
 * A file of the backend's config folder. On a server that folder can be a mounted one without the file, which hides the
 * one in the image, so the image keeps a second copy in config-default. The server's own file wins when it is there.
 */
export function configFile(name: string) {
  const own = resolve(process.cwd(), "../config", name);
  const shipped = resolve(process.cwd(), "../config-default", name);
  return !existsSync(own) && existsSync(shipped) ? shipped : own;
}
