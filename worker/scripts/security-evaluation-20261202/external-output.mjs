import { lstat, mkdir, realpath } from "node:fs/promises";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";

function outside(base, target) {
  const rel = relative(base, target);
  return rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel);
}

// Resolves the nearest existing ancestor, including junctions, before creating
// anything. This protects against pre-existing aliases, not concurrent changes.
export async function externalOutputDirectory(checkoutPath, requestedPath) {
  const checkout = resolve(checkoutPath);
  const requested = resolve(requestedPath);
  const canonicalCheckout = await realpath(checkout);
  if (!outside(checkout, requested) || !outside(canonicalCheckout, requested))
    throw new Error("Output directory must be outside checkout");
  let ancestor = requested;
  const tail = [];
  while (true) {
    try {
      await lstat(ancestor);
      break;
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      const parent = dirname(ancestor);
      if (parent === ancestor) throw error;
      tail.unshift(basename(ancestor));
      ancestor = parent;
    }
  }
  const canonical = join(await realpath(ancestor), ...tail);
  if (!outside(canonicalCheckout, canonical))
    throw new Error("Output directory must be outside checkout");
  await mkdir(canonical, { recursive: true });
  return canonical;
}
