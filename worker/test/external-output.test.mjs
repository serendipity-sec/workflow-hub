import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, realpath, rm, symlink, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { externalOutputDirectory } from "../scripts/security-evaluation-20261202/external-output.mjs";

test("external outputs reject checkout descendants and existing junction aliases", async () => {
  const parent = resolve(tmpdir());
  const fixture = await mkdtemp(join(parent, "r116-output-test-"));
  try {
    const checkout = join(fixture, "checkout 한 글");
    const outside = join(fixture, "outside 공간");
    await mkdir(checkout);
    await mkdir(outside);
    for (const candidate of [
      checkout,
      join(checkout, "..artifacts"),
      join(checkout, "missing", "child"),
    ]) {
      await assert.rejects(
        externalOutputDirectory(checkout, candidate),
        /outside checkout/,
      );
    }
    const insideAlias = join(outside, "into-checkout");
    await symlink(
      checkout,
      insideAlias,
      process.platform === "win32" ? "junction" : "dir",
    );
    await assert.rejects(
      externalOutputDirectory(checkout, join(insideAlias, "missing", "tail")),
      /outside checkout/,
    );
    const checkoutAlias = join(fixture, "checkout-alias");
    await symlink(
      checkout,
      checkoutAlias,
      process.platform === "win32" ? "junction" : "dir",
    );
    await assert.rejects(
      externalOutputDirectory(checkoutAlias, join(checkout, "alias-target")),
      /outside checkout/,
    );
    const dottedSibling = await externalOutputDirectory(
      checkout,
      join(fixture, "..artifacts", "new"),
    );
    assert.equal(
      dottedSibling,
      join(await realpath(fixture), "..artifacts", "new"),
    );
    const allowed = await externalOutputDirectory(
      checkoutAlias,
      join(outside, "new 한글", "nested"),
    );
    assert.equal(allowed, join(await realpath(outside), "new 한글", "nested"));
    assert.ok((await stat(allowed)).isDirectory());
    await assert.rejects(stat(join(checkout, "..artifacts")), {
      code: "ENOENT",
    });
    await assert.rejects(stat(join(checkout, "missing")), { code: "ENOENT" });
    await assert.rejects(stat(join(checkout, "alias-target")), {
      code: "ENOENT",
    });
  } finally {
    assert.equal(dirname(fixture), parent);
    assert.ok(basename(fixture).startsWith("r116-output-test-"));
    await rm(fixture, { recursive: true, force: true });
  }
});
