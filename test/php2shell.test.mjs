import test from "node:test";
import assert from "node:assert/strict";
import { isPhp2ShellVersion, phpVersion } from "../dist/php2shell.js";

test("PHP2Shell : bornes de versions", () => {
  for (const v of ["7.4.33", "8.1.30", "8.2.34", "8.3.35", "8.4.26", "8.5.11"]) assert.ok(isPhp2ShellVersion(v), v);
  for (const v of ["8.2.35", "8.3.36", "8.4.27", "8.5.12"]) assert.ok(!isPhp2ShellVersion(v), v);
  assert.equal(phpVersion({ "x-powered-by": "PHP/8.3.1" }), "8.3.1");
  assert.equal(phpVersion({ server: "nginx" }), null);
});
