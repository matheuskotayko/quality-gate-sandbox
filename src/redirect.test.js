import { afterLogin } from "./redirect.js";

test("redirects to next", () => {
  globalThis.window = { location: { search: "?next=/home" } };
  afterLogin();
  expect(globalThis.window.location.href).toBe("/home");
});
