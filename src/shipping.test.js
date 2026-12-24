import { shipping } from "./shipping.js";

test("charges by country below the free limit", () => {
  expect(shipping(50, "BR")).toBe(10);
  expect(shipping(50, "US")).toBe(25);
});

test("is free from 100", () => {
  expect(shipping(100, "BR")).toBe(0);
});
