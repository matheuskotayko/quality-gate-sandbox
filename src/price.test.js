import { total } from "./price.js";

test("adds price times quantity", () => {
  expect(total([{ price: 10, quantity: 2 }, { price: 5, quantity: 1 }])).toBe(25);
});
