import { discount, format, total } from "./price.js";

test("adds price times quantity", () => {
  expect(total([{ price: 10, quantity: 2 }, { price: 5, quantity: 1 }])).toBe(25);
});

test("applies a discount", () => {
  expect(discount(200, 25)).toBe(150);
});

test("rejects an invalid discount", () => {
  expect(() => discount(200, 101)).toThrow(RangeError);
});

test("formats with two decimals", () => {
  expect(format(3)).toBe("$3.00");
});
