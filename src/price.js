export function total(items) {
  return items.reduce((sum, item) => sum + item.price * item.quantity, 0);
}

export function discount(value, percent) {
  if (percent < 0 || percent > 100) throw new RangeError("percent must be between 0 and 100");
  return value * (1 - percent / 100);
}

export function format(value) {
  return `$${value.toFixed(2)}`;
}
